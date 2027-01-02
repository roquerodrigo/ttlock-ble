"""TTLockClient BLE I/O paths driven against a fake bleak backend.

`bleak`'s connection, scanning, and GATT layers are mocked so the connect /
discover / notify / exchange / keep-alive machinery runs with no hardware.
Frame bytes are real (built + AES-encrypted) so the protocol round-trips.
"""

from __future__ import annotations

import asyncio
import datetime as dt
import logging
from typing import TYPE_CHECKING
from unittest.mock import AsyncMock, MagicMock

import pytest
from bleak.exc import BleakCharacteristicNotFoundError, BleakError

import ttlock_ble.ble.device_finder as device_finder_mod
import ttlock_ble.ble.transport as transport_mod
import ttlock_ble.credentials.card_manager as card_manager_mod
import ttlock_ble.credentials.fingerprint_manager as fingerprint_manager_mod
import ttlock_ble.credentials.passcode_manager as passcode_manager_mod
from tests.conftest import make_virtual_key
from ttlock_ble import DeviceInfo, LockVolume, TTLockClient, VirtualKey
from ttlock_ble import commands as cmd
from ttlock_ble.ble import find_lock_device
from ttlock_ble.ble.constants import (
    BONG_NOTIFY,
    BONG_SERVICE,
    BONG_WRITE,
    DEVICE_INFO_FIRMWARE_REVISION_CHAR,
    DEVICE_INFO_HARDWARE_REVISION_CHAR,
    DEVICE_INFO_MANUFACTURER_CHAR,
    DEVICE_INFO_MODEL_CHAR,
    DEVICE_INFO_SERIAL_NUMBER_CHAR,
    DEVICE_INFO_SOFTWARE_REVISION_CHAR,
    TTL_NOTIFY,
    TTL_SERVICE,
    TTL_WRITE,
)
from ttlock_ble.constants import KeyboardPwdType, LockFeature
from ttlock_ble.crypto import aes_decrypt, aes_encrypt, hex_key_to_bytes
from ttlock_ble.exceptions import LinkLostError, ReplyTimeoutError, TTLockError
from ttlock_ble.protocol import Frame, FrameReassembler

if TYPE_CHECKING:
    from collections.abc import Callable


def _resp_frame(key: VirtualKey, command: int, plain: bytes) -> Frame:
    aes = hex_key_to_bytes(key.aesKeyStr)
    return Frame(
        protocol_type=key.lockVersion.protocolType,
        sub_version=key.lockVersion.protocolVersion,
        scene=key.lockVersion.scene,
        group_id=key.lockVersion.groupId,
        sub_org=key.lockVersion.orgId,
        command=command,
        encrypt=0xAA,
        data=aes_encrypt(plain, aes),
    )


def _status_plain(echo: int, status: int = cmd.RESPONSE_SUCCESS) -> bytes:
    return bytes([echo, status])


def _passcode_item(*, pwd_type: int, new_pwd: bytes, pwd: bytes, trailer: bytes) -> bytes:
    """Synthetic, structurally-derived item - see `commands.passcode_list`'s docstring."""
    body = bytes([pwd_type, len(new_pwd)]) + new_pwd + bytes([len(pwd)]) + pwd + trailer
    return bytes([len(body)]) + body


def _passcode_list_plain(*, next_sequence: int, item: bytes = b"") -> bytes:
    header = b"\x00\x00" + next_sequence.to_bytes(2, "big")  # header[0:2] purpose unconfirmed
    return bytes([cmd.CMD_GET_PASSCODES, cmd.RESPONSE_SUCCESS]) + header + item


def _real_passcode_plain(data_hex: str) -> bytes:
    """Wrap a real captured `data` hex string (echo=0x07, status=SUCCESS) into a full plaintext."""
    return bytes([cmd.CMD_GET_PASSCODES, cmd.RESPONSE_SUCCESS]) + bytes.fromhex(data_hex)


class FakeGATTService:
    def __init__(self, uuid: str, chars: dict[str, object]) -> None:
        self.uuid = uuid
        self._chars = chars

    def get_characteristic(self, uuid: str) -> object:
        return self._chars.get(uuid)


class FakeServices:
    def __init__(self, services: dict[str, FakeGATTService]) -> None:
        self._services = services

    def get_service(self, uuid: str) -> FakeGATTService | None:
        return self._services.get(uuid)


class FakeBleakClient:
    """Minimal BleakClient: routes writes to a reply-feeder, supports notify."""

    def __init__(self, key: VirtualKey, *, service: str = "ttl") -> None:
        self.key = key
        self.is_connected = True
        chars = {
            (TTL_WRITE if service == "ttl" else BONG_WRITE): "write-char",
            (TTL_NOTIFY if service == "ttl" else BONG_NOTIFY): "notify-char",
        }
        svc_uuid = TTL_SERVICE if service == "ttl" else BONG_SERVICE
        self.services = FakeServices({svc_uuid: FakeGATTService(svc_uuid, chars)})
        self._notify_cb: Callable[[object, bytearray], None] | None = None
        self.written: list[bytes] = []
        self.reply_for_next: list[Frame | list[Frame]] = []
        # When set, answers a written frame itself (returning `None` falls back
        # to `reply_for_next`) - for a fake lock whose reply depends on the request.
        self.responder: Callable[[Frame], Frame | None] | None = None
        self._outgoing = FrameReassembler()
        self.read_uuids: list[str] = []
        self.disconnected = False
        self.stopped_notify = False
        self.char_values: dict[str, bytes] = {}
        self.missing_chars: set[str] = set()
        self.unreadable_chars: set[str] = set()

    async def start_notify(self, _char: object, cb) -> None:
        self._notify_cb = cb

    async def stop_notify(self, _char: object) -> None:
        self.stopped_notify = True

    async def read_gatt_char(self, uuid: str) -> bytes:
        self.read_uuids.append(uuid)
        if uuid in self.missing_chars:
            raise BleakCharacteristicNotFoundError(uuid)
        if uuid in self.unreadable_chars:
            raise BleakError(f"Failed to read characteristic {uuid}")
        return self.char_values.get(uuid, b"\x64")

    async def write_gatt_char(self, _char: object, data: bytes, *, response: bool) -> None:  # noqa: ARG002 -- matches bleak's signature; callers pass response= by keyword
        self.written.append(bytes(data))
        # Once the full frame is written, deliver the queued reply via notify.
        frames = self._outgoing.feed(bytes(data))
        if not frames:
            return
        if self.responder is not None and self._notify_cb is not None:
            answer = self.responder(frames[0])
            if answer is not None:
                self._notify_cb("notify-char", bytearray(answer.build()))
                return
        if self.reply_for_next and self._notify_cb is not None:
            reply = self.reply_for_next.pop(0)
            for frame in reply if isinstance(reply, list) else [reply]:
                self._notify_cb("notify-char", bytearray(frame.build()))

    async def disconnect(self) -> None:
        self.disconnected = True
        self.is_connected = False


class TestConnect:
    async def test_connect_discovers_chars_and_starts_notify(self, patched_connect) -> None:
        key = make_virtual_key()
        client = TTLockClient(key, device=MagicMock())
        fake = FakeBleakClient(key)
        patched_connect(fake)
        await client.connect()
        assert client.is_connected
        assert client._transport._notify_char == "notify-char"
        assert client._transport._write_char == "write-char"
        await client.disconnect()
        assert fake.disconnected

    async def test_connect_is_idempotent(self, patched_connect) -> None:
        key = make_virtual_key()
        client = TTLockClient(key, device=MagicMock())
        fake = FakeBleakClient(key)
        patched_connect(fake)
        await client.connect()
        # Second connect short-circuits (already connected).
        await client.connect()
        assert client.is_connected

    async def test_connect_uses_bong_service(self, patched_connect) -> None:
        key = make_virtual_key()
        client = TTLockClient(key, device=MagicMock())
        fake = FakeBleakClient(key, service="bong")
        patched_connect(fake)
        await client.connect()
        assert client._transport._notify_char == "notify-char"

    async def test_connect_no_device_and_scan_fails_raises(self, monkeypatch) -> None:
        key = make_virtual_key()
        client = TTLockClient(key)

        async def _no_device(*_a, **_k) -> None:
            return None

        monkeypatch.setattr(transport_mod, "find_lock_device", _no_device)
        with pytest.raises(TTLockError, match="Failed to find lock"):
            await client.connect()

    async def test_connect_establish_failure_wrapped(self, monkeypatch) -> None:
        key = make_virtual_key()
        client = TTLockClient(key, device=MagicMock())

        async def _boom(*_a, **_k) -> None:
            raise OSError("adapter down")

        monkeypatch.setattr(transport_mod, "establish_connection", _boom)
        with pytest.raises(TTLockError, match="Failed to connect"):
            await client.connect()

    async def test_discover_chars_missing_service_raises(self, patched_connect) -> None:
        key = make_virtual_key()
        client = TTLockClient(key, device=MagicMock())
        fake = FakeBleakClient(key)
        fake.services = FakeServices({})  # no usable service
        patched_connect(fake)
        with pytest.raises(TTLockError, match="Failed to discover TTLock GATT"):
            await client.connect()

    async def test_connect_is_ready_once_notifications_are_enabled(
        self, patched_connect, monkeypatch
    ) -> None:
        key = make_virtual_key()
        client = TTLockClient(key, device=MagicMock())
        fake = FakeBleakClient(key)
        patched_connect(fake)
        pauses: list[float] = []

        async def _record_pause(seconds: float) -> None:
            pauses.append(seconds)

        monkeypatch.setattr(transport_mod.asyncio, "sleep", _record_pause)
        await client.connect()
        assert fake._notify_cb is not None
        assert fake.read_uuids == []
        assert fake.written == []
        assert pauses == []


@pytest.fixture(autouse=True)
def _fast_sleep(monkeypatch):
    """Make asyncio.sleep instant everywhere the BLE layer awaits it."""
    real_sleep = asyncio.sleep

    async def _sleep(seconds: float) -> None:
        await real_sleep(0)

    monkeypatch.setattr(transport_mod.asyncio, "sleep", _sleep)


class TestDisconnect:
    async def test_disconnect_when_never_connected_is_noop(self) -> None:
        client = TTLockClient(make_virtual_key())
        await client.disconnect()  # must not raise
        assert client._transport._client is None

    async def test_disconnect_swallows_stop_notify_error(self, patched_connect) -> None:
        key = make_virtual_key()
        client = TTLockClient(key, device=MagicMock())
        fake = FakeBleakClient(key)
        fake.stop_notify = AsyncMock(side_effect=RuntimeError("boom"))  # type: ignore[method-assign]
        patched_connect(fake)
        await client.connect()
        await client.disconnect()  # error swallowed on teardown
        assert fake.disconnected

    async def test_disconnect_after_lock_dropped_link_still_disconnects_bleak(
        self, patched_connect
    ) -> None:
        key = make_virtual_key()
        client = TTLockClient(key, device=MagicMock())
        fake = FakeBleakClient(key)
        patched_connect(fake)
        await client.connect()
        fake.is_connected = False
        await client.disconnect()
        assert fake.disconnected
        assert not fake.stopped_notify
        assert client._transport._client is None

    async def test_disconnect_clears_client_when_bleak_disconnect_raises(
        self, patched_connect
    ) -> None:
        key = make_virtual_key()
        client = TTLockClient(key, device=MagicMock())
        fake = FakeBleakClient(key)
        fake.disconnect = AsyncMock(side_effect=TimeoutError)  # type: ignore[method-assign]
        patched_connect(fake)
        await client.connect()
        with pytest.raises(TimeoutError):
            await client.disconnect()
        assert client._transport._client is None

    async def test_reconnect_after_lock_dropped_link_releases_previous_client(
        self, patched_connect
    ) -> None:
        key = make_virtual_key()
        client = TTLockClient(key, device=MagicMock())
        dropped = FakeBleakClient(key)
        patched_connect(dropped)
        await client.connect()
        dropped.is_connected = False
        fresh = FakeBleakClient(key)
        patched_connect(fresh)
        await client.connect()
        assert dropped.disconnected
        assert client._transport._client is fresh
        assert not fresh.disconnected


class TestLinkLoss:
    async def _connected(self, patched_connect, callback=None):
        key = make_virtual_key()
        client = TTLockClient(
            key, device=MagicMock(), keep_alive_after_command=0, disconnected_callback=callback
        )
        fake = FakeBleakClient(key)
        patched_connect(fake)
        await client.connect()
        return client, fake

    @staticmethod
    def _drop(client: TTLockClient, fake: FakeBleakClient) -> None:
        fake.is_connected = False
        client._transport._on_disconnected(fake)

    async def test_a_drop_while_waiting_fails_the_command_at_once(self, patched_connect) -> None:
        callback = MagicMock()
        client, fake = await self._connected(patched_connect, callback)
        fake.reply_for_next = [[]]
        asyncio.get_running_loop().call_later(0.05, self._drop, client, fake)
        started = asyncio.get_running_loop().time()
        with pytest.raises(LinkLostError, match=r"command 0x14: the lock dropped the BLE link"):
            await client.query_state()
        assert asyncio.get_running_loop().time() - started < 1
        callback.assert_called_once_with(fake)

    async def test_the_drop_is_a_reply_timeout_for_existing_handlers(self, patched_connect) -> None:
        client, fake = await self._connected(patched_connect)
        fake.reply_for_next = [[]]
        asyncio.get_running_loop().call_later(0.05, self._drop, client, fake)
        with pytest.raises(ReplyTimeoutError):
            await client.query_state()

    async def test_a_drop_between_commands_leaves_nothing_behind(self, patched_connect) -> None:
        client, fake = await self._connected(patched_connect)
        self._drop(client, fake)
        assert client._transport._inbox.empty()

    async def test_a_replaced_link_closing_is_not_a_drop(self, patched_connect) -> None:
        client, fake = await self._connected(patched_connect)
        client._transport._replaced_clients.add(fake)
        client._transport._waiting_for_response = 1
        client._transport._on_disconnected(fake)
        assert client._transport._inbox.empty()

    async def test_a_new_link_starts_without_stale_frames(self, patched_connect) -> None:
        client, fake = await self._connected(patched_connect)
        client._transport._inbox.put_nowait(None)
        client._transport._reassembler.feed(b"\x7f\x05")
        fake.is_connected = False
        fresh = FakeBleakClient(client.key)
        patched_connect(fresh)
        await client.connect()
        assert client._transport._inbox.empty()
        assert client._transport._reassembler.feed(b"") == []


class TestCommands:
    async def _connected(self, patched_connect, *, service: str = "ttl"):
        key = make_virtual_key()
        client = TTLockClient(key, device=MagicMock(), keep_alive_after_command=0)
        fake = FakeBleakClient(key, service=service)
        patched_connect(fake)
        await client.connect()
        return client, fake, key

    async def test_unlock_returns_acknowledged_record_identity(self, patched_connect) -> None:
        client, fake, key = await self._connected(patched_connect)
        payload = bytes([80]) + (1234).to_bytes(4, "big") + (5678).to_bytes(4, "big")
        payload += bytes([26, 12, 15, 10, 30, 45])
        fake.reply_for_next = [
            _resp_frame(key, cmd.CMD_CHECK_USER_TIME, _check_user_time_plain()),
            _resp_frame(key, cmd.CMD_UNLOCK, _status_plain(cmd.CMD_UNLOCK) + payload),
        ]
        result = await client.unlock()
        assert result.uid == 1234
        assert result.record_id == 5678
        assert result.lock_time is not None
        assert result.lock_time.isoformat() == "2026-12-15T10:30:45"

    @pytest.mark.parametrize(
        ("action", "opcode"), [("unlock", cmd.CMD_UNLOCK), ("lock", cmd.CMD_LOCK)]
    )
    @pytest.mark.parametrize(
        "reply_shape", ["status_only", "battery_only", "truncated", "extended"]
    )
    async def test_control_reply_shapes_keep_identity_optional(
        self, patched_connect, action, opcode, reply_shape
    ) -> None:
        client, fake, key = await self._connected(patched_connect)
        payload = bytes([80]) + (1234).to_bytes(4, "big") + (5678).to_bytes(4, "big")
        payload += bytes([26, 12, 15, 10, 30, 45])
        if reply_shape == "status_only":
            payload = b""
        elif reply_shape == "battery_only":
            payload = payload[:1]
        elif reply_shape == "truncated":
            payload = payload[:14]
        fake.reply_for_next = [
            _resp_frame(key, cmd.CMD_CHECK_USER_TIME, _check_user_time_plain()),
            _resp_frame(key, opcode, _status_plain(opcode) + payload),
        ]
        result = await getattr(client, action)()
        if reply_shape == "extended":
            assert result.uid == 1234
            assert result.record_id == 5678
            assert result.lock_time is not None
            assert result.lock_time.isoformat() == "2026-12-15T10:30:45"
        else:
            assert result.uid is None
            assert result.record_id is None
            assert result.lock_time is None

    async def test_unlock_success(self, patched_connect) -> None:
        client, fake, key = await self._connected(patched_connect)
        fake.reply_for_next = [
            _resp_frame(key, cmd.CMD_CHECK_USER_TIME, _check_user_time_plain()),
            _resp_frame(key, cmd.CMD_UNLOCK, _status_plain(cmd.CMD_UNLOCK)),
        ]
        await client.unlock()
        assert len(fake.written) >= 2

    async def test_unlock_check_user_time_sends_key_identity(self, patched_connect) -> None:
        key = make_virtual_key()
        key.uid = 32308852
        key.lockFlagPos = 3
        client = TTLockClient(key, device=MagicMock(), keep_alive_after_command=0)
        fake = FakeBleakClient(key)
        patched_connect(fake)
        await client.connect()
        fake.reply_for_next = [
            _resp_frame(key, cmd.CMD_CHECK_USER_TIME, _check_user_time_plain()),
            _resp_frame(key, cmd.CMD_UNLOCK, _status_plain(cmd.CMD_UNLOCK)),
        ]
        await client.unlock()
        sent = FrameReassembler().feed(b"".join(fake.written))[0]
        assert sent.command == cmd.CMD_CHECK_USER_TIME
        assert aes_decrypt(sent.data, hex_key_to_bytes(key.aesKeyStr)) == (
            cmd.payload_check_user_time(uid=32308852, lock_flag_pos=3)
        )

    async def test_unlock_rejected_raises(self, patched_connect) -> None:
        client, fake, key = await self._connected(patched_connect)
        fake.reply_for_next = [
            _resp_frame(key, cmd.CMD_CHECK_USER_TIME, _check_user_time_plain()),
            _resp_frame(key, cmd.CMD_UNLOCK, _status_plain(cmd.CMD_UNLOCK, cmd.RESPONSE_FAILED)),
        ]
        with pytest.raises(TTLockError, match="Failed to unlock"):
            await client.unlock()

    async def test_unlock_check_user_time_rejected_raises_ttlock_error(
        self, patched_connect
    ) -> None:
        client, fake, key = await self._connected(patched_connect)
        fake.reply_for_next = [
            _resp_frame(
                key,
                cmd.CMD_CHECK_USER_TIME,
                _status_plain(cmd.CMD_CHECK_USER_TIME, cmd.RESPONSE_FAILED) + b"\xff",
            )
        ]
        with pytest.raises(TTLockError, match="Failed to validate virtual key"):
            await client.unlock()

    async def test_unlock_undecodable_reply_raises_ttlock_error(self, patched_connect) -> None:
        # _exchange passes undecodable frames through; the command layer must
        # surface them as TTLockError, not as a raw ValueError from the AES layer.
        client, fake, key = await self._connected(patched_connect)
        garbage = Frame(
            protocol_type=key.lockVersion.protocolType,
            sub_version=key.lockVersion.protocolVersion,
            scene=key.lockVersion.scene,
            group_id=key.lockVersion.groupId,
            sub_org=key.lockVersion.orgId,
            command=cmd.CMD_RESPONSE,
            encrypt=0xAA,
            data=b"\x00" * 16,
        )
        fake.reply_for_next = [garbage]
        with pytest.raises(TTLockError, match="Failed to decrypt"):
            await client.unlock()

    async def test_query_state_undecodable_reply_raises_ttlock_error(self, patched_connect) -> None:
        client, fake, key = await self._connected(patched_connect)
        garbage = Frame(
            protocol_type=key.lockVersion.protocolType,
            sub_version=key.lockVersion.protocolVersion,
            scene=key.lockVersion.scene,
            group_id=key.lockVersion.groupId,
            sub_org=key.lockVersion.orgId,
            command=cmd.CMD_RESPONSE,
            encrypt=0xAA,
            data=b"\x00" * 16,
        )
        fake.reply_for_next = [garbage]
        with pytest.raises(TTLockError, match="Failed to decrypt"):
            await client.query_state()

    async def test_lock_success(self, patched_connect) -> None:
        client, fake, key = await self._connected(patched_connect)
        fake.reply_for_next = [
            _resp_frame(key, cmd.CMD_CHECK_USER_TIME, _check_user_time_plain()),
            _resp_frame(key, cmd.CMD_LOCK, _status_plain(cmd.CMD_LOCK)),
        ]
        await client.lock()

    async def test_query_state(self, patched_connect) -> None:
        client, fake, key = await self._connected(patched_connect)
        # Lock state response: parse_lock_status / parse_state_battery read it.
        plain = bytes([cmd.CMD_QUERY_STATE, 0x01, 0x2C, 0x00, 0x01])
        fake.reply_for_next = [_resp_frame(key, cmd.CMD_QUERY_STATE, plain)]
        state, battery = await client.query_state()
        assert state is not None or battery is not None

    async def test_calibrate_time(self, patched_connect) -> None:
        client, fake, key = await self._connected(patched_connect)
        fake.reply_for_next = [
            _resp_frame(key, cmd.CMD_CHECK_ADMIN, _check_admin_plain()),
            _resp_frame(key, cmd.CMD_CHECK_RANDOM, _status_plain(cmd.CMD_CHECK_RANDOM)),
            _resp_frame(key, cmd.CMD_TIME_CALIBRATE, _status_plain(cmd.CMD_TIME_CALIBRATE)),
        ]
        await client.calibrate_time(dt.datetime(2026, 5, 20, 12, 0, 0))  # noqa: DTZ001

    async def test_calibrate_time_rejected(self, patched_connect) -> None:
        client, fake, key = await self._connected(patched_connect)
        fake.reply_for_next = [
            _resp_frame(key, cmd.CMD_CHECK_ADMIN, _check_admin_plain()),
            _resp_frame(key, cmd.CMD_CHECK_RANDOM, _status_plain(cmd.CMD_CHECK_RANDOM)),
            _resp_frame(
                key,
                cmd.CMD_TIME_CALIBRATE,
                _status_plain(cmd.CMD_TIME_CALIBRATE, cmd.RESPONSE_FAILED),
            ),
        ]
        with pytest.raises(TTLockError, match="calibrate"):
            await client.calibrate_time(dt.datetime(2026, 5, 20, 12, 0, 0))  # noqa: DTZ001

    async def test_calibrate_time_admin_check_rejected_raises(self, patched_connect) -> None:
        # The bug this guards against: CMD_TIME_CALIBRATE used to be sent with no
        # handshake at all, and the lock answered status=0x0 err=02 every time.
        client, fake, key = await self._connected(patched_connect)
        fake.reply_for_next = [
            _resp_frame(
                key,
                cmd.CMD_CHECK_ADMIN,
                _status_plain(cmd.CMD_CHECK_ADMIN, cmd.RESPONSE_FAILED) + b"\xff",
            )
        ]
        with pytest.raises(TTLockError, match="Failed to authorize as admin"):
            await client.calibrate_time(dt.datetime(2026, 5, 20, 12, 0, 0))  # noqa: DTZ001

    async def test_add_passcode(self, patched_connect) -> None:
        client, fake, key = await self._connected(patched_connect)
        fake.reply_for_next = [
            _resp_frame(key, cmd.CMD_CHECK_ADMIN, _check_admin_plain()),
            _resp_frame(key, cmd.CMD_CHECK_RANDOM, _status_plain(cmd.CMD_CHECK_RANDOM)),
            _resp_frame(
                key,
                cmd.CMD_MANAGE_KEYBOARD_PASSWORD,
                _status_plain(cmd.CMD_MANAGE_KEYBOARD_PASSWORD),
            ),
        ]
        await client.add_passcode("1234")

    async def test_add_passcode_rejected(self, patched_connect) -> None:
        client, fake, key = await self._connected(patched_connect)
        fake.reply_for_next = [
            _resp_frame(key, cmd.CMD_CHECK_ADMIN, _check_admin_plain()),
            _resp_frame(key, cmd.CMD_CHECK_RANDOM, _status_plain(cmd.CMD_CHECK_RANDOM)),
            _resp_frame(
                key,
                cmd.CMD_MANAGE_KEYBOARD_PASSWORD,
                _status_plain(cmd.CMD_MANAGE_KEYBOARD_PASSWORD, cmd.RESPONSE_FAILED),
            ),
        ]
        with pytest.raises(TTLockError, match="add_passcode"):
            await client.add_passcode("1234")

    async def test_add_passcode_admin_check_rejected_raises(self, patched_connect) -> None:
        # The bug this guards against: CMD_MANAGE_KEYBOARD_PASSWORD used to be sent with
        # no handshake at all, and real hardware requiring admin auth rejected it outright.
        client, fake, key = await self._connected(patched_connect)
        fake.reply_for_next = [
            _resp_frame(
                key,
                cmd.CMD_CHECK_ADMIN,
                _status_plain(cmd.CMD_CHECK_ADMIN, cmd.RESPONSE_FAILED) + b"\xff",
            )
        ]
        with pytest.raises(TTLockError, match="Failed to authorize as admin"):
            await client.add_passcode("1234")

    async def test_delete_passcode(self, patched_connect) -> None:
        client, fake, key = await self._connected(patched_connect)
        fake.reply_for_next = [
            _resp_frame(key, cmd.CMD_CHECK_ADMIN, _check_admin_plain()),
            _resp_frame(key, cmd.CMD_CHECK_RANDOM, _status_plain(cmd.CMD_CHECK_RANDOM)),
            _resp_frame(
                key,
                cmd.CMD_MANAGE_KEYBOARD_PASSWORD,
                _status_plain(cmd.CMD_MANAGE_KEYBOARD_PASSWORD),
            ),
        ]
        await client.delete_passcode("1234")

    async def test_clear_passcodes(self, patched_connect) -> None:
        client, fake, key = await self._connected(patched_connect)
        fake.reply_for_next = [
            _resp_frame(key, cmd.CMD_CHECK_ADMIN, _check_admin_plain()),
            _resp_frame(key, cmd.CMD_CHECK_RANDOM, _status_plain(cmd.CMD_CHECK_RANDOM)),
            _resp_frame(
                key,
                cmd.CMD_MANAGE_KEYBOARD_PASSWORD,
                _status_plain(cmd.CMD_MANAGE_KEYBOARD_PASSWORD),
            ),
        ]
        await client.clear_passcodes()

    async def test_get_passcodes_full_real_capture(self, patched_connect) -> None:
        """End-to-end regression test replaying an entire real capture session (11 pages)."""
        client, fake, key = await self._connected(patched_connect)
        pages = [
            "002000011d0308313939303731383008313939303731383000010100001b09061100",
            "001f00021c040935323839353833353909353238393538333539000101110004c0",
            "001f00031c04093335383230333139350933353832303331393500010111000400",
            "001f00041c040934363539333333353309343635393333333533000101110003e8",
            "001f00051c040937303235373538363709373032353735383637000101110004a8",
            "001f00061c04093636383230353130320936363832303531303200010111000430",
            "001f00071c04093439383133383331340934393831333833313400010110000419",
            "001f00081c04093430383634393633320934303836343936333200010111000449",
            "001f00091c0409363837353438353136093638373534383531360001010a0003f1",
            "001b015018010836303932303534390836303932303534390001010000",
            "0000",
        ]
        fake.reply_for_next = [
            _resp_frame(key, cmd.CMD_CHECK_ADMIN, _check_admin_plain()),
            _resp_frame(key, cmd.CMD_CHECK_RANDOM, _status_plain(cmd.CMD_CHECK_RANDOM)),
            *(_resp_frame(key, cmd.CMD_GET_PASSCODES, _real_passcode_plain(p)) for p in pages),
        ]
        entries = await client.get_passcodes()
        assert len(entries) == 10
        assert entries[0].passcode == "19907180"
        assert entries[0].pwd_type == KeyboardPwdType.PERIOD
        assert entries[0].start_date == dt.datetime(2000, 1, 1, 0, 0)  # noqa: DTZ001 -- lock RTC is naive
        assert entries[0].end_date == dt.datetime(2027, 9, 6, 17, 0)  # noqa: DTZ001 -- lock RTC is naive
        cyclic_days = [e.cyclic_schedule.day_or_preset for e in entries[1:9] if e.cyclic_schedule]
        assert cyclic_days == [
            "Sunday",
            "Daily",
            "Weekend",
            "Saturday",
            "Monday",
            "Workdays",
            "Tuesday",
            "Weekend",
        ]
        assert entries[9].passcode == "60920549"
        assert entries[9].is_permanent

    async def test_get_passcodes_skips_an_entry_with_no_confirmed_layout(
        self, patched_connect
    ) -> None:
        client, fake, key = await self._connected(patched_connect)
        permanent_sentinel = bytes([0x00, 0x01, 0x01, 0x00, 0x00])
        count_item = _passcode_item(pwd_type=9, new_pwd=b"1111", pwd=b"1111", trailer=b"")
        permanent_item = _passcode_item(
            pwd_type=int(KeyboardPwdType.PERMANENT),
            new_pwd=b"2222",
            pwd=b"2222",
            trailer=permanent_sentinel,
        )
        fake.reply_for_next = [
            _resp_frame(key, cmd.CMD_CHECK_ADMIN, _check_admin_plain()),
            _resp_frame(key, cmd.CMD_CHECK_RANDOM, _status_plain(cmd.CMD_CHECK_RANDOM)),
            _resp_frame(
                key, cmd.CMD_GET_PASSCODES, _passcode_list_plain(next_sequence=1, item=count_item)
            ),
            _resp_frame(
                key,
                cmd.CMD_GET_PASSCODES,
                _passcode_list_plain(next_sequence=0, item=permanent_item),
            ),
        ]
        entries = await client.get_passcodes()
        assert [entry.passcode for entry in entries] == ["2222"]

    async def test_get_passcodes_empty(self, patched_connect) -> None:
        client, fake, key = await self._connected(patched_connect)
        fake.reply_for_next = [
            _resp_frame(key, cmd.CMD_CHECK_ADMIN, _check_admin_plain()),
            _resp_frame(key, cmd.CMD_CHECK_RANDOM, _status_plain(cmd.CMD_CHECK_RANDOM)),
            _resp_frame(key, cmd.CMD_GET_PASSCODES, _passcode_list_plain(next_sequence=0)),
        ]
        assert await client.get_passcodes() == []

    async def test_get_passcodes_admin_check_rejected_raises(self, patched_connect) -> None:
        client, fake, key = await self._connected(patched_connect)
        fake.reply_for_next = [
            _resp_frame(
                key,
                cmd.CMD_CHECK_ADMIN,
                _status_plain(cmd.CMD_CHECK_ADMIN, cmd.RESPONSE_FAILED) + b"\xff",
            )
        ]
        with pytest.raises(TTLockError, match="Failed to authorize as admin"):
            await client.get_passcodes()

    async def test_get_passcodes_rejected_mid_scan_raises(self, patched_connect) -> None:
        client, fake, key = await self._connected(patched_connect)
        permanent_item = _passcode_item(
            pwd_type=int(KeyboardPwdType.PERMANENT),
            new_pwd=b"1234",
            pwd=b"1234",
            trailer=bytes([0x00, 0x01, 0x01, 0x00, 0x00]),
        )
        fake.reply_for_next = [
            _resp_frame(key, cmd.CMD_CHECK_ADMIN, _check_admin_plain()),
            _resp_frame(key, cmd.CMD_CHECK_RANDOM, _status_plain(cmd.CMD_CHECK_RANDOM)),
            _resp_frame(
                key,
                cmd.CMD_GET_PASSCODES,
                _passcode_list_plain(next_sequence=1, item=permanent_item),
            ),
            _resp_frame(
                key,
                cmd.CMD_GET_PASSCODES,
                _status_plain(cmd.CMD_GET_PASSCODES, cmd.RESPONSE_FAILED),
            ),
        ]
        with pytest.raises(TTLockError, match="Failed to get_passcodes"):
            await client.get_passcodes()

    async def test_get_passcodes_exceeds_safety_cap_raises(
        self, patched_connect, monkeypatch
    ) -> None:
        monkeypatch.setattr(passcode_manager_mod, "_MAX_PASSCODE_ENTRIES", 2)
        client, fake, key = await self._connected(patched_connect)
        item = _passcode_item(
            pwd_type=int(KeyboardPwdType.PERMANENT),
            new_pwd=b"1234",
            pwd=b"1234",
            trailer=bytes([0x00, 0x01, 0x01, 0x00, 0x00]),
        )
        # next_sequence never reaches 0 - forces the safety cap to trip.
        fake.reply_for_next = [
            _resp_frame(key, cmd.CMD_CHECK_ADMIN, _check_admin_plain()),
            _resp_frame(key, cmd.CMD_CHECK_RANDOM, _status_plain(cmd.CMD_CHECK_RANDOM)),
            _resp_frame(
                key, cmd.CMD_GET_PASSCODES, _passcode_list_plain(next_sequence=1, item=item)
            ),
            _resp_frame(
                key, cmd.CMD_GET_PASSCODES, _passcode_list_plain(next_sequence=2, item=item)
            ),
        ]
        with pytest.raises(TTLockError, match="exceeded safety cap"):
            await client.get_passcodes()

    async def test_get_auto_lock_time(self, patched_connect) -> None:
        client, fake, key = await self._connected(patched_connect)
        # auto-lock search response after envelope: [battery, op=1, seconds(2 BE)].
        plain = bytes([cmd.CMD_AUTO_LOCK_MANAGE, 0x01, 90, 1]) + (30).to_bytes(2, "big")
        fake.reply_for_next = [
            _resp_frame(key, cmd.CMD_CHECK_ADMIN, _check_admin_plain()),
            _resp_frame(key, cmd.CMD_CHECK_RANDOM, _status_plain(cmd.CMD_CHECK_RANDOM)),
            _resp_frame(key, cmd.CMD_AUTO_LOCK_MANAGE, plain),
        ]
        seconds = await client.get_auto_lock_time()
        assert seconds == 30

    async def test_get_auto_lock_time_rejected_raises(self, patched_connect) -> None:
        # Regression guard: a FAILED status must not silently collapse into
        # the "-1 = unknown" sentinel - this masked the missing handshake
        # for as long as it did.
        client, fake, key = await self._connected(patched_connect)
        fake.reply_for_next = [
            _resp_frame(key, cmd.CMD_CHECK_ADMIN, _check_admin_plain()),
            _resp_frame(key, cmd.CMD_CHECK_RANDOM, _status_plain(cmd.CMD_CHECK_RANDOM)),
            _resp_frame(
                key,
                cmd.CMD_AUTO_LOCK_MANAGE,
                _status_plain(cmd.CMD_AUTO_LOCK_MANAGE, cmd.RESPONSE_FAILED),
            ),
        ]
        with pytest.raises(TTLockError, match="Failed to get_auto_lock_time"):
            await client.get_auto_lock_time()

    async def test_get_auto_lock_time_admin_check_rejected_raises(self, patched_connect) -> None:
        client, fake, key = await self._connected(patched_connect)
        fake.reply_for_next = [
            _resp_frame(
                key,
                cmd.CMD_CHECK_ADMIN,
                _status_plain(cmd.CMD_CHECK_ADMIN, cmd.RESPONSE_FAILED) + b"\xff",
            )
        ]
        with pytest.raises(TTLockError, match="Failed to authorize as admin"):
            await client.get_auto_lock_time()

    async def test_auto_lock_rejects_a_key_with_no_admin_password(self, patched_connect) -> None:
        # Guards a raw ValueError leak: adminPs is "" on a key that never
        # carried one, and int("") inside payload_check_admin must not
        # escape as a bare ValueError - the public contract is TTLockError.
        client, fake, key = await self._connected(patched_connect)
        key.userType = ""
        key.adminPs = ""

        with pytest.raises(TTLockError, match="Failed to authorize as admin"):
            await client.get_auto_lock_time()
        assert fake.written == []

    async def test_auto_lock_accepts_an_admin_password_without_a_user_type(
        self, patched_connect
    ) -> None:
        # A key built locally instead of pulled from the cloud carries the
        # admin password but no `userType`, and the firmware verifies the
        # password, not that field.
        client, fake, key = await self._connected(patched_connect)
        key.userType = ""
        plain = bytes([cmd.CMD_AUTO_LOCK_MANAGE, 0x01, 90, 1]) + (30).to_bytes(2, "big")
        fake.reply_for_next = [
            _resp_frame(key, cmd.CMD_CHECK_ADMIN, _check_admin_plain()),
            _resp_frame(key, cmd.CMD_CHECK_RANDOM, _status_plain(cmd.CMD_CHECK_RANDOM)),
            _resp_frame(key, cmd.CMD_AUTO_LOCK_MANAGE, plain),
        ]
        assert await client.get_auto_lock_time() == 30

    async def test_set_auto_lock_time(self, patched_connect) -> None:
        client, fake, key = await self._connected(patched_connect)
        # MODIFY ack: [battery, op=2] — no seconds echoed back.
        plain = bytes([cmd.CMD_AUTO_LOCK_MANAGE, 0x01, 90, 2])
        fake.reply_for_next = [
            _resp_frame(key, cmd.CMD_CHECK_ADMIN, _check_admin_plain()),
            _resp_frame(key, cmd.CMD_CHECK_RANDOM, _status_plain(cmd.CMD_CHECK_RANDOM)),
            _resp_frame(key, cmd.CMD_AUTO_LOCK_MANAGE, plain),
        ]
        await client.set_auto_lock_time(15)

    async def test_set_auto_lock_time_rejected_raises(self, patched_connect) -> None:
        client, fake, key = await self._connected(patched_connect)
        fake.reply_for_next = [
            _resp_frame(key, cmd.CMD_CHECK_ADMIN, _check_admin_plain()),
            _resp_frame(key, cmd.CMD_CHECK_RANDOM, _status_plain(cmd.CMD_CHECK_RANDOM)),
            _resp_frame(
                key,
                cmd.CMD_AUTO_LOCK_MANAGE,
                _status_plain(cmd.CMD_AUTO_LOCK_MANAGE, cmd.RESPONSE_FAILED),
            ),
        ]
        with pytest.raises(TTLockError, match="Failed to set_auto_lock_time"):
            await client.set_auto_lock_time(15)

    async def test_get_auto_lock_limits(self, patched_connect) -> None:
        client, fake, key = await self._connected(patched_connect)
        plain = (
            bytes([cmd.CMD_AUTO_LOCK_MANAGE, 0x01, 90, 1])
            + (45).to_bytes(2, "big")
            + (1).to_bytes(2, "big")
            + (900).to_bytes(2, "big")
            + bytes([0x01])
        )
        fake.reply_for_next = [
            _resp_frame(key, cmd.CMD_CHECK_ADMIN, _check_admin_plain()),
            _resp_frame(key, cmd.CMD_CHECK_RANDOM, _status_plain(cmd.CMD_CHECK_RANDOM)),
            _resp_frame(key, cmd.CMD_AUTO_LOCK_MANAGE, plain),
        ]
        limits = await client.get_auto_lock_limits()
        assert limits.min_allowed == 1
        assert limits.max_allowed == 900

    async def test_get_auto_lock_limits_rejected_raises(self, patched_connect) -> None:
        client, fake, key = await self._connected(patched_connect)
        fake.reply_for_next = [
            _resp_frame(key, cmd.CMD_CHECK_ADMIN, _check_admin_plain()),
            _resp_frame(key, cmd.CMD_CHECK_RANDOM, _status_plain(cmd.CMD_CHECK_RANDOM)),
            _resp_frame(
                key,
                cmd.CMD_AUTO_LOCK_MANAGE,
                _status_plain(cmd.CMD_AUTO_LOCK_MANAGE, cmd.RESPONSE_FAILED),
            ),
        ]
        with pytest.raises(TTLockError, match="Failed to get_auto_lock_limits"):
            await client.get_auto_lock_limits()

    async def test_get_auto_lock_limits_admin_check_rejected_raises(self, patched_connect) -> None:
        client, fake, key = await self._connected(patched_connect)
        fake.reply_for_next = [
            _resp_frame(
                key,
                cmd.CMD_CHECK_ADMIN,
                _status_plain(cmd.CMD_CHECK_ADMIN, cmd.RESPONSE_FAILED) + b"\xff",
            )
        ]
        with pytest.raises(TTLockError, match="Failed to authorize as admin"):
            await client.get_auto_lock_limits()

    async def test_get_fingerprints_mixed_permanent_and_timed(self, patched_connect) -> None:
        client, fake, key = await self._connected(patched_connect)
        # Three entries covering every start/end combination the model
        # distinguishes: permanent with an edited start, timed with a
        # never-touched (sentinel) start, and timed with an edited start.
        permanent_edited_start = _fingerprint_entry_plain(
            position=1,
            fingerprint_id=bytes([0x00, 0x00, 0x00, 0x2A]),
            slot=1,
            start=bytes([26, 3, 1, 8, 0]),
            end=cmd.END_DATE_SENTINEL,
        )
        timed_sentinel_start = _fingerprint_entry_plain(
            position=2,
            fingerprint_id=bytes([0x00, 0x00, 0x00, 0x2B]),
            slot=2,
            start=cmd.START_DATE_SENTINEL,
            end=bytes([26, 12, 31, 23, 59]),
        )
        timed_edited_start = _fingerprint_entry_plain(
            position=3,
            fingerprint_id=bytes([0x00, 0x00, 0x00, 0x2C]),
            slot=3,
            start=bytes([26, 6, 1, 9, 0]),
            end=bytes([27, 6, 1, 9, 0]),
        )
        fake.reply_for_next = [
            _resp_frame(key, cmd.CMD_CHECK_ADMIN, _check_admin_plain()),
            _resp_frame(key, cmd.CMD_CHECK_RANDOM, _status_plain(cmd.CMD_CHECK_RANDOM)),
            _resp_frame(key, cmd.CMD_MANAGE_FINGERPRINT, permanent_edited_start),
            _resp_frame(key, cmd.CMD_MANAGE_FINGERPRINT, timed_sentinel_start),
            _resp_frame(key, cmd.CMD_MANAGE_FINGERPRINT, timed_edited_start),
            _resp_frame(key, cmd.CMD_MANAGE_FINGERPRINT, _FINGERPRINT_END_OF_LIST),
        ]

        entries = await client.get_fingerprints()

        assert len(entries) == 3
        first, second, third = entries

        assert first.fingerprint_id == bytes([0x00, 0x00, 0x00, 0x2A])
        assert first.slot == 1
        assert first.start_date == dt.datetime(2026, 3, 1, 8, 0)  # noqa: DTZ001
        assert first.end_date is None
        assert first.is_permanent
        assert first.has_explicit_start

        assert second.start_date is None
        assert second.end_date == dt.datetime(2026, 12, 31, 23, 59)  # noqa: DTZ001
        assert not second.is_permanent
        assert not second.has_explicit_start

        assert third.start_date == dt.datetime(2026, 6, 1, 9, 0)  # noqa: DTZ001
        assert third.end_date == dt.datetime(2027, 6, 1, 9, 0)  # noqa: DTZ001
        assert not third.is_permanent
        assert third.has_explicit_start

    async def test_get_fingerprints_feeds_the_list_position_back_as_the_cursor(
        self, patched_connect
    ) -> None:
        # Reproduction on SN478_PV53: fingerprints in slots 0-2, slot 1
        # deleted. The lock answers "the next entry after position N", so
        # counting 0, 1, 2 listed the entry at position 3 twice.
        client, fake, key = await self._connected(patched_connect)
        aes = hex_key_to_bytes(key.aesKeyStr)
        by_position = {
            0: bytes.fromhex("0601640600013299e87a000000010100006301010000"),
            1: bytes.fromhex("0601640600033299e8a2000200010100006301010000"),
        }
        end_of_list = bytes.fromhex("06016406ffff")
        requested: list[int] = []

        def lock(frame: Frame) -> Frame | None:
            if frame.command == cmd.CMD_CHECK_ADMIN:
                return _resp_frame(key, cmd.CMD_CHECK_ADMIN, _check_admin_plain())
            if frame.command == cmd.CMD_CHECK_RANDOM:
                return _resp_frame(key, cmd.CMD_CHECK_RANDOM, _status_plain(cmd.CMD_CHECK_RANDOM))
            if frame.command != cmd.CMD_MANAGE_FINGERPRINT:
                return None
            cursor = int.from_bytes(aes_decrypt(frame.data, aes)[1:3], "big")
            requested.append(cursor)
            # "Next entry after N": the first stored entry whose position is past it.
            for reply in by_position.values():
                if int.from_bytes(reply[4:6], "big") > cursor:
                    return _resp_frame(key, cmd.CMD_MANAGE_FINGERPRINT, reply)
            return _resp_frame(key, cmd.CMD_MANAGE_FINGERPRINT, end_of_list)

        fake.responder = lock

        entries = await client.get_fingerprints()

        assert requested == [0, 1, 3]
        assert [e.fingerprint_id for e in entries] == [
            bytes.fromhex("3299e87a"),
            bytes.fromhex("3299e8a2"),
        ]
        assert len({e.fingerprint_id for e in entries}) == len(entries)

    async def test_get_fingerprints_stops_when_the_position_does_not_advance(
        self, patched_connect
    ) -> None:
        # A firmware that re-echoes the last entry must not be listed twice
        # nor loop until the safety cap.
        client, fake, key = await self._connected(patched_connect)
        entry = bytes.fromhex("0601640600033299e8a2000200010100006301010000")
        fake.reply_for_next = [
            _resp_frame(key, cmd.CMD_CHECK_ADMIN, _check_admin_plain()),
            _resp_frame(key, cmd.CMD_CHECK_RANDOM, _status_plain(cmd.CMD_CHECK_RANDOM)),
            _resp_frame(key, cmd.CMD_MANAGE_FINGERPRINT, entry),
            _resp_frame(key, cmd.CMD_MANAGE_FINGERPRINT, entry),
        ]

        entries = await client.get_fingerprints()

        assert [e.fingerprint_id for e in entries] == [bytes.fromhex("3299e8a2")]

    async def test_get_fingerprints_empty_list(self, patched_connect) -> None:
        client, fake, key = await self._connected(patched_connect)
        fake.reply_for_next = [
            _resp_frame(key, cmd.CMD_CHECK_ADMIN, _check_admin_plain()),
            _resp_frame(key, cmd.CMD_CHECK_RANDOM, _status_plain(cmd.CMD_CHECK_RANDOM)),
            _resp_frame(key, cmd.CMD_MANAGE_FINGERPRINT, _FINGERPRINT_END_OF_LIST),
        ]

        entries = await client.get_fingerprints()

        assert entries == []

    async def test_get_fingerprints_empty_list_matches_captured_hardware_bytes(
        self, patched_connect
    ) -> None:
        # Regression: this exact plaintext, captured from a lock with zero
        # enrolled fingerprints, used to raise "payload too short".
        client, fake, key = await self._connected(patched_connect)
        captured_plain = bytes.fromhex("06016406ffff")
        fake.reply_for_next = [
            _resp_frame(key, cmd.CMD_CHECK_ADMIN, _check_admin_plain()),
            _resp_frame(key, cmd.CMD_CHECK_RANDOM, _status_plain(cmd.CMD_CHECK_RANDOM)),
            _resp_frame(key, cmd.CMD_MANAGE_FINGERPRINT, captured_plain),
        ]

        entries = await client.get_fingerprints()

        assert entries == []

    async def test_get_fingerprints_admin_check_rejected_raises(self, patched_connect) -> None:
        client, fake, key = await self._connected(patched_connect)
        fake.reply_for_next = [
            _resp_frame(
                key,
                cmd.CMD_CHECK_ADMIN,
                _status_plain(cmd.CMD_CHECK_ADMIN, cmd.RESPONSE_FAILED) + b"\xff",
            )
        ]
        with pytest.raises(TTLockError, match="Failed to authorize as admin"):
            await client.get_fingerprints()

    async def test_get_fingerprints_rejected_mid_scan_raises(self, patched_connect) -> None:
        # A genuine FAILED partway through must not be swallowed into a
        # silently-truncated list - the caller needs to know the scan
        # didn't complete.
        client, fake, key = await self._connected(patched_connect)
        first_entry = _fingerprint_entry_plain(
            position=1,
            fingerprint_id=bytes([0x00, 0x00, 0x00, 0x2A]),
            slot=1,
            start=cmd.START_DATE_SENTINEL,
            end=cmd.END_DATE_SENTINEL,
        )
        fake.reply_for_next = [
            _resp_frame(key, cmd.CMD_CHECK_ADMIN, _check_admin_plain()),
            _resp_frame(key, cmd.CMD_CHECK_RANDOM, _status_plain(cmd.CMD_CHECK_RANDOM)),
            _resp_frame(key, cmd.CMD_MANAGE_FINGERPRINT, first_entry),
            _resp_frame(
                key,
                cmd.CMD_MANAGE_FINGERPRINT,
                bytes([cmd.CMD_MANAGE_FINGERPRINT, cmd.RESPONSE_FAILED, 0x02]),
            ),
        ]
        with pytest.raises(TTLockError, match="Failed to get_fingerprints"):
            await client.get_fingerprints()

    async def test_get_fingerprints_credential_not_found_raises_clearly(
        self, patched_connect
    ) -> None:
        client, fake, key = await self._connected(patched_connect)
        fake.reply_for_next = [
            _resp_frame(key, cmd.CMD_CHECK_ADMIN, _check_admin_plain()),
            _resp_frame(key, cmd.CMD_CHECK_RANDOM, _status_plain(cmd.CMD_CHECK_RANDOM)),
            _resp_frame(
                key,
                cmd.CMD_MANAGE_FINGERPRINT,
                bytes([cmd.CMD_MANAGE_FINGERPRINT, cmd.RESPONSE_FAILED, 0x1A]),
            ),
        ]
        with pytest.raises(TTLockError, match="credential not found"):
            await client.get_fingerprints()

    async def test_get_fingerprints_exceeds_safety_cap_raises(
        self, patched_connect, monkeypatch
    ) -> None:
        monkeypatch.setattr(fingerprint_manager_mod, "_MAX_FINGERPRINT_ENTRIES", 2)
        client, fake, key = await self._connected(patched_connect)

        def entry(position: int) -> bytes:
            return _fingerprint_entry_plain(
                position=position,
                fingerprint_id=bytes([0x00, 0x00, 0x00, 0x2A]),
                slot=1,
                start=cmd.START_DATE_SENTINEL,
                end=cmd.END_DATE_SENTINEL,
            )

        fake.reply_for_next = [
            _resp_frame(key, cmd.CMD_CHECK_ADMIN, _check_admin_plain()),
            _resp_frame(key, cmd.CMD_CHECK_RANDOM, _status_plain(cmd.CMD_CHECK_RANDOM)),
            _resp_frame(key, cmd.CMD_MANAGE_FINGERPRINT, entry(1)),
            _resp_frame(key, cmd.CMD_MANAGE_FINGERPRINT, entry(2)),
        ]
        with pytest.raises(TTLockError, match="exceeded safety cap"):
            await client.get_fingerprints()

    async def test_get_cards_mixed_permanent_and_timed(self, patched_connect) -> None:
        client, fake, key = await self._connected(patched_connect)
        # Mirrors the real captures: a permanent card and a timed one, both
        # with a synthetic card id substituted for the real one.
        permanent = _card_entry_plain(
            position=1,
            card_id=bytes([0x11, 0x22, 0x33, 0x44]),
            start=cmd.START_DATE_SENTINEL,
            end=cmd.END_DATE_SENTINEL,
        )
        timed = _card_entry_plain(
            position=2,
            card_id=bytes([0x11, 0x22, 0x33, 0x45]),
            start=cmd.START_DATE_SENTINEL,
            end=bytes([29, 9, 29, 20, 42]),
        )
        fake.reply_for_next = [
            _resp_frame(key, cmd.CMD_CHECK_ADMIN, _check_admin_plain()),
            _resp_frame(key, cmd.CMD_CHECK_RANDOM, _status_plain(cmd.CMD_CHECK_RANDOM)),
            _resp_frame(key, cmd.CMD_MANAGE_IC_CARD, permanent),
            _resp_frame(key, cmd.CMD_MANAGE_IC_CARD, timed),
            _resp_frame(key, cmd.CMD_MANAGE_IC_CARD, _CARD_END_OF_LIST),
        ]

        entries = await client.get_cards()

        assert len(entries) == 2
        first, second = entries

        assert first.card_id == bytes([0x11, 0x22, 0x33, 0x44])
        assert first.start_date is None
        assert first.end_date is None
        assert first.is_permanent

        assert second.card_id == bytes([0x11, 0x22, 0x33, 0x45])
        assert second.start_date is None
        assert second.end_date == dt.datetime(2029, 9, 29, 20, 42)  # noqa: DTZ001
        assert not second.is_permanent

    async def test_get_cards_empty_list(self, patched_connect) -> None:
        client, fake, key = await self._connected(patched_connect)
        fake.reply_for_next = [
            _resp_frame(key, cmd.CMD_CHECK_ADMIN, _check_admin_plain()),
            _resp_frame(key, cmd.CMD_CHECK_RANDOM, _status_plain(cmd.CMD_CHECK_RANDOM)),
            _resp_frame(key, cmd.CMD_MANAGE_IC_CARD, _CARD_END_OF_LIST),
        ]

        entries = await client.get_cards()

        assert entries == []

    async def test_get_cards_end_of_list_matches_captured_hardware_bytes(
        self, patched_connect
    ) -> None:
        # Real capture of the end-of-list marker following a lock's one
        # enrolled card: data = `55 01 ff ff`. The same marker shape at
        # index 0 (zero enrolled cards) is also confirmed on hardware -
        # see test_get_cards_empty_list.
        client, fake, key = await self._connected(patched_connect)
        captured_plain = bytes([cmd.CMD_MANAGE_IC_CARD, cmd.RESPONSE_SUCCESS]) + bytes.fromhex(
            "5501ffff"
        )
        fake.reply_for_next = [
            _resp_frame(key, cmd.CMD_CHECK_ADMIN, _check_admin_plain()),
            _resp_frame(key, cmd.CMD_CHECK_RANDOM, _status_plain(cmd.CMD_CHECK_RANDOM)),
            _resp_frame(key, cmd.CMD_MANAGE_IC_CARD, captured_plain),
        ]

        entries = await client.get_cards()

        assert entries == []

    async def test_get_cards_admin_check_rejected_raises(self, patched_connect) -> None:
        client, fake, key = await self._connected(patched_connect)
        fake.reply_for_next = [
            _resp_frame(
                key,
                cmd.CMD_CHECK_ADMIN,
                _status_plain(cmd.CMD_CHECK_ADMIN, cmd.RESPONSE_FAILED) + b"\xff",
            )
        ]
        with pytest.raises(TTLockError, match="Failed to authorize as admin"):
            await client.get_cards()

    async def test_get_cards_rejected_mid_scan_raises(self, patched_connect) -> None:
        client, fake, key = await self._connected(patched_connect)
        first_entry = _card_entry_plain(
            position=1,
            card_id=bytes([0x11, 0x22, 0x33, 0x44]),
            start=cmd.START_DATE_SENTINEL,
            end=cmd.END_DATE_SENTINEL,
        )
        fake.reply_for_next = [
            _resp_frame(key, cmd.CMD_CHECK_ADMIN, _check_admin_plain()),
            _resp_frame(key, cmd.CMD_CHECK_RANDOM, _status_plain(cmd.CMD_CHECK_RANDOM)),
            _resp_frame(key, cmd.CMD_MANAGE_IC_CARD, first_entry),
            _resp_frame(
                key,
                cmd.CMD_MANAGE_IC_CARD,
                bytes([cmd.CMD_MANAGE_IC_CARD, cmd.RESPONSE_FAILED, 0x02]),
            ),
        ]
        with pytest.raises(TTLockError, match="Failed to get_cards"):
            await client.get_cards()

    async def test_get_cards_feeds_the_list_position_back_as_the_cursor(
        self, patched_connect
    ) -> None:
        # Reproduced on SN484_PV53: cards 000f4241-000f4243 added, the middle
        # one deleted; counting 0, 1, 2 listed 000f4243 twice. The replies
        # below are CONSTRUCTED from the confirmed list layout, not captured
        # (the card listing does not log plaintext, so card ids stay out of
        # logs). The fake lock answers "the next entry after position N".
        client, fake, key = await self._connected(patched_connect)
        aes = hex_key_to_bytes(key.aesKeyStr)
        stored = [
            _card_entry_plain(
                position=1,
                card_id=bytes.fromhex("000f4241"),
                start=cmd.START_DATE_SENTINEL,
                end=cmd.END_DATE_SENTINEL,
            ),
            # Position 2 (000f4242) was deleted.
            _card_entry_plain(
                position=3,
                card_id=bytes.fromhex("000f4243"),
                start=cmd.START_DATE_SENTINEL,
                end=cmd.END_DATE_SENTINEL,
            ),
        ]
        requested: list[int] = []

        def lock(frame: Frame) -> Frame | None:
            if frame.command == cmd.CMD_CHECK_ADMIN:
                return _resp_frame(key, cmd.CMD_CHECK_ADMIN, _check_admin_plain())
            if frame.command == cmd.CMD_CHECK_RANDOM:
                return _resp_frame(key, cmd.CMD_CHECK_RANDOM, _status_plain(cmd.CMD_CHECK_RANDOM))
            if frame.command != cmd.CMD_MANAGE_IC_CARD:
                return None
            cursor = int.from_bytes(aes_decrypt(frame.data, aes)[1:3], "big")
            requested.append(cursor)
            for reply in stored:
                if int.from_bytes(reply[4:6], "big") > cursor:
                    return _resp_frame(key, cmd.CMD_MANAGE_IC_CARD, reply)
            return _resp_frame(key, cmd.CMD_MANAGE_IC_CARD, _CARD_END_OF_LIST)

        fake.responder = lock

        entries = await client.get_cards()

        assert requested == [0, 1, 3]
        assert [e.card_id for e in entries] == [
            bytes.fromhex("000f4241"),
            bytes.fromhex("000f4243"),
        ]

    async def test_get_cards_stops_when_the_position_does_not_advance(
        self, patched_connect
    ) -> None:
        # A lock that re-echoes the last entry must not list it twice nor
        # loop until the safety cap.
        client, fake, key = await self._connected(patched_connect)
        entry = _card_entry_plain(
            position=3,
            card_id=bytes.fromhex("000f4243"),
            start=cmd.START_DATE_SENTINEL,
            end=cmd.END_DATE_SENTINEL,
        )
        fake.reply_for_next = [
            _resp_frame(key, cmd.CMD_CHECK_ADMIN, _check_admin_plain()),
            _resp_frame(key, cmd.CMD_CHECK_RANDOM, _status_plain(cmd.CMD_CHECK_RANDOM)),
            _resp_frame(key, cmd.CMD_MANAGE_IC_CARD, entry),
            _resp_frame(key, cmd.CMD_MANAGE_IC_CARD, entry),
        ]

        entries = await client.get_cards()

        assert [e.card_id for e in entries] == [bytes.fromhex("000f4243")]

    async def test_get_cards_exceeds_safety_cap_raises(self, patched_connect, monkeypatch) -> None:
        monkeypatch.setattr(card_manager_mod, "_MAX_CARD_ENTRIES", 2)
        client, fake, key = await self._connected(patched_connect)

        def entry(position: int) -> bytes:
            return _card_entry_plain(
                position=position,
                card_id=bytes([0x11, 0x22, 0x33, 0x44]),
                start=cmd.START_DATE_SENTINEL,
                end=cmd.END_DATE_SENTINEL,
            )

        fake.reply_for_next = [
            _resp_frame(key, cmd.CMD_CHECK_ADMIN, _check_admin_plain()),
            _resp_frame(key, cmd.CMD_CHECK_RANDOM, _status_plain(cmd.CMD_CHECK_RANDOM)),
            _resp_frame(key, cmd.CMD_MANAGE_IC_CARD, entry(1)),
            _resp_frame(key, cmd.CMD_MANAGE_IC_CARD, entry(2)),
        ]
        with pytest.raises(TTLockError, match="exceeded safety cap"):
            await client.get_cards()

    async def test_get_lock_sound_with_volume(self, patched_connect) -> None:
        # Layout from the SDK's audioManage parser: [battery][op=1][sound][volume].
        client, fake, key = await self._connected(patched_connect)
        fake.reply_for_next = [
            _resp_frame(key, cmd.CMD_CHECK_ADMIN, _check_admin_plain()),
            _resp_frame(key, cmd.CMD_CHECK_RANDOM, _status_plain(cmd.CMD_CHECK_RANDOM)),
            _resp_frame(
                key,
                cmd.CMD_SET_LOCK_SOUND,
                _status_plain(cmd.CMD_SET_LOCK_SOUND) + bytes([0x5A, 0x01, 0x01, 0x03]),
            ),
        ]
        sound = await client.get_lock_sound()
        assert sound.enabled
        assert sound.volume is LockVolume.MEDIUM

    async def test_get_lock_sound_off_without_volume(self, patched_connect) -> None:
        client, fake, key = await self._connected(patched_connect)
        fake.reply_for_next = [
            _resp_frame(key, cmd.CMD_CHECK_ADMIN, _check_admin_plain()),
            _resp_frame(key, cmd.CMD_CHECK_RANDOM, _status_plain(cmd.CMD_CHECK_RANDOM)),
            _resp_frame(
                key,
                cmd.CMD_SET_LOCK_SOUND,
                _status_plain(cmd.CMD_SET_LOCK_SOUND) + bytes([0x5A, 0x01, 0x00]),
            ),
        ]
        sound = await client.get_lock_sound()
        assert not sound.enabled
        assert sound.volume is None

    async def test_get_lock_sound_rejected_raises(self, patched_connect) -> None:
        client, fake, key = await self._connected(patched_connect)
        fake.reply_for_next = [
            _resp_frame(key, cmd.CMD_CHECK_ADMIN, _check_admin_plain()),
            _resp_frame(key, cmd.CMD_CHECK_RANDOM, _status_plain(cmd.CMD_CHECK_RANDOM)),
            _resp_frame(
                key,
                cmd.CMD_SET_LOCK_SOUND,
                _status_plain(cmd.CMD_SET_LOCK_SOUND, cmd.RESPONSE_FAILED) + b"\x02",
            ),
        ]
        with pytest.raises(TTLockError, match="Failed to get_lock_sound"):
            await client.get_lock_sound()

    async def test_get_lock_sound_admin_check_rejected_raises(self, patched_connect) -> None:
        client, fake, key = await self._connected(patched_connect)
        fake.reply_for_next = [
            _resp_frame(
                key,
                cmd.CMD_CHECK_ADMIN,
                _status_plain(cmd.CMD_CHECK_ADMIN, cmd.RESPONSE_FAILED) + b"\xff",
            )
        ]
        with pytest.raises(TTLockError, match="Failed to authorize as admin"):
            await client.get_lock_sound()

    async def test_set_lock_sound_on(self, patched_connect) -> None:
        client, fake, key = await self._connected(patched_connect)
        fake.reply_for_next = [
            _resp_frame(key, cmd.CMD_CHECK_ADMIN, _check_admin_plain()),
            _resp_frame(key, cmd.CMD_CHECK_RANDOM, _status_plain(cmd.CMD_CHECK_RANDOM)),
            _resp_frame(key, cmd.CMD_SET_LOCK_SOUND, _status_plain(cmd.CMD_SET_LOCK_SOUND)),
        ]
        await client.set_lock_sound(enabled=True)

    async def test_set_lock_sound_rejected_raises(self, patched_connect) -> None:
        client, fake, key = await self._connected(patched_connect)
        fake.reply_for_next = [
            _resp_frame(key, cmd.CMD_CHECK_ADMIN, _check_admin_plain()),
            _resp_frame(key, cmd.CMD_CHECK_RANDOM, _status_plain(cmd.CMD_CHECK_RANDOM)),
            _resp_frame(
                key,
                cmd.CMD_SET_LOCK_SOUND,
                _status_plain(cmd.CMD_SET_LOCK_SOUND, cmd.RESPONSE_FAILED),
            ),
        ]
        with pytest.raises(TTLockError, match="Failed to set_lock_sound"):
            await client.set_lock_sound(enabled=False)

    async def test_set_lock_sound_admin_check_rejected_raises(self, patched_connect) -> None:
        client, fake, key = await self._connected(patched_connect)
        fake.reply_for_next = [
            _resp_frame(
                key,
                cmd.CMD_CHECK_ADMIN,
                _status_plain(cmd.CMD_CHECK_ADMIN, cmd.RESPONSE_FAILED) + b"\xff",
            )
        ]
        with pytest.raises(TTLockError, match="Failed to authorize as admin"):
            await client.set_lock_sound(enabled=True)

    async def test_admin_handshake_rejects_a_key_with_no_admin_password(
        self, patched_connect
    ) -> None:
        # Guards a raw ValueError leak: adminPs is "" on a key that never
        # carried one, and int("") inside payload_check_admin must not
        # escape as a bare ValueError - the public contract is TTLockError.
        client, fake, key = await self._connected(patched_connect)
        key.userType = ""
        key.adminPs = ""

        with pytest.raises(TTLockError, match="Failed to authorize as admin"):
            await client.add_passcode("1234")
        assert fake.written == []

    async def test_admin_handshake_accepts_an_admin_password_without_a_user_type(
        self, patched_connect
    ) -> None:
        # A key built locally instead of pulled from the cloud carries the
        # admin password but no `userType`, and the firmware verifies the
        # password, not that field.
        client, fake, key = await self._connected(patched_connect)
        key.userType = ""
        fake.reply_for_next = [
            _resp_frame(key, cmd.CMD_CHECK_ADMIN, _check_admin_plain()),
            _resp_frame(key, cmd.CMD_CHECK_RANDOM, _status_plain(cmd.CMD_CHECK_RANDOM)),
            _resp_frame(
                key,
                cmd.CMD_MANAGE_KEYBOARD_PASSWORD,
                _status_plain(cmd.CMD_MANAGE_KEYBOARD_PASSWORD),
            ),
        ]
        await client.add_passcode("1234")

    async def test_set_lock_sound_check_random_rejected_raises(self, patched_connect) -> None:
        client, fake, key = await self._connected(patched_connect)
        fake.reply_for_next = [
            _resp_frame(key, cmd.CMD_CHECK_ADMIN, _check_admin_plain()),
            _resp_frame(
                key,
                cmd.CMD_CHECK_RANDOM,
                _status_plain(cmd.CMD_CHECK_RANDOM, cmd.RESPONSE_FAILED),
            ),
        ]
        with pytest.raises(TTLockError, match="Failed to check_random"):
            await client.set_lock_sound(enabled=True)

    async def test_set_lock_volume(self, patched_connect) -> None:
        client, fake, key = await self._connected(patched_connect)
        fake.reply_for_next = [
            _resp_frame(key, cmd.CMD_CHECK_ADMIN, _check_admin_plain()),
            _resp_frame(key, cmd.CMD_CHECK_RANDOM, _status_plain(cmd.CMD_CHECK_RANDOM)),
            _resp_frame(key, cmd.CMD_SET_LOCK_SOUND, _status_plain(cmd.CMD_SET_LOCK_SOUND)),
        ]
        await client.set_lock_volume(3)

    async def test_set_lock_volume_rejected_raises(self, patched_connect) -> None:
        client, fake, key = await self._connected(patched_connect)
        fake.reply_for_next = [
            _resp_frame(key, cmd.CMD_CHECK_ADMIN, _check_admin_plain()),
            _resp_frame(key, cmd.CMD_CHECK_RANDOM, _status_plain(cmd.CMD_CHECK_RANDOM)),
            _resp_frame(
                key,
                cmd.CMD_SET_LOCK_SOUND,
                _status_plain(cmd.CMD_SET_LOCK_SOUND, cmd.RESPONSE_FAILED),
            ),
        ]
        with pytest.raises(TTLockError, match="Failed to set_lock_volume"):
            await client.set_lock_volume(3)

    async def test_set_lock_volume_admin_check_rejected_raises(self, patched_connect) -> None:
        client, fake, key = await self._connected(patched_connect)
        fake.reply_for_next = [
            _resp_frame(
                key,
                cmd.CMD_CHECK_ADMIN,
                _status_plain(cmd.CMD_CHECK_ADMIN, cmd.RESPONSE_FAILED) + b"\xff",
            )
        ]
        with pytest.raises(TTLockError, match="Failed to authorize as admin"):
            await client.set_lock_volume(3)

    async def test_set_lock_volume_rejects_out_of_range_before_any_exchange(
        self, patched_connect
    ) -> None:
        client, fake, _key = await self._connected(patched_connect)
        with pytest.raises(ValueError, match="1-5"):
            await client.set_lock_volume(max(LockVolume) + 1)
        assert fake.written == []


class TestDeviceInfo:
    """`get_device_info` reads plain GATT text - no TTLock frame involved."""

    async def _connected(self, patched_connect):
        key = make_virtual_key()
        client = TTLockClient(key, device=MagicMock(), keep_alive_after_command=0)
        fake = FakeBleakClient(key)
        patched_connect(fake)
        await client.connect()
        return client, fake

    async def test_reads_confirmed_fields_leaves_unconfirmed_ones_none(
        self, patched_connect
    ) -> None:
        client, fake = await self._connected(patched_connect)
        fake.char_values = {
            DEVICE_INFO_MANUFACTURER_CHAR: b"Sciener",
            DEVICE_INFO_MODEL_CHAR: b"SN484",
            DEVICE_INFO_HARDWARE_REVISION_CHAR: b"1.2",
            DEVICE_INFO_FIRMWARE_REVISION_CHAR: b"6.5.08.230228",
        }
        fake.missing_chars = {
            DEVICE_INFO_SERIAL_NUMBER_CHAR,
            DEVICE_INFO_SOFTWARE_REVISION_CHAR,
        }

        info = await client.get_device_info()

        assert info.manufacturer == "Sciener"
        assert info.model == "SN484"
        assert info.hardware_revision == "1.2"
        assert info.firmware_revision == "6.5.08.230228"
        assert info.serial_number is None
        assert info.software_revision is None

    async def test_no_device_info_service_leaves_everything_none(self, patched_connect) -> None:
        client, fake = await self._connected(patched_connect)
        fake.missing_chars = {
            DEVICE_INFO_MANUFACTURER_CHAR,
            DEVICE_INFO_MODEL_CHAR,
            DEVICE_INFO_SERIAL_NUMBER_CHAR,
            DEVICE_INFO_HARDWARE_REVISION_CHAR,
            DEVICE_INFO_FIRMWARE_REVISION_CHAR,
            DEVICE_INFO_SOFTWARE_REVISION_CHAR,
        }

        info = await client.get_device_info()

        assert info == DeviceInfo()

    async def test_null_padded_value_is_stripped(self, patched_connect) -> None:
        client, fake = await self._connected(patched_connect)
        fake.char_values = {DEVICE_INFO_MODEL_CHAR: b"SN484\x00\x00\x00"}
        fake.missing_chars = {
            DEVICE_INFO_MANUFACTURER_CHAR,
            DEVICE_INFO_SERIAL_NUMBER_CHAR,
            DEVICE_INFO_HARDWARE_REVISION_CHAR,
            DEVICE_INFO_FIRMWARE_REVISION_CHAR,
            DEVICE_INFO_SOFTWARE_REVISION_CHAR,
        }

        info = await client.get_device_info()

        assert info.model == "SN484"

    async def test_all_null_value_reads_as_none_not_empty_string(self, patched_connect) -> None:
        client, fake = await self._connected(patched_connect)
        fake.char_values = {DEVICE_INFO_MODEL_CHAR: b"\x00\x00\x00"}
        fake.missing_chars = {
            DEVICE_INFO_MANUFACTURER_CHAR,
            DEVICE_INFO_SERIAL_NUMBER_CHAR,
            DEVICE_INFO_HARDWARE_REVISION_CHAR,
            DEVICE_INFO_FIRMWARE_REVISION_CHAR,
            DEVICE_INFO_SOFTWARE_REVISION_CHAR,
        }

        info = await client.get_device_info()

        assert info.model is None

    async def test_missing_characteristic_is_logged_without_a_traceback(
        self, patched_connect, caplog
    ) -> None:
        client, fake = await self._connected(patched_connect)
        fake.missing_chars = {DEVICE_INFO_SERIAL_NUMBER_CHAR}

        with caplog.at_level("DEBUG", logger="ttlock_ble"):
            info = await client.get_device_info()

        assert info.serial_number is None
        records = [r for r in caplog.records if DEVICE_INFO_SERIAL_NUMBER_CHAR in r.getMessage()]
        assert [r.getMessage() for r in records] == [
            f"GATT characteristic {DEVICE_INFO_SERIAL_NUMBER_CHAR} is not exposed by this lock"
        ]
        assert records[0].exc_info is None

    async def test_unreadable_characteristic_keeps_the_traceback(
        self, patched_connect, caplog
    ) -> None:
        client, fake = await self._connected(patched_connect)
        fake.unreadable_chars = {DEVICE_INFO_MODEL_CHAR}

        with caplog.at_level("DEBUG", logger="ttlock_ble"):
            info = await client.get_device_info()

        assert info.model is None
        records = [r for r in caplog.records if DEVICE_INFO_MODEL_CHAR in r.getMessage()]
        assert len(records) == 1
        assert records[0].exc_info is not None


class TestDeviceFeatures:
    async def _connected(self, patched_connect):
        key = make_virtual_key()
        client = TTLockClient(key, device=MagicMock(), keep_alive_after_command=0)
        fake = FakeBleakClient(key)
        patched_connect(fake)
        await client.connect()
        return client, fake, key

    async def test_get_device_features(self, patched_connect) -> None:
        client, fake, key = await self._connected(patched_connect)
        fake.reply_for_next = [
            _resp_frame(key, cmd.CMD_CHECK_ADMIN, _check_admin_plain()),
            _resp_frame(key, cmd.CMD_CHECK_RANDOM, _status_plain(cmd.CMD_CHECK_RANDOM)),
            _resp_frame(
                key,
                cmd.CMD_SEARCH_DEVICE_FEATURE,
                _status_plain(cmd.CMD_SEARCH_DEVICE_FEATURE)
                + bytes([0x5A])
                + bytes.fromhex("754cf5f7")
                + bytes.fromhex("00000804"),
            ),
        ]
        features = await client.get_device_features()
        assert features.battery == 0x5A
        assert features.supports(LockFeature.PASSAGE_MODE)
        assert features.supports(LockFeature.SOUND_VOLUME_AND_LANGUAGE_SETTING)
        assert not features.supports(LockFeature.LAMP)

    async def test_rejected_raises(self, patched_connect) -> None:
        client, fake, key = await self._connected(patched_connect)
        fake.reply_for_next = [
            _resp_frame(key, cmd.CMD_CHECK_ADMIN, _check_admin_plain()),
            _resp_frame(key, cmd.CMD_CHECK_RANDOM, _status_plain(cmd.CMD_CHECK_RANDOM)),
            _resp_frame(
                key,
                cmd.CMD_SEARCH_DEVICE_FEATURE,
                _status_plain(cmd.CMD_SEARCH_DEVICE_FEATURE, cmd.RESPONSE_FAILED) + b"\x02",
            ),
        ]
        with pytest.raises(TTLockError, match="Failed to get_device_features"):
            await client.get_device_features()

    async def test_admin_check_rejected_raises(self, patched_connect) -> None:
        client, fake, key = await self._connected(patched_connect)
        fake.reply_for_next = [
            _resp_frame(
                key,
                cmd.CMD_CHECK_ADMIN,
                _status_plain(cmd.CMD_CHECK_ADMIN, cmd.RESPONSE_FAILED) + b"\xff",
            )
        ]
        with pytest.raises(TTLockError, match="Failed to authorize as admin"):
            await client.get_device_features()


class TestDeviceProperties:
    """`get_device_properties` reads TTLock's own encrypted CMD 0x90, steps 1-6.

    Uses the exact plaintexts confirmed on real hardware, verbatim.
    """

    async def _connected(self, patched_connect):
        key = make_virtual_key()
        client = TTLockClient(key, device=MagicMock(), keep_alive_after_command=0)
        fake = FakeBleakClient(key)
        patched_connect(fake)
        await client.connect()
        return client, fake, key

    async def test_get_device_properties(self, patched_connect) -> None:
        client, fake, key = await self._connected(patched_connect)
        fake.reply_for_next = [
            _resp_frame(key, cmd.CMD_CHECK_ADMIN, _check_admin_plain()),
            _resp_frame(key, cmd.CMD_CHECK_RANDOM, _status_plain(cmd.CMD_CHECK_RANDOM)),
            _resp_frame(
                key,
                cmd.CMD_GET_DEVICE_PROPERTIES,
                bytes.fromhex("9001534e3437385f5056353300"),
            ),
            _resp_frame(key, cmd.CMD_GET_DEVICE_PROPERTIES, bytes.fromhex("9001312e3200")),
            _resp_frame(
                key,
                cmd.CMD_GET_DEVICE_PROPERTIES,
                bytes.fromhex("9001362e342e34332e32343035323900"),
            ),
            _resp_frame(
                key, cmd.CMD_GET_DEVICE_PROPERTIES, bytes.fromhex("9001326236656161653300")
            ),
            _resp_frame(key, cmd.CMD_GET_DEVICE_PROPERTIES, bytes.fromhex("9001bc0d3d554476")),
            _resp_frame(key, cmd.CMD_GET_DEVICE_PROPERTIES, bytes.fromhex("90011a081d172f34")),
        ]

        properties = await client.get_device_properties()

        assert properties.model_variant == "SN478_PV53"
        assert properties.hardware_revision == "1.2"
        assert properties.firmware_version == "6.4.43.240529"
        assert properties.manufacture_date == "2b6eaae3"
        assert properties.mac_address == "76:44:55:3D:0D:BC"
        assert properties.clock_time == dt.datetime(2026, 8, 29, 23, 47, 52)  # noqa: DTZ001 -- lock RTC is naive

    async def test_admin_check_rejected_raises(self, patched_connect) -> None:
        client, fake, key = await self._connected(patched_connect)
        fake.reply_for_next = [
            _resp_frame(
                key,
                cmd.CMD_CHECK_ADMIN,
                _status_plain(cmd.CMD_CHECK_ADMIN, cmd.RESPONSE_FAILED) + b"\xff",
            )
        ]
        with pytest.raises(TTLockError, match="Failed to authorize as admin"):
            await client.get_device_properties()

    async def test_rejected_mid_scan_raises(self, patched_connect) -> None:
        client, fake, key = await self._connected(patched_connect)
        fake.reply_for_next = [
            _resp_frame(key, cmd.CMD_CHECK_ADMIN, _check_admin_plain()),
            _resp_frame(key, cmd.CMD_CHECK_RANDOM, _status_plain(cmd.CMD_CHECK_RANDOM)),
            _resp_frame(
                key,
                cmd.CMD_GET_DEVICE_PROPERTIES,
                bytes.fromhex("9001534e3437385f5056353300"),
            ),
            _resp_frame(
                key,
                cmd.CMD_GET_DEVICE_PROPERTIES,
                bytes([cmd.CMD_GET_DEVICE_PROPERTIES, cmd.RESPONSE_FAILED, 0xFF]),
            ),
        ]
        with pytest.raises(TTLockError, match="Failed to get_device_properties"):
            await client.get_device_properties()


class TestSendFailure:
    async def test_write_failure_is_wrapped_in_ttlock_error(self) -> None:
        key = make_virtual_key()
        client = TTLockClient(key)
        client._transport._client = MagicMock(is_connected=True)
        client._transport._write_char = "w"

        async def _dropped_link(*_a, **_k) -> None:
            raise BleakError("E9:EF:A0:BD:22:1D is not connected")

        client._transport._client.write_gatt_char = _dropped_link  # type: ignore[method-assign]
        frame = Frame.for_lock(key.lockVersion, cmd.CMD_QUERY_STATE, b"")
        with pytest.raises(TTLockError, match="Failed to send frame to lock"):
            await client._transport.exchange(frame, timeout=0.01)


class TestExchangeTimeout:
    async def test_recv_timeout_wrapped(self) -> None:
        key = make_virtual_key()
        client = TTLockClient(key)
        client._transport._client = MagicMock(is_connected=True)
        client._transport._write_char = "w"

        async def _no_write(*_a, **_k) -> None:
            return None

        client._transport._client.write_gatt_char = _no_write  # type: ignore[method-assign]
        frame = Frame.for_lock(key.lockVersion, cmd.CMD_QUERY_STATE, b"")
        with pytest.raises(TTLockError, match="timed out after"):
            await client._transport.exchange(frame, timeout=0.01)


class TestNotifyRouting:
    async def test_notify_dispatches_event_when_not_waiting(self) -> None:
        key = make_virtual_key()
        client = TTLockClient(key)
        events = []
        client.add_event_listener(events.append)
        frame = _resp_frame(key, 0x54, bytes.fromhex("47012a0000"))
        client._transport._on_notify("char", bytearray(frame.build()))
        assert len(events) == 1

    async def test_notify_routes_to_inbox_when_waiting(self) -> None:
        key = make_virtual_key()
        client = TTLockClient(key)
        client._transport._waiting_for_response = 1
        frame = _resp_frame(key, 0x54, bytes.fromhex("47012a0000"))
        client._transport._on_notify("char", bytearray(frame.build()))
        assert client._transport._inbox.qsize() == 1


class TestKeepAlive:
    async def test_unlock_schedules_keep_alive(self, patched_connect) -> None:
        key = make_virtual_key()
        client = TTLockClient(key, device=MagicMock(), keep_alive_after_command=5.0)
        fake = FakeBleakClient(key)
        patched_connect(fake)
        await client.connect()
        fake.reply_for_next = [
            _resp_frame(key, cmd.CMD_CHECK_USER_TIME, _check_user_time_plain()),
            _resp_frame(key, cmd.CMD_UNLOCK, _status_plain(cmd.CMD_UNLOCK)),
        ]
        await client.unlock()
        assert client._keep_alive.task is not None
        # disconnect stops it cleanly.
        await client.disconnect()
        assert client._keep_alive.task is None

    async def test_restart_keep_alive_cancels_previous(self) -> None:
        key = make_virtual_key()
        client = TTLockClient(key, keep_alive_after_command=5.0)
        client._transport._client = MagicMock(is_connected=True)
        client._keep_alive.restart()
        first = client._keep_alive.task
        client._keep_alive.restart()
        assert client._keep_alive.task is not first
        await client._keep_alive.stop()

    async def test_keep_alive_disabled_when_zero(self) -> None:
        client = TTLockClient(make_virtual_key(), keep_alive_after_command=0)
        client._keep_alive.restart()
        assert client._keep_alive.task is None

    async def test_stop_keep_alive_noop_when_none(self) -> None:
        client = TTLockClient(make_virtual_key())
        await client._keep_alive.stop()  # must not raise


class TestContextManager:
    async def test_async_with_connects_and_disconnects(self, patched_connect) -> None:
        key = make_virtual_key()
        client = TTLockClient(key, device=MagicMock(), keep_alive_after_command=0)
        fake = FakeBleakClient(key)
        patched_connect(fake)
        async with client as c:
            assert c.is_connected
        assert fake.disconnected


class TestDispatchNoListeners:
    async def test_push_without_listeners_is_dropped(self) -> None:
        key = make_virtual_key()
        client = TTLockClient(key)
        frame = _resp_frame(key, 0x54, bytes.fromhex("47012a0000"))
        client._dispatch_event(frame)  # no listeners → silent return, must not raise


class TestGetLockTimeError:
    async def test_get_lock_time_parse_error_wrapped(self, patched_connect) -> None:
        key = make_virtual_key()
        client = TTLockClient(key, device=MagicMock(), keep_alive_after_command=0)
        fake = FakeBleakClient(key)
        patched_connect(fake)
        await client.connect()
        # A SUCCESS envelope with a too-short time body makes the parser raise.
        fake.reply_for_next = [
            _resp_frame(key, cmd.CMD_GET_LOCK_TIME, bytes([cmd.CMD_GET_LOCK_TIME, 0x01, 0x1A]))
        ]
        with pytest.raises(TTLockError, match="Failed to read lock time"):
            await client.get_lock_time()


class TestGetOperationLog:
    async def test_keypad_log_debug_output_omits_pin_plaintext_and_hex(
        self, patched_connect, caplog
    ) -> None:
        caplog.set_level(logging.DEBUG, logger="ttlock_ble")
        pin = b"86753091"
        key = make_virtual_key()
        client = TTLockClient(key, device=MagicMock(), keep_alive_after_command=0)
        fake = FakeBleakClient(key)
        patched_connect(fake)
        await client.connect()
        record = bytes([4, 26, 12, 15, 10, 30, 0, 80, len(pin)]) + pin
        plain = bytes([cmd.CMD_GET_OPERATE_LOG, 1])
        plain += (len(record) + 5).to_bytes(2, "big") + (2).to_bytes(2, "big")
        plain += bytes([len(record)]) + record
        fake.reply_for_next = [
            _resp_frame(key, cmd.CMD_GET_OPERATE_LOG, plain),
            _resp_frame(key, cmd.CMD_GET_OPERATE_LOG, bytes([cmd.CMD_GET_OPERATE_LOG, 1, 0, 0])),
        ]
        records = await client.get_operation_log()
        assert len(records) == 1
        assert records[0].password == pin.decode()
        assert pin.decode() not in caplog.text
        assert pin.hex() not in caplog.text

    async def test_empty_first_page_returns_nothing(self, patched_connect) -> None:
        key = make_virtual_key()
        client = TTLockClient(key, device=MagicMock(), keep_alive_after_command=0)
        fake = FakeBleakClient(key)
        patched_connect(fake)
        await client.connect()
        # total_len == 0 → empty page → loop breaks immediately.
        fake.reply_for_next = [
            _resp_frame(
                key, cmd.CMD_GET_OPERATE_LOG, bytes([cmd.CMD_GET_OPERATE_LOG, 0x01, 0x00, 0x00])
            )
        ]
        assert await client.get_operation_log() == []


class TestKeepAliveLoop:
    async def test_keep_alive_loop_polls_then_exits(self, patched_connect) -> None:
        # _fast_sleep makes asyncio.sleep instant, so the loop iterates quickly;
        # the time.monotonic deadline (tiny window) bounds it.
        key = make_virtual_key()
        client = TTLockClient(key, device=MagicMock(), keep_alive_after_command=0.001)
        fake = FakeBleakClient(key)
        patched_connect(fake)
        await client.connect()
        # Each keep-alive poke is a QUERY_STATE exchange; feed a few replies.
        fake.reply_for_next = [
            _resp_frame(
                key, cmd.CMD_QUERY_STATE, bytes([cmd.CMD_QUERY_STATE, 0x01, 0x2C, 0x00, 0x01])
            )
            for _ in range(5)
        ]
        await client._keep_alive.run()
        await client.disconnect()

    async def test_keep_alive_loop_stops_on_exchange_error(self, patched_connect) -> None:
        key = make_virtual_key()
        client = TTLockClient(key, device=MagicMock(), keep_alive_after_command=10.0)
        fake = FakeBleakClient(key)
        patched_connect(fake)
        await client.connect()

        async def _boom(*_a, **_k):
            raise TTLockError("link dropped")

        client._transport.exchange = _boom  # type: ignore[method-assign]
        # Loop catches the TTLockError and returns instead of hanging.
        await client._keep_alive.run()
        await client.disconnect()


class TestFindDevice:
    async def test_find_device_matches_by_mac(self, monkeypatch) -> None:
        key = make_virtual_key()

        target = MagicMock()
        target.address = key.lockMac
        target.name = "DLock-XP"

        class FakeScanner:
            def __init__(self, *, detection_callback) -> None:
                self._cb = detection_callback

            async def __aenter__(self):
                adv = MagicMock(rssi=-50, local_name="DLock-XP")
                self._cb(target, adv)
                return self

            async def __aexit__(self, *_exc) -> None:
                return None

        monkeypatch.setattr(device_finder_mod, "BleakScanner", FakeScanner)
        found = await find_lock_device(key.lockMac, 0.01)
        assert found is target

    async def test_find_device_returns_none_on_timeout(self, monkeypatch) -> None:
        key = make_virtual_key()

        class FakeScanner:
            def __init__(self, *, detection_callback) -> None:
                self._cb = detection_callback

            async def __aenter__(self):
                return self

            async def __aexit__(self, *_exc) -> None:
                return None

        monkeypatch.setattr(device_finder_mod, "BleakScanner", FakeScanner)
        found = await find_lock_device(key.lockMac, 0.01)
        assert found is None


def _check_user_time_plain() -> bytes:
    """Build a CHECK_USER_TIME response the client can parse for psFromLock."""
    # echo, status, then a 4-byte psFromLock token (big-endian).
    return bytes([cmd.CMD_CHECK_USER_TIME, 0x01]) + (0x12345678).to_bytes(4, "big")


def _check_admin_plain() -> bytes:
    """Build a CHECK_ADMIN response the client can parse for its random token."""
    return bytes([cmd.CMD_CHECK_ADMIN, 0x01]) + (0x87654321).to_bytes(4, "big")


def _fingerprint_entry_plain(
    *, position: int, fingerprint_id: bytes, slot: int, start: bytes, end: bytes
) -> bytes:
    """Build one CMD 0x06/0x06 SUCCESS response for a non-empty entry.

    Matches the confirmed wire layout - see
    `parse_fingerprint_list_response`'s docstring.
    """
    data = (
        bytes([0x64, 0x06])
        + position.to_bytes(2, "big")
        + fingerprint_id
        + slot.to_bytes(2, "big")
        + start
        + end
    )
    return bytes([cmd.CMD_MANAGE_FINGERPRINT, cmd.RESPONSE_SUCCESS]) + data


# Real capture from an empty enrollment: SUCCESS, data = [battery][op_echo][0xFF][0xFF].
_FINGERPRINT_END_OF_LIST = bytes(
    [cmd.CMD_MANAGE_FINGERPRINT, cmd.RESPONSE_SUCCESS, 0x64, cmd.CMD_MANAGE_FINGERPRINT, 0xFF, 0xFF]
)


def _card_entry_plain(*, position: int, card_id: bytes, start: bytes, end: bytes) -> bytes:
    """Build one CMD 0x05/0x01 SUCCESS response for a non-empty entry.

    Matches the confirmed wire layout - see `parse_card_list_response`'s
    docstring.
    """
    data = bytes([0x64, 0x01]) + position.to_bytes(2, "big") + card_id + start + end
    return bytes([cmd.CMD_MANAGE_IC_CARD, cmd.RESPONSE_SUCCESS]) + data


# Real capture of the end-of-list marker following a lock's one enrolled
# card: SUCCESS, data = `55 01 ff ff`. The same marker shape at index 0
# (zero enrolled cards) is also confirmed on hardware.
_CARD_END_OF_LIST = bytes([cmd.CMD_MANAGE_IC_CARD, cmd.RESPONSE_SUCCESS, 0x55, 0x01, 0xFF, 0xFF])


@pytest.mark.parametrize("action", ["unlock", "lock"])
@pytest.mark.parametrize("error_type", [LinkLostError, ReplyTimeoutError])
async def test_lost_control_reply_preserves_exact_wire_identity(action, error_type):
    from ttlock_ble.models import LockCommandResult

    key = make_virtual_key()
    client = TTLockClient(key, keep_alive_after_command=0)
    client._check_user_time = AsyncMock(return_value=123)
    failure = error_type("reply lost")
    client._transport.exchange = AsyncMock(side_effect=failure)
    with pytest.raises(error_type) as caught:
        await getattr(client, action)()
    frame = client._transport.exchange.call_args.args[0]
    payload = aes_decrypt(frame.data, hex_key_to_bytes(key.aesKeyStr))
    assert caught.value.command_identity == LockCommandResult(
        uid=key.uid, record_id=int.from_bytes(payload[4:8], "big")
    )
    client._transport.exchange.assert_awaited_once()


async def test_handshake_failure_has_no_control_identity():
    client = TTLockClient(make_virtual_key(), keep_alive_after_command=0)
    failure = LinkLostError("handshake lost")
    client._check_user_time = AsyncMock(side_effect=failure)
    client._transport.exchange = AsyncMock()
    with pytest.raises(LinkLostError) as caught:
        await client.unlock()
    assert caught.value.command_identity is None
    client._transport.exchange.assert_not_awaited()


async def test_rejected_control_reply_carries_no_unconfirmed_identity():
    key = make_virtual_key()
    client = TTLockClient(key, keep_alive_after_command=0)
    client._check_user_time = AsyncMock(return_value=123)
    client._transport.exchange = AsyncMock(
        return_value=_resp_frame(key, cmd.CMD_UNLOCK, bytes([cmd.CMD_UNLOCK, 0]))
    )
    with pytest.raises(TTLockError) as caught:
        await client.unlock()
    assert caught.value.command_identity is None
    client._transport.exchange.assert_awaited_once()
