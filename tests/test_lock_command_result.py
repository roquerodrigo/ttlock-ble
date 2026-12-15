from __future__ import annotations

import pytest

from ttlock_ble import LockCommandResult


def test_control_acknowledgement_preserves_record_identity() -> None:
    payload = bytes([80]) + (1234).to_bytes(4, "big") + (9876).to_bytes(4, "big")
    payload += bytes([26, 12, 15, 10, 30, 45])
    result = LockCommandResult.from_payload(payload)
    assert result.uid == 1234
    assert result.record_id == 9876
    assert result.lock_time is not None
    assert result.lock_time.isoformat() == "2026-12-15T10:30:45"
    assert result.lock_time.tzinfo is None


@pytest.mark.parametrize("payload", [b"", bytes([80]), bytes(14)])
def test_short_acknowledgement_does_not_invent_an_identity(payload: bytes) -> None:
    assert LockCommandResult.from_payload(payload) == LockCommandResult()


def test_invalid_clock_does_not_discard_record_identity() -> None:
    payload = bytes([80]) + (1234).to_bytes(4, "big") + (9876).to_bytes(4, "big")
    result = LockCommandResult.from_payload(payload + bytes(6))
    assert result.record_id == 9876
    assert result.lock_time is None
