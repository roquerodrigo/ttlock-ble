"""TTLockError: raised by the BLE client when the lock rejects or times out a command."""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from ..models.lock_command_result import LockCommandResult


class TTLockError(RuntimeError):
    """Raised by `TTLockClient` for any BLE-side or protocol-side failure."""

    # Exact identity from the serialized control request, not a success claim.
    command_identity: LockCommandResult | None = None
