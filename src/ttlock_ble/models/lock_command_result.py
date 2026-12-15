"""Identity returned by a successful bolt command acknowledgement."""

from __future__ import annotations

import datetime as dt
from dataclasses import dataclass


@dataclass(frozen=True)
class LockCommandResult:
    """Optional identity fields; short firmware replies carry no identity."""

    uid: int | None = None
    record_id: int | None = None
    lock_time: dt.datetime | None = None

    @classmethod
    def from_payload(cls, data: bytes) -> LockCommandResult:
        """Decode battery, UID, record ID and six local clock fields."""
        if len(data) < 15:
            return cls()
        try:
            timestamp = dt.datetime(2000 + data[9], *data[10:15])  # noqa: DTZ001 -- lock RTC is local
        except ValueError:
            timestamp = None
        return cls(
            uid=int.from_bytes(data[1:5], "big"),
            record_id=int.from_bytes(data[5:9], "big"),
            lock_time=timestamp,
        )
