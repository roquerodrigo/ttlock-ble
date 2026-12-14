"""CloudConnectionError: raised by `TTLockCloud` when the cloud cannot be reached."""

from __future__ import annotations

from .cloud import CloudError


class CloudConnectionError(CloudError):
    """Raised when a request to the TTLock cloud fails before a response arrives."""
