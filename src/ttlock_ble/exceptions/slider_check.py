"""SliderCheckError: the TTLock cloud refused a request over its slider puzzle."""

from __future__ import annotations

from .cloud import CloudError


class SliderCheckError(CloudError):
    """Raised when the cloud answers -3018: the slider puzzle is unsolved or solved wrongly.

    Fetch a new puzzle with `TTLockCloud.get_slider_challenge`, have a
    person solve it and send the request again with their answer.
    """

    def __str__(self) -> str:
        """Name the slider puzzle, which the server's own "Check failed" does not."""
        return "TTLock cloud error: the slider puzzle check failed (-3018)"
