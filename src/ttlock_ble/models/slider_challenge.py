"""SliderChallenge: the slider puzzle the TTLock cloud asks a person to solve."""

from __future__ import annotations

import base64
import binascii
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Self

if TYPE_CHECKING:
    from collections.abc import Mapping

_PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
_PNG_SIZE_END = 24
_RULER_HEIGHT = 26
_MINOR_TICK = 10
_MAJOR_TICK = 50


@dataclass(frozen=True, slots=True)
class SliderChallenge:
    """One puzzle from `/user/getSliderVerifyImg`: a picture with a marked gap, and its piece.

    The answer is the distance in pixels from the left edge of `background`
    to the left edge of the gap, passed as `x_width` to
    `TTLockCloud.request_login_verification_code`. It is meant to be read
    by a person; the SDK deliberately does not locate the gap.
    """

    background: bytes = field(repr=False)
    piece: bytes = field(repr=False)
    piece_top: int
    background_width: int
    background_height: int
    piece_width: int

    @property
    def max_x_width(self) -> int:
        """Return the largest answer that keeps the piece inside the picture."""
        return self.background_width - self.piece_width

    @classmethod
    def from_cloud(cls, payload: Mapping[str, object]) -> Self:
        """Build a challenge from the cloud's reply, raising `ValueError` if it is unusable."""
        background = _decode_image(payload, "bigImg")
        piece = _decode_image(payload, "smallImg")
        width, height = _png_size(background)
        piece_width, _ = _png_size(piece)
        return cls(
            background=background,
            piece=piece,
            piece_top=int(str(payload.get("yHeight", 0))),
            background_width=width,
            background_height=height,
            piece_width=piece_width,
        )

    def ruler_svg(self) -> str:
        """Return the picture as an SVG with a pixel ruler by the gap, to read the answer off."""
        top = self.piece_top - _RULER_HEIGHT
        if top < 0:
            top = self.piece_top + self.piece_width
        width, height = self.background_width, self.background_height
        ticks = []
        for x in range(0, width, _MINOR_TICK):
            major = x % _MAJOR_TICK == 0
            length = 10 if major else 5
            ticks.append(f"M{x} {top + _RULER_HEIGHT}v-{length}")
        labels = "".join(
            f'<text x="{x + 2}" y="{top + 13}">{x}</text>' for x in range(0, width, _MAJOR_TICK)
        )
        image = base64.b64encode(self.background).decode("ascii")
        return (
            f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" '
            f'viewBox="0 0 {width} {height}">'
            f'<image width="{width}" height="{height}" href="data:image/png;base64,{image}"/>'
            f'<rect y="{top}" width="{width}" height="{_RULER_HEIGHT}" fill="#000" '
            'fill-opacity="0.7"/>'
            f'<path d="{"".join(ticks)}" stroke="#fff" stroke-width="1.5" fill="none"/>'
            f'<g fill="#fff" font-family="sans-serif" font-size="14">{labels}</g>'
            "</svg>"
        )


def _decode_image(payload: Mapping[str, object], name: str) -> bytes:
    value = payload.get(name)
    if not isinstance(value, str) or not value:
        msg = f"Failed to read the slider puzzle: no {name} in the reply"
        raise ValueError(msg)
    try:
        return base64.b64decode(value)
    except binascii.Error as exc:
        msg = f"Failed to read the slider puzzle: {name} is not base64"
        raise ValueError(msg) from exc


def _png_size(image: bytes) -> tuple[int, int]:
    if len(image) < _PNG_SIZE_END or not image.startswith(_PNG_SIGNATURE):
        msg = "Failed to read the slider puzzle: the image is not a PNG"
        raise ValueError(msg)
    return int.from_bytes(image[16:20]), int.from_bytes(image[20:24])
