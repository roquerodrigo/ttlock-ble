"""The slider puzzle: parsing, the ruler rendering, and the cloud calls around it (mocked)."""

from __future__ import annotations

import base64
import xml.etree.ElementTree as ET

import pytest

from tests.test_cloud import FakeResponse, _cloud
from ttlock_ble import CloudError, SliderChallenge, SliderCheckError


def _png(width: int, height: int) -> bytes:
    return (
        b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR" + width.to_bytes(4) + height.to_bytes(4) + bytes(5)
    )


def _payload(piece_top: int = 228) -> dict[str, object]:
    return {
        "bigImg": base64.b64encode(_png(686, 385)).decode(),
        "smallImg": base64.b64encode(_png(80, 80)).decode(),
        "yHeight": piece_top,
    }


class TestSliderChallenge:
    def test_from_cloud(self) -> None:
        challenge = SliderChallenge.from_cloud(_payload())
        assert (challenge.background_width, challenge.background_height) == (686, 385)
        assert (challenge.piece_width, challenge.piece_top) == (80, 228)
        assert challenge.max_x_width == 606

    @pytest.mark.parametrize(
        "broken",
        [
            {"bigImg": None},
            {"smallImg": ""},
            {"bigImg": "abc"},
            {"bigImg": base64.b64encode(b"GIF89a").decode()},
        ],
    )
    def test_from_cloud_rejects_unusable_replies(self, broken: dict[str, object]) -> None:
        with pytest.raises(ValueError, match="Failed to read the slider puzzle"):
            SliderChallenge.from_cloud(_payload() | broken)

    @pytest.mark.parametrize(("piece_top", "ruler_top"), [(228, 202), (0, 80)])
    def test_ruler_svg_keeps_the_ruler_off_the_gap(self, piece_top: int, ruler_top: int) -> None:
        document = SliderChallenge.from_cloud(_payload(piece_top)).ruler_svg()
        svg = ET.fromstring(document)  # noqa: S314  -- parses the SVG the SDK itself just wrote
        assert svg.get("viewBox") == "0 0 686 385"
        ruler = svg.find("{http://www.w3.org/2000/svg}rect")
        assert ruler is not None
        assert ruler.get("y") == str(ruler_top)
        labels = [text.text for text in svg.iter("{http://www.w3.org/2000/svg}text")]
        assert labels == [str(x) for x in range(0, 686, 50)]


class TestCloudSliderCalls:
    async def test_get_slider_challenge(self) -> None:
        cloud, fake = _cloud([FakeResponse(body=_payload())])
        challenge = await cloud.get_slider_challenge("user@example.com")
        assert challenge.max_x_width == 606
        assert str(fake.calls[0]["url"]).endswith("/lock/user/getSliderVerifyImg")
        assert fake.calls[0]["data"]["type"] == "1"  # type: ignore[index]
        assert fake.calls[0]["headers"]["version"] == "2.2"  # type: ignore[index]

    async def test_get_slider_challenge_wraps_unusable_replies(self) -> None:
        cloud, _ = _cloud([FakeResponse(body={})])
        with pytest.raises(CloudError, match="Failed to read the slider puzzle"):
            await cloud.get_slider_challenge("user@example.com")

    async def test_answer_is_sent_as_x_width(self) -> None:
        cloud, fake = _cloud([FakeResponse(body={"errorCode": 0})])
        await cloud.request_login_verification_code("user@example.com", x_width=486)
        assert fake.calls[0]["data"]["xWidth"] == "486"  # type: ignore[index]

    async def test_refusal_raises_slider_check_error(self) -> None:
        body = {"errorCode": -3018, "alert": "Check failed, try again."}
        cloud, _ = _cloud([FakeResponse(body=body)])
        with pytest.raises(SliderCheckError, match="slider puzzle") as caught:
            await cloud.request_login_verification_code("user@example.com")
        assert caught.value.body == body
