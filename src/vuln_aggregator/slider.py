"""Locate the gap in a jigsaw slider CAPTCHA.

This adapts the local edge/template-matching approach from AntiCAP's
``AntiCAP/modules/slider.py`` (MIT License, Copyright (c) [2025] [81NewArk]).
Only the deterministic OpenCV matching portion is included: images stay
local, and no model download, OCR, remote API, or browser submission happens
here.

MIT License

Copyright (c) [2025] [81NewArk]

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
"""

from __future__ import annotations

import base64
import binascii
from dataclasses import dataclass
import re


@dataclass(frozen=True)
class SliderMatch:
    """Location of the puzzle piece inside the background image."""

    x: int
    y: int
    score: float
    target_width: int
    target_height: int
    background_width: int
    background_height: int


def _dependencies():
    try:
        import cv2
        import numpy as np
    except ImportError as exc:  # pragma: no cover - depends on optional installs
        raise RuntimeError(
            "slider matching requires the optional browser dependencies; "
            'install them with: python -m pip install -e ".[browser]"'
        ) from exc
    return cv2, np


def _decode_image(data: str, name: str, cv2, np):
    if not isinstance(data, str):
        raise ValueError(f"{name} image must be a base64 string")
    payload = data.strip()
    if payload.startswith("data:"):
        _header, separator, payload = payload.partition(",")
        if not separator:
            raise ValueError(f"{name} image data URI has no payload")
    payload = re.sub(r"\s+", "", payload)
    if not payload:
        raise ValueError(f"{name} image is empty")
    try:
        raw = base64.b64decode(payload, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError(f"{name} image is not valid base64") from exc
    image = cv2.imdecode(np.frombuffer(raw, dtype=np.uint8), cv2.IMREAD_UNCHANGED)
    if image is None or image.size == 0:
        raise ValueError(f"{name} image could not be decoded")
    return image


def _crop_to_piece(image, np):
    """Trim a transparent slider strip down to its opaque puzzle piece."""
    if image.ndim != 3 or image.shape[2] != 4:
        return image
    ys, xs = np.nonzero(image[:, :, 3] > 0)
    if not len(xs):
        raise ValueError("slider image is fully transparent")
    top, bottom = int(ys.min()), int(ys.max()) + 1
    left, right = int(xs.min()), int(xs.max()) + 1
    if right - left < 4 or bottom - top < 4:
        raise ValueError("slider image has no usable puzzle piece")
    return image[top:bottom, left:right]


def _to_bgr(image, cv2):
    if image.ndim == 2:
        return cv2.cvtColor(image, cv2.COLOR_GRAY2BGR)
    if image.shape[2] == 4:
        return cv2.cvtColor(image, cv2.COLOR_BGRA2BGR)
    if image.shape[2] == 3:
        return image
    raise ValueError("slider image must have 1, 3, or 4 channels")


def solve_slider(target_base64: str, background_base64: str) -> SliderMatch:
    """Find the puzzle piece's left/top offset in a slider CAPTCHA.

    ``target_base64`` is the slider strip (usually a transparent image holding
    the puzzle piece), and ``background_base64`` is the image with the gap.
    The returned ``x``/``y`` refer to the top-left corner of the cropped piece
    in the background image.  A ``score`` near 1 means a stronger edge match;
    the caller decides whether a failed browser attempt should be retried.
    """

    cv2, np = _dependencies()
    background_raw = _decode_image(background_base64, "background", cv2, np)
    target_raw = _decode_image(target_base64, "target", cv2, np)
    # Web slider images are encoded as BGRA; the alpha channel identifies the
    # piece inside an otherwise transparent strip.
    target_raw = _crop_to_piece(target_raw, np)
    background = _to_bgr(background_raw, cv2)
    target = _to_bgr(target_raw, cv2)

    background_height, background_width = background.shape[:2]
    target_height, target_width = target.shape[:2]
    if target_width > background_width or target_height > background_height:
        raise ValueError("slider target is larger than the background image")

    background_edges = cv2.Canny(cv2.cvtColor(background, cv2.COLOR_BGR2GRAY), 100, 200)
    target_edges = cv2.Canny(cv2.cvtColor(target, cv2.COLOR_BGR2GRAY), 100, 200)
    result = cv2.matchTemplate(
        cv2.cvtColor(background_edges, cv2.COLOR_GRAY2BGR),
        cv2.cvtColor(target_edges, cv2.COLOR_GRAY2BGR),
        cv2.TM_CCOEFF_NORMED,
    )
    _minimum, maximum, _minimum_location, maximum_location = cv2.minMaxLoc(result)
    if maximum != maximum:  # NaN from a degenerate template
        raise ValueError("slider matching produced an invalid score")
    return SliderMatch(
        x=int(maximum_location[0]),
        y=int(maximum_location[1]),
        score=float(maximum),
        target_width=target_width,
        target_height=target_height,
        background_width=background_width,
        background_height=background_height,
    )
