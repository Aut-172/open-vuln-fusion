from __future__ import annotations

import base64
import unittest

try:
    import cv2
    import numpy as np
except ImportError:  # optional browser/slider extra is not installed
    cv2 = None
    np = None

from vuln_aggregator.slider import SliderMatch, solve_slider


@unittest.skipUnless(cv2 is not None and np is not None, "slider extra is not installed")
class SliderSolverTests(unittest.TestCase):
    def _png(self, image) -> str:
        success, buffer = cv2.imencode(".png", image)
        self.assertTrue(success)
        return base64.b64encode(buffer.tobytes()).decode("ascii")

    def _sample(self):
        rng = np.random.default_rng(7)
        background = cv2.GaussianBlur(
            rng.integers(0, 256, (155, 311, 3), dtype=np.uint8), (3, 3), 0)
        x, y, size = 137, 48, 46
        piece = background[y:y + size, x:x + size].copy()
        target = np.zeros((155, 47, 4), dtype=np.uint8)
        target[y:y + size, :size, :3] = piece
        target[y:y + size, :size, 3] = 255
        return x, y, self._png(target), self._png(cv2.cvtColor(background, cv2.COLOR_BGR2BGRA))

    def test_matches_transparent_puzzle_piece(self) -> None:
        x, y, target, background = self._sample()
        result = solve_slider(target, background)
        self.assertIsInstance(result, SliderMatch)
        self.assertLessEqual(abs(result.x - x), 1)
        self.assertLessEqual(abs(result.y - y), 1)
        self.assertEqual((result.target_width, result.target_height), (46, 46))
        self.assertEqual((result.background_width, result.background_height), (311, 155))
        self.assertGreater(result.score, 0.8)

    def test_accepts_data_uri(self) -> None:
        x, y, target, background = self._sample()
        result = solve_slider(f"data:image/png;base64,{target}",
                              f"data:image/png;base64,{background}")
        self.assertLessEqual(abs(result.x - x), 1)
        self.assertLessEqual(abs(result.y - y), 1)

    def test_rejects_invalid_images(self) -> None:
        x, y, target, background = self._sample()
        with self.assertRaisesRegex(ValueError, "valid base64"):
            solve_slider("not base64", background)
        with self.assertRaisesRegex(ValueError, "could not be decoded"):
            solve_slider(base64.b64encode(b"not an image").decode("ascii"), background)

    def test_rejects_oversized_target(self) -> None:
        x, y, target, background = self._sample()
        oversized = np.zeros((200, 500, 4), dtype=np.uint8)
        oversized[:, :, 3] = 255
        with self.assertRaisesRegex(ValueError, "larger than the background"):
            solve_slider(self._png(oversized), background)


if __name__ == "__main__":
    unittest.main()
