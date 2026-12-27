from __future__ import annotations

import base64
import hashlib
import json
import unittest
from unittest.mock import patch

import httpx

try:
    import cv2
    import numpy as np
    from cryptography.hazmat.primitives import padding
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
except ImportError:  # optional login dependencies are not installed
    cv2 = None
    np = None
    padding = None
    Cipher = None
    algorithms = None
    modes = None

from vuln_aggregator.cnnvd_auth import (
    CnnvdCaptchaError,
    login_cnnvd,
    login_with_fallback,
)


def _png(image) -> str:
    success, buffer = cv2.imencode(".png", image)
    if not success:
        raise AssertionError("could not encode test image")
    return base64.b64encode(buffer.tobytes()).decode("ascii")


@unittest.skipUnless(
    cv2 is not None and np is not None and Cipher is not None,
    "slider/cryptography extras are not installed",
)
class CnnvdLoginTests(unittest.TestCase):
    def _captcha(self):
        rng = np.random.default_rng(11)
        background = cv2.GaussianBlur(
            rng.integers(0, 256, (155, 311, 3), dtype=np.uint8), (3, 3), 0)
        x, y, size = 137, 48, 46
        piece = background[y:y + size, x:x + size].copy()
        target = np.zeros((155, 47, 4), dtype=np.uint8)
        target[y:y + size, :size, :3] = piece
        target[y:y + size, :size, 3] = 255
        return x, _png(target), _png(
            cv2.cvtColor(background, cv2.COLOR_BGR2BGRA))

    def _decrypt_point(self, encoded: str, key: str) -> dict:
        decryptor = Cipher(algorithms.AES(key.encode()), modes.ECB()).decryptor()
        padded = decryptor.update(base64.b64decode(encoded)) + decryptor.finalize()
        unpadder = padding.PKCS7(128).unpadder()
        return json.loads((unpadder.update(padded) + unpadder.finalize()).decode())

    def test_api_login_solves_captcha_and_posts_md5_password(self) -> None:
        expected_x, target, background = self._captcha()

        def respond(request: httpx.Request) -> httpx.Response:
            if request.url.path.endswith("/2.0/common/captcha/get"):
                return httpx.Response(200, json={
                    "code": 200,
                    "data": {
                        "imageBase64": target,
                        "originalImageBase64": background,
                        "token": "captcha-token",
                        "secretKey": "0123456789abcdef",
                    },
                })
            if request.url.path.endswith("/2.0/common/captcha/check"):
                payload = json.loads(request.content)
                self.assertEqual(payload["token"], "captcha-token")
                self.assertTrue(payload["clientUid"].startswith("slider-"))
                point = self._decrypt_point(payload["pointJson"], "0123456789abcdef")
                self.assertEqual(point, {"x": expected_x, "y": 5})
                return httpx.Response(200, json={
                    "code": 200,
                    "data": {"token": "verified-token", "captchaVerity": "verity"},
                })
            if request.url.path.endswith("/cnnvdweb/login"):
                payload = json.loads(request.content)
                self.assertEqual(payload["username"], "test@example.com")
                self.assertEqual(payload["password"],
                                 hashlib.md5(b"test-password").hexdigest())
                self.assertEqual(payload["token"], "verified-token")
                self.assertEqual(payload["captchaVerity"], "verity")
                self.assertEqual(payload["loginType"], 1)
                return httpx.Response(200, json={"code": 200, "data": {"token": "login-token"}})
            raise AssertionError(f"unexpected request {request.url}")

        with httpx.Client(transport=httpx.MockTransport(respond)) as client:
            token = login_cnnvd("test@example.com", "test-password", client=client)
        self.assertEqual(token, "login-token")

    def test_captcha_is_retried_before_login(self) -> None:
        _expected_x, target, background = self._captcha()
        checks = 0

        def respond(request: httpx.Request) -> httpx.Response:
            nonlocal checks
            if request.url.path.endswith("/2.0/common/captcha/get"):
                return httpx.Response(200, json={"code": 200, "data": {
                    "imageBase64": target,
                    "originalImageBase64": background,
                    "token": "captcha-token",
                    "secretKey": "0123456789abcdef",
                }})
            if request.url.path.endswith("/2.0/common/captcha/check"):
                checks += 1
                if checks == 1:
                    return httpx.Response(200, json={
                        "code": 500, "message": "验证失败", "data": None})
                return httpx.Response(200, json={
                    "code": 200,
                    "data": {"token": "verified-token", "captchaVerity": "verity"},
                })
            if request.url.path.endswith("/cnnvdweb/login"):
                return httpx.Response(200, json={"code": 200, "data": {"token": "login-token"}})
            raise AssertionError(f"unexpected request {request.url}")

        with httpx.Client(transport=httpx.MockTransport(respond)) as client:
            token = login_cnnvd("test@example.com", "test-password",
                                client=client, captcha_attempts=3)
        self.assertEqual(token, "login-token")
        self.assertEqual(checks, 2)

    def test_missing_email_or_password_is_rejected(self) -> None:
        with self.assertRaisesRegex(ValueError, "login email"):
            login_cnnvd("", "test-password")
        with self.assertRaisesRegex(ValueError, "CNNVD_PASSWORD"):
            login_cnnvd("test@example.com", "")

    def test_manual_fallback_runs_only_after_captcha_failure(self) -> None:
        with httpx.Client() as client:
            with patch("builtins.print"), \
                    patch("vuln_aggregator.cnnvd_auth.login_cnnvd",
                          side_effect=CnnvdCaptchaError("slider failed")), \
                    patch("vuln_aggregator.cnnvd_manual.manual_login",
                          return_value={"token": "manual-token",
                                        "cookies": [{"name": "session", "value": "cookie",
                                                     "domain": "www.cnnvd.org.cn"}],
                                        "user_agent": "manual-agent"}) as manual:
                token = login_with_fallback(client, "test@example.com", "test-password")
            self.assertEqual(token, "manual-token")
            manual.assert_called_once()
            self.assertEqual(client.cookies.get("session"), "cookie")
            self.assertEqual(client.headers["User-Agent"], "manual-agent")

    def test_force_manual_skips_api_login(self) -> None:
        with httpx.Client() as client:
            with patch("vuln_aggregator.cnnvd_auth.login_cnnvd") as api_login, \
                    patch("vuln_aggregator.cnnvd_manual.manual_login",
                          return_value={"token": "manual-token", "cookies": [],
                                        "user_agent": "manual-agent"}) as manual:
                token = login_with_fallback(client, "test@example.com", "test-password",
                                            force_manual=True)
            self.assertEqual(token, "manual-token")
            api_login.assert_not_called()
            manual.assert_called_once()


if __name__ == "__main__":
    unittest.main()
