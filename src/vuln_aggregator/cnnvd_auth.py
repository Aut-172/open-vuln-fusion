from __future__ import annotations

import base64
import hashlib
import json
import os
import time
import uuid

import httpx

from .cnnvd_download import BASE_URL, CnnvdAuthError
from .slider import solve_slider


_USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36"
)
_DEFAULT_CAPTCHA_ATTEMPTS = 5


def read_cnnvd_password() -> str | None:
    """Read CNNVD_PASSWORD from the environment, then Windows user settings."""
    password = os.getenv("CNNVD_PASSWORD")
    if password or os.name != "nt":
        return password
    import winreg

    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment") as environment:
            return winreg.QueryValueEx(environment, "CNNVD_PASSWORD")[0]
    except FileNotFoundError:
        return None


def _browser_headers(referer_path: str = "/login") -> dict[str, str]:
    return {
        "User-Agent": _USER_AGENT,
        "Origin": BASE_URL,
        "Referer": f"{BASE_URL}{referer_path}",
        "Accept": "application/json, text/plain, */*",
        "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8",
    }


def _encrypt_point(point: str, secret_key: str) -> str:
    try:
        from cryptography.hazmat.primitives import padding
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    except ImportError as exc:  # pragma: no cover - optional login dependency
        raise RuntimeError(
            "CNNVD password login requires the optional cryptography dependency; "
            'install it with: python -m pip install -e ".[browser]"'
        ) from exc
    padder = padding.PKCS7(128).padder()
    padded = padder.update(point.encode("utf-8")) + padder.finalize()
    encryptor = Cipher(algorithms.AES(secret_key.encode("utf-8")), modes.ECB()).encryptor()
    return base64.b64encode(encryptor.update(padded) + encryptor.finalize()).decode("ascii")


def _json_object(response: httpx.Response, operation: str) -> dict:
    if response.status_code != 200:
        raise RuntimeError(f"CNNVD {operation} HTTP {response.status_code}")
    try:
        result = response.json()
    except ValueError as exc:
        raise RuntimeError(f"CNNVD {operation} returned invalid JSON") from exc
    if not isinstance(result, dict):
        raise RuntimeError(f"CNNVD {operation} returned an unexpected response")
    return result


def _check_login_dependencies() -> None:
    try:
        import cv2  # noqa: F401
        from cryptography.hazmat.primitives.ciphers import Cipher  # noqa: F401
    except ImportError as exc:  # pragma: no cover - optional login dependency
        raise RuntimeError(
            "CNNVD password login requires the optional slider/cryptography dependencies; "
            'install them with: python -m pip install -e ".[browser]"'
        ) from exc


def login_cnnvd(email: str | None = None, password: str | None = None,
                client: httpx.Client | None = None,
                captcha_attempts: int = _DEFAULT_CAPTCHA_ATTEMPTS) -> str:
    """Log in through CNNVD's own API and return the session token.

    The CNNVD slider is solved locally with the AntiCAP-derived matcher before
    the one-time login request. Credentials and tokens are never logged.
    """
    if captcha_attempts < 1:
        raise ValueError("captcha_attempts must be positive")
    email = (email or os.getenv("CNNVD_EMAIL") or "").strip()
    if not email:
        raise ValueError("CNNVD login email is required; pass --email or set CNNVD_EMAIL")
    if password is None:
        password = read_cnnvd_password()
    if not password:
        raise ValueError("CNNVD_PASSWORD is required for password login")
    _check_login_dependencies()

    owns_client = client is None
    client = client or httpx.Client(timeout=30, follow_redirects=False)
    headers = _browser_headers()
    try:
        verified = None
        last_error = "no captcha response"
        for _attempt in range(captcha_attempts):
            client_uid = f"slider-{uuid.uuid4()}"
            response = client.post(
                f"{BASE_URL}/cnnvdweb/2.0/common/captcha/get",
                json={"captchaType": "blockPuzzle", "clientUid": client_uid,
                      "ts": int(time.time() * 1000)},
                headers=headers,
            )
            result = _json_object(response, "captcha")
            data = result.get("data")
            if result.get("code") != 200 or not isinstance(data, dict):
                last_error = f"code={result.get('code')}, message={result.get('message')}"
                continue
            target = data.get("imageBase64")
            background = data.get("originalImageBase64")
            token = data.get("token")
            if not target or not background or not token:
                last_error = "captcha response is missing images or token"
                continue
            try:
                match = solve_slider(target, background)
            except (RuntimeError, ValueError) as exc:
                last_error = str(exc)
                continue
            point = json.dumps({"x": match.x, "y": 5}, separators=(",", ":"))
            secret_key = data.get("secretKey")
            point_payload = _encrypt_point(point, secret_key) if secret_key else point
            check_response = client.post(
                f"{BASE_URL}/cnnvdweb/2.0/common/captcha/check",
                json={"captchaType": "blockPuzzle", "pointJson": point_payload,
                      "token": token, "clientUid": client_uid,
                      "ts": int(time.time() * 1000)},
                headers=headers,
            )
            check_result = _json_object(check_response, "captcha check")
            if check_result.get("code") == 200 and check_result.get("data"):
                verified = check_result["data"]
                break
            last_error = f"code={check_result.get('code')}, message={check_result.get('message')}"
        if verified is None:
            raise CnnvdAuthError(
                f"CNNVD captcha verification failed after {captcha_attempts} attempts: {last_error}")
        if not isinstance(verified, dict) or not verified.get("token") or not verified.get("captchaVerity"):
            raise CnnvdAuthError("CNNVD captcha check returned an incomplete verification result")

        login_response = client.post(
            f"{BASE_URL}/cnnvdweb/login",
            json={
                "username": email,
                "password": hashlib.md5(password.encode("utf-8")).hexdigest(),
                "token": verified["token"],
                "loginSource": "WEB",
                "captchaVerity": verified["captchaVerity"],
                "loginType": 1,
            },
            headers=headers,
        )
        result = _json_object(login_response, "login")
        if result.get("code") != 200:
            raise CnnvdAuthError(
                f"CNNVD login rejected the account: code={result.get('code')}, "
                f"message={result.get('message')}")
        data = result.get("data")
        token = data.get("token") if isinstance(data, dict) else None
        if not token:
            raise CnnvdAuthError("CNNVD login response did not contain a token")
        return token
    finally:
        if owns_client:
            client.close()
