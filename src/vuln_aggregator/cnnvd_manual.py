from __future__ import annotations

import tempfile
import time

from .cnnvd_auth import read_cnnvd_password


def _fill_login(browser, email: str, password: str) -> None:
    from selenium.webdriver.common.by import By
    from selenium.webdriver.support.ui import WebDriverWait

    wait = WebDriverWait(browser, 30)
    wait.until(lambda _driver: len(browser.find_elements(By.CSS_SELECTOR, ".login-form input")) >= 2)
    fields = browser.find_elements(By.CSS_SELECTOR, ".login-form input")
    username = next((field for field in fields
                     if field.get_attribute("type") not in {"password", "hidden"}), None)
    password_field = next((field for field in fields
                           if field.get_attribute("type") == "password"), None)
    if username is None or password_field is None:
        raise RuntimeError("CNNVD login form fields were not found")
    username.clear()
    username.send_keys(email)
    password_field.clear()
    password_field.send_keys(password)
    button = wait.until(lambda _driver: next(
        (candidate for candidate in browser.find_elements(
            By.CSS_SELECTOR, ".login-form .submit-btn")
         if candidate.is_displayed() and candidate.is_enabled()),
        None,
    ))
    button.click()


def manual_login(email: str | None = None, password: str | None = None,
                 timeout: int = 300) -> dict:
    """Open visible Chrome only when automatic login needs human help.

    Credentials are filled and submitted when available; the user completes
    the slider and any remaining login steps. Only the session token, cookies,
    and user agent are returned; the password is never returned or printed.
    """
    if timeout < 1:
        raise ValueError("timeout must be positive")
    try:
        from selenium import webdriver
        from selenium.common.exceptions import WebDriverException
        from selenium.webdriver.chrome.service import Service
        from selenium.webdriver.common.selenium_manager import SeleniumManager
    except ImportError as exc:  # pragma: no cover - optional browser dependency
        raise RuntimeError(
            "manual CNNVD login requires selenium; "
            'install it with: python -m pip install -e ".[browser]"'
        ) from exc
    if password is None:
        password = read_cnnvd_password()
    with tempfile.TemporaryDirectory(prefix="cnnvd-manual-") as profile:
        options = webdriver.ChromeOptions()
        options.add_argument(f"--user-data-dir={profile}")
        options.add_argument("--no-first-run")
        options.add_argument("--start-maximized")
        driver_path = SeleniumManager().binary_paths(
            ["--browser", "chrome", "--skip-driver-in-path"])["driver_path"]
        browser = webdriver.Chrome(
            service=Service(executable_path=driver_path), options=options)
        try:
            browser.get("https://www.cnnvd.org.cn/login")
            if email and password:
                _fill_login(browser, email, password)
                print("已填写登录表单；请在 Chrome 窗口中完成滑块并登录。", flush=True)
            else:
                print("请在 Chrome 窗口中登录并完成滑块。", flush=True)
            deadline = time.monotonic() + timeout
            token = None
            while time.monotonic() < deadline:
                try:
                    token = browser.execute_script("return window.localStorage.getItem('token')")
                except WebDriverException as exc:
                    raise RuntimeError("CNNVD 浏览器已关闭，无法继续人工登录") from exc
                if token:
                    break
                time.sleep(0.5)
            if not token:
                raise TimeoutError("等待 CNNVD 人工滑块/登录超时")
            return {
                "token": token,
                "cookies": browser.get_cookies(),
                "user_agent": browser.execute_script("return navigator.userAgent"),
            }
        finally:
            browser.quit()
