from __future__ import annotations

import argparse
import os
from pathlib import Path
import re
import tempfile
import time

import httpx
from selenium import webdriver
from selenium.common.exceptions import WebDriverException
from selenium.webdriver.chrome.service import Service
from selenium.webdriver.common.action_chains import ActionChains
from selenium.webdriver.common.by import By
from selenium.webdriver.common.selenium_manager import SeleniumManager
from selenium.webdriver.support import expected_conditions as expected
from selenium.webdriver.support.ui import WebDriverWait

from vuln_aggregator.cnnvd_download import fetch_detail_xml
from vuln_aggregator.slider import solve_slider


def _password() -> str | None:
    password = os.getenv("CNNVD_PASSWORD")
    if password or os.name != "nt":
        return password
    import winreg

    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment") as environment:
            return winreg.QueryValueEx(environment, "CNNVD_PASSWORD")[0]
    except FileNotFoundError:
        return None


def _captcha_visible(browser) -> bool:
    for mask in browser.find_elements(By.CSS_SELECTOR, ".captcha-mask"):
        if mask.is_displayed():
            return True
    return False


def _drag_slider(browser) -> float:
    """Read the visible puzzle images, solve the gap, and drag the knob."""
    WebDriverWait(browser, 15).until(
        lambda _driver: browser.execute_script(
            """
            const bg = document.querySelector('.captcha-mask .bg-img');
            const target = document.querySelector('.captcha-mask .slider-img');
            return !!(bg && target && bg.complete && target.complete &&
                      bg.naturalWidth > 0 && target.naturalWidth > 0);
            """
        )
    )
    mask = next(mask for mask in browser.find_elements(By.CSS_SELECTOR, ".captcha-mask")
                if mask.is_displayed())
    background = mask.find_element(By.CSS_SELECTOR, ".img-box .bg-img")
    target = mask.find_element(By.CSS_SELECTOR, ".img-box .slider-img")
    knob = mask.find_element(By.CSS_SELECTOR, ".slider-bar .slider-knob")
    background_src = background.get_attribute("src")
    target_src = target.get_attribute("src")
    if not background_src or not target_src:
        raise ValueError("CNNVD slider images are not ready")

    match = solve_slider(target_src, background_src)
    displayed_width = float(browser.execute_script(
        "return arguments[0].getBoundingClientRect().width", background))
    natural_width = float(browser.execute_script(
        "return arguments[0].naturalWidth", background))
    target_width = float(browser.execute_script(
        "return arguments[0].getBoundingClientRect().width", target))
    slider_bar_width = float(browser.execute_script(
        "return arguments[0].getBoundingClientRect().width",
        mask.find_element(By.CSS_SELECTOR, ".slider-bar")))
    knob_width = float(browser.execute_script(
        "return arguments[0].getBoundingClientRect().width", knob))
    if natural_width <= 0 or displayed_width <= 0:
        raise ValueError("CNNVD slider background has no display size")

    # The site sends the knob position scaled to a 310-pixel logical canvas.
    # Move the knob in CSS pixels; the page itself converts it before checking.
    distance = match.x * displayed_width / natural_width
    maximum = max(0.0, min(slider_bar_width - knob_width, displayed_width - target_width))
    distance = min(max(0.0, distance), maximum)
    if distance <= 0:
        raise ValueError("CNNVD slider gap was not found")

    browser.execute_script("arguments[0].scrollIntoView({block: 'center'})", knob)
    actions = ActionChains(browser)
    actions.move_to_element(knob).click_and_hold()
    moved = 0.0
    steps = 12
    for step in range(1, steps + 1):
        wanted = distance * step / steps
        actions.move_by_offset(wanted - moved, 0)
        if step < steps:
            actions.pause(0.02)
        moved = wanted
    actions.release().perform()
    return distance


def _fill_login(browser, email: str, password: str) -> None:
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
    wait.until(expected.element_to_be_clickable(
        (By.CSS_SELECTOR, ".login-form .submit-btn"))).click()


def run(detail_id: str, destination: Path, email: str | None, timeout: int,
        auto_slider: bool = False, slider_attempts: int = 3) -> dict:
    if not re.fullmatch(r"\d{1,20}", detail_id):
        raise ValueError("CNNVD detail ID must be numeric")
    if destination.exists():
        raise FileExistsError(destination)
    with tempfile.TemporaryDirectory(prefix="cnnvd-browser-") as profile:
        options = webdriver.ChromeOptions()
        options.add_argument(f"--user-data-dir={profile}")
        options.add_argument("--no-first-run")
        options.add_argument("--start-maximized")
        driver_path = SeleniumManager().binary_paths(["--browser", "chrome", "--skip-driver-in-path"])["driver_path"]
        browser = webdriver.Chrome(service=Service(executable_path=driver_path), options=options)
        try:
            browser.get("https://www.cnnvd.org.cn/login")
            password = _password()
            if email and password:
                _fill_login(browser, email, password)
                print("登录表单已提交。", flush=True)
            else:
                print("请在新打开的 Chrome 窗口中手动登录。", flush=True)

            deadline = time.monotonic() + timeout
            token = None
            attempts = 0
            next_attempt = 0.0
            while time.monotonic() < deadline:
                try:
                    token = browser.execute_script("return window.localStorage.getItem('token')")
                except WebDriverException as exc:
                    raise RuntimeError("CNNVD 浏览器已关闭，无法继续") from exc
                if token:
                    break
                if auto_slider and attempts < slider_attempts and time.monotonic() >= next_attempt:
                    if _captcha_visible(browser):
                        try:
                            _drag_slider(browser)
                        except RuntimeError as exc:
                            print(f"自动滑块不可用，已退回人工完成：{exc}", flush=True)
                            auto_slider = False
                        except Exception as exc:
                            print(f"滑块自动定位失败，等待页面刷新后重试：{exc}", flush=True)
                            next_attempt = time.monotonic() + 3
                        else:
                            attempts += 1
                            next_attempt = time.monotonic() + 2.5
                            print(f"已按缺口拖动滑块（第 {attempts} 次）。", flush=True)
                time.sleep(0.5)

            if not token:
                raise TimeoutError(
                    f"等待 CNNVD 登录超时（自动滑块尝试 {attempts} 次）；未保存 XML")
            with httpx.Client(timeout=30, follow_redirects=False) as client:
                client.headers.update({
                    "User-Agent": browser.execute_script("return navigator.userAgent"),
                    "Origin": "https://www.cnnvd.org.cn",
                    "Referer": f"https://www.cnnvd.org.cn/frontend/detail?vulId={detail_id}",
                })
                for cookie in browser.get_cookies():
                    client.cookies.set(cookie["name"], cookie["value"],
                                       domain=cookie.get("domain", "www.cnnvd.org.cn"),
                                       path=cookie.get("path", "/"))
                return fetch_detail_xml(detail_id, destination, token=token, client=client)
        finally:
            browser.quit()


def main() -> None:
    parser = argparse.ArgumentParser(
        description="CNNVD official login with optional local slider-gap assistance")
    parser.add_argument("detail_id", help="numeric vulId from the CNNVD detail page")
    parser.add_argument("--out", required=True, type=Path, help="new XML file path")
    parser.add_argument("--email", default=os.getenv("CNNVD_EMAIL"), help="CNNVD login email")
    parser.add_argument("--timeout", type=int, default=300, help="seconds to wait for login")
    parser.add_argument("--auto-slider", action="store_true",
                        help="locally locate the slider gap and drag it; default is manual")
    parser.add_argument("--slider-attempts", type=int, default=3,
                        help="maximum automatic slider attempts (default: 3)")
    args = parser.parse_args()
    if args.timeout < 1:
        parser.error("--timeout must be positive")
    if args.slider_attempts < 1:
        parser.error("--slider-attempts must be positive")
    result = run(args.detail_id, args.out, args.email, args.timeout,
                 auto_slider=args.auto_slider, slider_attempts=args.slider_attempts)
    print(f"下载完成：{result['path']}；{result['records']} 条；SHA-256 {result['sha256']}")


if __name__ == "__main__":
    main()
