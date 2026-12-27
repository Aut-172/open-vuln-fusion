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
from selenium.webdriver.common.selenium_manager import SeleniumManager
from selenium.webdriver.common.by import By
from selenium.webdriver.support import expected_conditions as expected
from selenium.webdriver.support.ui import WebDriverWait

from vuln_aggregator.cnnvd_download import fetch_detail_xml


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


def run(detail_id: str, destination: Path, email: str | None, timeout: int) -> dict:
    if not re.fullmatch(r"\d{1,20}", detail_id):
        raise ValueError("CNNVD detail ID must be numeric")
    if destination.exists():
        raise FileExistsError(destination)
    with tempfile.TemporaryDirectory(prefix="cnnvd-browser-") as profile:
        options = webdriver.ChromeOptions()
        options.add_argument(f"--user-data-dir={profile}")
        options.add_argument("--no-first-run")
        driver_path = SeleniumManager().binary_paths(["--browser", "chrome", "--skip-driver-in-path"])["driver_path"]
        browser = webdriver.Chrome(service=Service(executable_path=driver_path), options=options)
        try:
            browser.get("https://www.cnnvd.org.cn/login")
            password = _password()
            if email and password:
                wait = WebDriverWait(browser, 30)
                wait.until(expected.visibility_of_element_located(
                    (By.CSS_SELECTOR, 'input[placeholder="请输入邮箱"]'))).send_keys(email)
                wait.until(expected.visibility_of_element_located(
                    (By.CSS_SELECTOR, 'input[placeholder="请输入密码"]'))).send_keys(password)
                wait.until(expected.element_to_be_clickable((By.CSS_SELECTOR, ".submit-btn"))).click()
                print("登录表单已提交。请在新打开的 Chrome 窗口中手动完成滑块。", flush=True)
            else:
                print("请在新打开的 Chrome 窗口中手动登录并完成滑块。", flush=True)
            deadline = time.monotonic() + timeout
            token = None
            while time.monotonic() < deadline:
                try:
                    token = browser.execute_script("return window.localStorage.getItem('token')")
                except WebDriverException as exc:
                    raise RuntimeError("CNNVD 浏览器已关闭，无法继续") from exc
                if token:
                    break
                time.sleep(1)
            if not token:
                raise TimeoutError("等待 CNNVD 人工登录超时；未保存 XML")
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
    parser = argparse.ArgumentParser(description="CNNVD official login with manual slider handoff")
    parser.add_argument("detail_id", help="numeric vulId from the CNNVD detail page")
    parser.add_argument("--out", required=True, type=Path, help="new XML file path")
    parser.add_argument("--email", default=os.getenv("CNNVD_EMAIL"), help="CNNVD login email")
    parser.add_argument("--timeout", type=int, default=300, help="seconds to wait for manual login")
    args = parser.parse_args()
    if args.timeout < 1:
        parser.error("--timeout must be positive")
    result = run(args.detail_id, args.out, args.email, args.timeout)
    print(f"下载完成：{result['path']}；{result['records']} 条；SHA-256 {result['sha256']}")


if __name__ == "__main__":
    main()
