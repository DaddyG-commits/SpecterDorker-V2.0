"""
SPECTERSCAN — Automated Headless Browser Snapshot Engine (`core/snapshotter.py`)
"""
import os
import time

try:
    from playwright.sync_api import sync_playwright
    PLAYWRIGHT_AVAILABLE = True
except ImportError:
    PLAYWRIGHT_AVAILABLE = False

class HeadlessSnapshotter:
    @staticmethod
    def capture_target_screenshot(url: str, output_dir: str = "loot") -> str:
        """
        Spawns a headless Chromium instance to snapshot target URLs on the fly.
        Fails gracefully if Playwright is not supported in the current host environment.
        """
        if not PLAYWRIGHT_AVAILABLE:
            print(f"[-] Headless capture skipped: Playwright not installed in this environment.")
            return None

        if not os.path.exists(output_dir):
            os.makedirs(output_dir, exist_ok=True)

        timestamp = int(time.time())
        safe_name = url.replace("https://", "").replace("http://", "").replace("/", "_").replace(":", "_")[:40]
        screenshot_path = os.path.join(output_dir, f"snapshot_{safe_name}_{timestamp}.png")

        try:
            with sync_playwright() as p:
                browser = p.chromium.launch(headless=True, args=["--no-sandbox", "--disable-setuid-sandbox"])
                page = browser.new_page(viewport={"width": 1280, "height": 800})
                
                page.goto(url, timeout=10000, wait_until="domcontentloaded")
                page.screenshot(path=screenshot_path, full_page=True)
                browser.close()
                
                if os.path.exists(screenshot_path):
                    return screenshot_path
        except Exception as e:
            print(f"[-] Headless capture failed for {url}: {e}")
            
        return None
