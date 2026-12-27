"""Offline browser smoke test. Requires Python, Playwright and Chromium."""
import json
import shutil
from pathlib import Path
from playwright.sync_api import sync_playwright, expect

ROOT = Path(__file__).resolve().parents[1]
SAMPLES = ROOT / "samples"


def main():
    with sync_playwright() as pw:
        browser = pw.chromium.launch(executable_path=shutil.which("chromium"))
        page = browser.new_page(viewport={"width": 1366, "height": 900})
        errors, requests = [], []
        page.on("pageerror", lambda exc: errors.append(str(exc)))
        page.on("request", lambda r: requests.append(r.url))
        page.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
        page.set_content((ROOT / "LoginWatch.html").read_text(encoding="utf-8"))

        def load(name, data):
            page.locator("#file").set_input_files(
                {"name": name, "mimeType": "text/plain", "buffer": data})
            expect(page.locator("#filename")).to_have_text(name)

        def export():
            with page.expect_download() as info:
                page.click("#download")
            return json.loads(info.value.path().read_bytes())

        expect(page.locator("#total")).to_have_text("20")
        expect(page.locator("#hits")).to_have_text("2")
        assert export()["demo"] is True
        page.click("#list button:nth-child(2)")
        expect(page.locator("#detail h2")).to_have_text("user_40")
        page.click("#events")
        page.fill("#search", "user_17")
        expect(page.locator("#rows tbody tr")).to_have_count(4)
        page.select_option("#outcome", "ok")
        expect(page.locator("#rows tbody tr")).to_have_count(1)
        page.click("#tune")
        page.fill("#threshold", "4")
        page.click("#choose button[type=submit]")
        expect(page.locator("#hits")).to_have_text("0")
        page.click("#tune")
        page.click("#defaults")
        page.click("#choose button[type=submit]")
        expect(page.locator("#hits")).to_have_text("2")

        xml = (SAMPLES / "windows-example.xml").read_text(encoding="utf-8")
        load("security.xml", xml.replace("utf-8", "utf-16").encode("utf-16"))
        result = export()
        assert not result["demo"] and result["format"] == "Windows"
        assert result["counts"]["accepted"] == 4
        events = result["findings"][0]["events"]
        assert [e["ref"] for e in events] == ["401", "402", "403", "404"]
        assert events[-1]["user"] == "LAB\\demo" and events[0]["ip"] == "192.0.2.42"
        assert events[-1]["time"] == "2026-03-12T09:04:00.123Z"
        load("small.xml", xml.encode("utf-8"))
        expect(page.locator("#hits")).to_have_text("1")
        load("ssh.txt", (SAMPLES / "ssh-example.txt").read_bytes())
        expect(page.locator("#hits")).to_have_text("1")
        expect(page.locator("#detail")).to_contain_text("publickey")
        load("auth.log", b"Jan  3 03:20:02 srv sshd[40]: Accepted password for demo from 192.0.2.1 port 49000 ssh2\n")
        expect(page.locator("#notice")).to_contain_text("UTC")
        page.click("#tune")
        page.fill("#offset", "+03:00")
        page.fill("#year", "2024")
        page.click("#choose button[type=submit]")
        assert export()["range"][0] == "2024-01-03T00:20:02.000Z"

        special = b"timestamp_utc,user_id,result\n2026-02-01T04:05:06Z,<img src=x>,failure\nbad,row,here"
        load("test.csv", special)
        expect(page.locator("#notice")).to_contain_text("1")
        page.click("#events")
        expect(page.locator("#rows")).to_contain_text("<img src=x>")
        expect(page.locator("img")).to_have_count(0)
        page.click("#clear")
        expect(page.locator("#empty")).to_be_visible()
        expect(page.locator("#rows")).to_be_empty()
        page.locator("#file").set_input_files(
            {"name": "unknown.txt", "mimeType": "text/plain", "buffer": b"wrong"})
        expect(page.locator("#message")).to_be_visible()
        expect(page.locator("#dash")).to_be_hidden()
        page.click("#sample")
        load("example.csv", (SAMPLES / "login-events-training.csv").read_bytes())
        expect(page.locator("#hits")).to_have_text("2")

        for width in [320, 390, 768, 1024, 1440]:
            page.set_viewport_size({"width":width, "height":800})
            assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth"), width
        assert not errors, errors
        assert not requests, requests
        browser.close()
        print("PASS: file imports, rules, report, search, reset, invalid data, layout, zero requests")


if __name__ == "__main__":
    main()
