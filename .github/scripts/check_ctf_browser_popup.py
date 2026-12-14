"""Browser popup closure must return focus to a live page without replaying actions."""

from __future__ import annotations

import contextlib
import http.server
import importlib.machinery
import importlib.util
import io
import json
import os
from pathlib import Path
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[2]
SOURCE = Path(os.environ.get("CTF_BROWSER_ACT_SOURCE", ROOT / "deploy" / "ctf-browser-act"))
LOADER = importlib.machinery.SourceFileLoader("ctf_browser_popup_check", str(SOURCE))
SPEC = importlib.util.spec_from_loader(LOADER.name, LOADER)
assert SPEC is not None
browser = importlib.util.module_from_spec(SPEC)
LOADER.exec_module(browser)


class PopupHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/":
            body = b'<title>main</title><button id="open" onclick="window.open(\'/popup\', \'_blank\')">open</button>'
        elif self.path == "/popup":
            body = b"<title>popup</title>"
        else:
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args):
        pass


class BrowserPopupTests(unittest.TestCase):
    def test_wait_requires_integer_milliseconds_not_boolean(self):
        seen = []
        page = SimpleNamespace(wait_for_timeout=seen.append)
        for value in (False, True):
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, "wait requires milliseconds"):
                browser._execute(page, {"action": "wait", "milliseconds": value}, ROOT, 1000)
        self.assertEqual(seen, [])
        browser._execute(page, {"action": "wait", "milliseconds": 0}, ROOT, 1000)
        browser._execute(page, {"action": "wait", "milliseconds": 10}, ROOT, 1000)
        self.assertEqual(seen, [0, 10])

    def test_live_page_respects_explicit_selection_and_recent_popup(self):
        class Page:
            def __init__(self, closed=False):
                self.closed = closed

            def is_closed(self):
                return self.closed

        root, popup_a, popup_b = Page(), Page(), Page(closed=True)
        active = [popup_b]
        history = [root, popup_a, popup_b]
        context = SimpleNamespace(pages=[root, popup_a])
        self.assertEqual(browser._live_page(context, active, history), (popup_a, True))
        self.assertIs(active[0], popup_a)

        # An explicit return to root stays selected until root itself closes.
        active[0] = root
        history.remove(root)
        history.append(root)
        self.assertEqual(browser._live_page(context, active, history), (root, False))
        root.closed = True
        context.pages = [popup_a]
        with self.assertRaisesRegex(ValueError, "selected browser page closed"):
            browser._live_page(context, active, history, allow_fallback=False)
        self.assertIs(active[0], root)
        self.assertEqual(browser._live_page(context, active, history), (popup_a, True))
        popup_a.closed = True
        context.pages = []
        with self.assertRaisesRegex(ValueError, "no browser page"):
            browser._live_page(context, active, history)

    def test_closing_popup_falls_back_to_opener_without_replaying_action(self):
        chrome = os.environ.get("CTF_BROWSER_TEST_CHROME")
        if not chrome:
            for candidate in (
                r"C:\Program Files\Google\Chrome\Application\chrome.exe",
                "/usr/bin/chromium",
                "/usr/bin/chromium-browser",
            ):
                if Path(candidate).is_file():
                    chrome = candidate
                    break
        if not chrome or not Path(chrome).is_file():
            try:
                from playwright.sync_api import sync_playwright
                with sync_playwright() as playwright:
                    chrome = playwright.chromium.executable_path
            except (ImportError, OSError):
                chrome = None
        if not chrome or not Path(chrome).is_file():
            self.skipTest("local Chromium executable unavailable")

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), PopupHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        self.addCleanup(thread.join, 3)

        with tempfile.TemporaryDirectory(prefix="ctf-popup-") as directory:
            workdir = Path(directory) / "ctf-job-popup" / "competition" / "challenge" / "codex-workdir"
            workdir.mkdir(parents=True)
            (workdir / "tmp").mkdir()
            steps = [
                {"action": "click", "selector": "#open"},
                {"action": "wait", "ms": 200},
                {"action": "evaluate", "expression": "document.title"},
                {"action": "evaluate", "expression": "setTimeout(() => window.close(), 100); 'scheduled'"},
                {"action": "wait", "ms": 300},
                {"action": "evaluate", "expression": "document.title"},
            ]
            (workdir / "steps.json").write_text(json.dumps(steps), encoding="utf-8")

            def make_runtime(_workdir):
                runtime = workdir / "tmp" / "browser"
                for name in ("tmp", "profile", "downloads", "home"):
                    (runtime / name).mkdir(parents=True, exist_ok=True)
                return runtime

            guard = SimpleNamespace(
                job_workdir=lambda _cwd: workdir,
                _make_runtime=make_runtime,
                _ensure_private_directory=lambda path: path.mkdir(parents=True, exist_ok=True),
                browser_environment=lambda _runtime: dict(os.environ),
                _runtime_parent=lambda _workdir: workdir / "tmp",
                CHROMIUM=chrome,
            )
            old_cwd = Path.cwd()
            stdout, stderr = io.StringIO(), io.StringIO()
            try:
                os.chdir(workdir)
                with (
                    patch.object(browser, "_load_browser_guard", return_value=guard),
                    contextlib.redirect_stdout(stdout),
                    contextlib.redirect_stderr(stderr),
                ):
                    status = browser.main([
                        "--steps=steps.json", "--output=tmp/result.json",
                        "--timeout=5000",
                        f"http://127.0.0.1:{server.server_port}/",
                    ])
            finally:
                os.chdir(old_cwd)
            result = json.loads((workdir / "tmp" / "result.json").read_text(encoding="utf-8"))
            self.assertEqual(status, 0, stderr.getvalue())
            self.assertEqual(result["actions"][3]["result"], "popup", result["actions"])
            self.assertEqual(result["actions"][6]["result"], "main", result["actions"])
            self.assertEqual(len(result.get("page_fallbacks", [])), 1)

            # Explicitly selected tabs are fail-closed when they disappear.
            # The following wait must never move a later write to the opener.
            explicit_steps = [
                {"action": "click", "selector": "#open"},
                {"action": "wait", "ms": 200},
                {"action": "select_page", "index": 1},
                {"action": "evaluate", "expression": "document.title"},
                {"action": "evaluate", "expression": "setTimeout(() => window.close(), 100); 'scheduled'"},
                {"action": "wait", "ms": 300},
                {"action": "evaluate", "expression": "document.title"},
            ]
            (workdir / "steps.json").write_text(json.dumps(explicit_steps), encoding="utf-8")
            try:
                os.chdir(workdir)
                with (
                    patch.object(browser, "_load_browser_guard", return_value=guard),
                    contextlib.redirect_stdout(io.StringIO()),
                    contextlib.redirect_stderr(io.StringIO()),
                ):
                    status = browser.main([
                        "--steps=steps.json", "--output=tmp/explicit-result.json",
                        "--timeout=5000",
                        f"http://127.0.0.1:{server.server_port}/",
                    ])
            finally:
                os.chdir(old_cwd)
            explicit = json.loads((workdir / "tmp" / "explicit-result.json").read_text(encoding="utf-8"))
            self.assertEqual(status, 2)
            self.assertEqual(explicit["actions"][4]["result"], "popup")
            self.assertEqual(explicit["page_count"], 1)
            self.assertNotIn("page_fallbacks", explicit)


if __name__ == "__main__":
    unittest.main()
