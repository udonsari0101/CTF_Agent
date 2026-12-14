"""Check opt-in browser API observations stay bounded and same-origin."""

from __future__ import annotations

from importlib.machinery import SourceFileLoader
from importlib.util import module_from_spec, spec_from_loader
from contextlib import contextmanager, redirect_stderr, redirect_stdout
from datetime import datetime, timezone
import http.server
from io import BytesIO, StringIO
import json
import os
from pathlib import Path
import tempfile
import threading
import time
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from playwright.sync_api import TimeoutError as PlaywrightTimeoutError, sync_playwright


SOURCE = Path(__file__).resolve().parents[2] / "deploy" / "ctf-browser-act"
LOADER = SourceFileLoader("ctf_browser_api_capture_check", str(SOURCE))
SPEC = spec_from_loader(LOADER.name, LOADER)
assert SPEC is not None
browser = module_from_spec(SPEC)
LOADER.exec_module(browser)


class Response:
    def __init__(self, body: bytes, *, content_type: str = "application/json") -> None:
        self.status = 200
        self.headers = {"content-type": content_type, "content-length": str(len(body))}
        self.body_value = body
        self.body_reads = 0
        self.url = "https://target.test/api?token=private"

    def body(self) -> bytes:
        self.body_reads += 1
        return self.body_value


class Request:
    def __init__(self, response: Response, *, url: str | None = None,
                 resource_type: str = "fetch", size: int | None = None) -> None:
        self.url = url or response.url
        self.resource_type = resource_type
        self.method = "GET"
        self._response = response
        self._size = len(response.body_value) if size is None else size

    def response(self) -> Response:
        return self._response

    def sizes(self) -> dict[str, int]:
        return {"responseBodySize": self._size}


class ApiCaptureTests(unittest.TestCase):
    def setUp(self) -> None:
        self.observations = {"api_json": [], "api_json_dropped_events": 0}

    def _fake_cli(self, steps: list[dict], *, fail_final_wait: bool = False) -> tuple[int, str, str, str | None]:
        """Run the real CLI control flow with a small scripted browser."""
        with tempfile.TemporaryDirectory() as directory:
            job = Path(directory) / "ctf-job-browser"
            workdir = job / "competition" / "challenge" / "codex-workdir"
            workdir.mkdir(parents=True)
            (workdir / "tmp").mkdir()
            (workdir / "steps.json").write_text(
                json.dumps(steps), encoding="utf-8",
            )

            class Page:
                url = "https://target.test/start"

                def on(self, *_args: object) -> None:
                    pass

                def goto(self, url: str, **_kwargs: object) -> object:
                    if "private-query-value" in url:
                        raise PlaywrightTimeoutError(f'Page.goto: Timeout navigating to "{url}"')
                    self.url = url
                    return SimpleNamespace(status=200)

                def locator(self, _selector: str) -> object:
                    return SimpleNamespace(inner_text=lambda **_kwargs: "visible page")

                def evaluate(self, _expression: str, _arg: object = None) -> object:
                    return datetime(2026, 12, 13, tzinfo=timezone.utc)

                def title(self) -> str:
                    return "Page"

                def is_closed(self) -> bool:
                    return False

                def wait_for_load_state(self, *_args: object, **_kwargs: object) -> None:
                    if fail_final_wait:
                        raise PlaywrightTimeoutError("Page.wait_for_load_state: Timeout 1000ms")

                def wait_for_timeout(self, _milliseconds: int) -> None:
                    pass

            page = Page()
            context = SimpleNamespace(
                pages=[page], on=lambda *_args: None, close=lambda: None,
            )

            def make_runtime(_workdir: Path) -> Path:
                runtime = workdir / "tmp" / "browser"
                runtime.mkdir()
                return runtime

            guard = SimpleNamespace(
                job_workdir=lambda _cwd: workdir,
                _make_runtime=make_runtime,
                _ensure_private_directory=lambda path: path.mkdir(parents=True, exist_ok=True),
                browser_environment=lambda _runtime: {},
                _runtime_parent=lambda _workdir: workdir / "tmp",
                CHROMIUM="unused-in-scripted-browser",
            )

            @contextmanager
            def scripted_playwright():
                browser_type = SimpleNamespace(
                    launch_persistent_context=lambda **_kwargs: context,
                )
                yield SimpleNamespace(chromium=browser_type)

            stdout, stderr = StringIO(), StringIO()
            prior_cwd = Path.cwd()
            try:
                os.chdir(workdir)
                with patch.object(browser, "_load_browser_guard", return_value=guard), \
                     patch.object(browser, "sync_playwright", side_effect=scripted_playwright), \
                     redirect_stdout(stdout), redirect_stderr(stderr):
                    status = browser.main([
                        "--timeout=1000", "--steps=steps.json", "--output=tmp/result.json",
                        "https://target.test/start",
                    ])
            finally:
                os.chdir(prior_cwd)
            saved = workdir / "tmp" / "result.json"
            return status, stdout.getvalue(), stderr.getvalue(), (
                saved.read_text(encoding="utf-8") if saved.is_file() else None
            )

    def test_step_error_redacts_query_values_in_json_and_stderr(self) -> None:
        status, output, error, saved = self._fake_cli([
            {"action": "goto", "url": "https://target.test/next?token=private-query-value"},
        ])
        self.assertEqual(status, 2)
        self.assertIsNotNone(saved)
        for value in (output, error, saved or ""):
            self.assertNotIn("private-query-value", value)
        self.assertIn('"action": "goto"', output)

    def test_final_wait_error_preserves_bounded_partial_observations(self) -> None:
        status, output, _error, saved = self._fake_cli([
            {"action": "wait", "ms": 0},
        ], fail_final_wait=True)
        self.assertEqual(status, 2)
        self.assertIsNotNone(saved)
        self.assertIn('"action": "wait"', output)
        self.assertEqual(json.loads(output), json.loads(saved or ""))

    def test_step_file_is_bounded_like_stdin(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "oversized.json"
            path.write_bytes(b"[" + b" " * (browser.MAX_STEPS_INPUT_BYTES - 2) + b"]")
            self.assertEqual(browser._steps(path), [])
            path.write_bytes(b"[" + b" " * browser.MAX_STEPS_INPUT_BYTES + b"]")
            with self.assertRaisesRegex(ValueError, "128 KiB"):
                browser._steps(path)

    def test_evaluate_result_is_json_serializable(self) -> None:
        status, output, error, saved = self._fake_cli([
            {"action": "evaluate", "expression": "new Date()"},
        ])
        self.assertEqual(status, 0, error)
        self.assertIsNotNone(saved)
        self.assertEqual(json.loads(output), json.loads(saved or ""))
        self.assertEqual(
            json.loads(output)["actions"][1]["result"], "2026-12-13 00:00:00+00:00",
        )

    def test_browser_steps_can_read_bounded_stdin(self) -> None:
        source = type("Stdin", (), {"buffer": BytesIO(b'[{"action":"wait","ms":10}]')})()
        with patch.object(browser.sys, "stdin", source):
            self.assertEqual(browser._steps(None, stdin=True), [{"action": "wait", "ms": 10}])
        oversized = type("Stdin", (), {
            "buffer": BytesIO(b" " * (browser.MAX_STEPS_INPUT_BYTES + 1)),
        })()
        with patch.object(browser.sys, "stdin", oversized):
            with self.assertRaisesRegex(ValueError, "exceed 128 KiB"):
                browser._steps(None, stdin=True)

    def test_browser_steps_reject_process_substitution_with_guidance(self) -> None:
        with self.assertRaisesRegex(ValueError, "use --steps -"):
            browser._job_path("/dev/fd/63", Path.cwd(), input_file=True)

    def test_response_cache_metadata_excludes_credentials(self) -> None:
        response = Response(b"ok")
        response.headers.update({
            "cache-control": "public, max-age=60", "vary": "Accept-Encoding",
            "etag": 'W/"example"', "set-cookie": "secret=do-not-log",
        })
        response.request = Request(response, resource_type="xhr")
        event = browser._response_event(response)
        self.assertEqual(event["resource"], "xhr")
        self.assertEqual(event["cache"], {
            "cache-control": "public, max-age=60",
            "vary": "Accept-Encoding", "etag": 'W/"example"',
        })
        self.assertNotIn("do-not-log", str(event))

    def test_request_origin_context_is_redacted_and_optional(self) -> None:
        response = Response(b"ok")
        request = Request(response, url="https://target.test/api?token=private")
        request.frame = type("Frame", (), {"url": "https://target.test/page?session=secret"})()
        event = browser._request_event(request)
        self.assertEqual(event["resource"], "fetch")
        self.assertEqual(event["frame_url_at_request"], "https://target.test/page?session=%3Credacted%3E")
        self.assertNotIn("secret", str(event))
        self.assertNotIn("private", str(event))
        request.frame.url = "data:text/html,secret"
        self.assertEqual(browser._request_event(request)["frame_url_at_request"], "<non-http-frame>")
        del request.frame
        self.assertNotIn("frame_url_at_request", browser._request_event(request))

    def test_network_url_id_distinguishes_encoded_cache_keys_without_query_leak(self) -> None:
        response = Response(b"ok")
        response.url = "https://target.test/preview?text=a%20b"
        first = Request(response, url=response.url)
        response.request = first
        second = Request(response, url="https://target.test/preview?text=a+b")
        first_event = browser._request_event(first)
        second_event = browser._request_event(second)
        self.assertEqual(first_event["url"], second_event["url"])
        self.assertNotEqual(first_event["url_id"], second_event["url_id"])
        self.assertEqual(first_event["url_id"], browser._response_event(response)["url_id"])
        self.assertNotIn("a%20b", str(first_event))
        self.assertNotIn("a+b", str(second_event))

    def test_wait_accepts_short_ms_field_used_by_browser_steps(self) -> None:
        class Page:
            def __init__(self) -> None:
                self.waited = None

            def wait_for_timeout(self, milliseconds: int) -> None:
                self.waited = milliseconds

        page = Page()
        browser._execute(page, {"action": "wait", "ms": 1500}, Path("."), 5000)
        self.assertEqual(page.waited, 1500)
        browser._execute(page, {"action": "wait", "milliseconds": 1200}, Path("."), 5000)
        self.assertEqual(page.waited, 1200)

    def test_help_explains_popup_and_page_switch_actions(self) -> None:
        output = StringIO()
        with redirect_stdout(output), self.assertRaises(SystemExit) as exit_status:
            browser.main(["--help"])
        self.assertEqual(exit_status.exception.code, 0)
        self.assertIn("select_page", output.getvalue())
        self.assertIn("popup becomes active", output.getvalue())

    def test_firefox_download_cannot_be_selected_for_default_chromium(self) -> None:
        error = StringIO()
        with redirect_stderr(error):
            self.assertEqual(browser.main(["--install-missing"]), 2)
        self.assertIn("requires --engine firefox", error.getvalue())

    def test_optional_browser_path_does_not_leak_to_other_calls(self) -> None:
        original = os.environ.get("PLAYWRIGHT_BROWSERS_PATH")
        try:
            os.environ["PLAYWRIGHT_BROWSERS_PATH"] = "original-browser-path"
            with browser._playwright_browser_path(Path("job-local-browsers")):
                self.assertEqual(os.environ["PLAYWRIGHT_BROWSERS_PATH"],
                                 "job-local-browsers")
            self.assertEqual(os.environ["PLAYWRIGHT_BROWSERS_PATH"],
                             "original-browser-path")
        finally:
            if original is None:
                os.environ.pop("PLAYWRIGHT_BROWSERS_PATH", None)
            else:
                os.environ["PLAYWRIGHT_BROWSERS_PATH"] = original

    def test_firefox_install_refuses_low_disk_before_download(self) -> None:
        low_disk = type("DiskUsage", (), {"free": browser.MIN_FIREFOX_INSTALL_FREE - 1})()
        with patch.object(browser.shutil, "disk_usage", return_value=low_disk), \
             patch.object(browser.subprocess, "run") as download:
            with self.assertRaisesRegex(ValueError, "free job storage"):
                browser._install_firefox(Path("pw-browsers"), {}, Path("."))
        download.assert_not_called()

    def test_firefox_install_preserves_configured_storage_floor(self) -> None:
        floor = 5 * 1024**3
        below_reserve = type("DiskUsage", (), {
            "free": floor + browser.FIREFOX_INSTALL_HEADROOM - 1,
        })()
        with patch.dict(os.environ, {"CTF_SOLVER_MIN_FREE_BYTES": str(floor)}), \
             patch.object(browser.shutil, "disk_usage", return_value=below_reserve), \
             patch.object(browser.subprocess, "run") as download:
            with self.assertRaisesRegex(ValueError, "free job storage"):
                browser._install_firefox(Path("pw-browsers"), {}, Path("."))
        download.assert_not_called()

    def test_popup_selection_and_history_keep_the_original_page(self) -> None:
        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                body = f"<html><body>{self.path}</body></html>".encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_args: object) -> None:
                pass

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with sync_playwright() as playwright:
                chrome = playwright.chromium.launch(headless=True, channel="chromium")
                try:
                    context = chrome.new_context()
                    original = context.new_page()
                    base = f"http://127.0.0.1:{server.server_port}"
                    original.goto(base + "/first")
                    with original.expect_popup() as popup_info:
                        original.evaluate(f"window.open('{base}/popup?token=private')")
                    popup = popup_info.value
                    popup.wait_for_load_state()
                    self.assertIs(browser._select_page(context, {"index": 0}), original)
                    self.assertIs(browser._select_page(context, {"index": 1}), popup)
                    catalog = browser._page_catalog(context, popup)
                    self.assertEqual(catalog["active_page"], 1)
                    self.assertEqual(catalog["page_count"], 2)
                    self.assertNotIn("private", str(catalog))
                    browser._execute(original, {"action": "goto", "url": base + "/second"}, Path("."), 5000)
                    browser._execute(original, {"action": "back"}, Path("."), 5000)
                    self.assertTrue(original.url.endswith("/first"))
                    browser._execute(original, {"action": "forward"}, Path("."), 5000)
                    self.assertTrue(original.url.endswith("/second"))
                    with self.assertRaisesRegex(ValueError, "unavailable"):
                        browser._select_page(context, {"index": 2})
                finally:
                    chrome.close()
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)

    def test_playwright_driver_uses_job_temp_and_restores_environment(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            job_temp = Path(directory) / "job" / "tmp"
            job_temp.mkdir(parents=True)
            with patch.dict(os.environ, {"TMPDIR": "/private/provider/home/tmp",
                                        "TMP": "/private/provider/home/tmp",
                                        "TEMP": "/private/provider/home/tmp"}):
                with self.assertRaisesRegex(RuntimeError, "forced"):
                    with browser._playwright_driver_temp(job_temp):
                        self.assertEqual(
                            [os.environ[key] for key in ("TMPDIR", "TMP", "TEMP")],
                            [str(job_temp)] * 3,
                        )
                        raise RuntimeError("forced")
                self.assertEqual(os.environ["TMPDIR"], "/private/provider/home/tmp")

    def record(self, request: Request, page_url: str = "https://target.test/page") -> None:
        browser._record_api_json(self.observations, request, page_url)

    def test_small_same_origin_json_is_observed_with_redacted_query(self) -> None:
        response = Response(b'{"route":"/api","count":2}')
        self.record(Request(response, url="https://target.test:443/api?token=private"))
        self.assertEqual(self.observations["api_json"], [{
            "method": "GET", "status": 200,
            "url": "https://target.test/api?token=%3Credacted%3E",
            "body": {"route": "/api", "count": 2},
        }])
        self.assertEqual(response.body_reads, 1)

    def test_cross_origin_and_non_api_requests_never_read_body(self) -> None:
        for url, page, kind in (
            ("https://other.test/api", "https://target.test/page", "fetch"),
            ("https://target.test:444/api", "https://target.test/page", "xhr"),
            ("https://target.test/api", "about:blank", "xhr"),
            ("https://target.test/api", "https://target.test/page", "document"),
        ):
            response = Response(b'{"secret":"private"}')
            self.record(Request(response, url=url, resource_type=kind), page)
            self.assertEqual(response.body_reads, 0)
        self.assertEqual(self.observations["api_json"], [])

    def test_large_non_json_and_invalid_json_are_ignored(self) -> None:
        large = Response(b'"' + b"x" * 5000 + b'"')
        self.record(Request(large))
        self.assertEqual(large.body_reads, 0)
        non_json = Response(b"hello", content_type="text/html")
        self.record(Request(non_json))
        self.assertEqual(non_json.body_reads, 0)
        invalid = Response(b"not json")
        self.record(Request(invalid))
        self.assertEqual(self.observations["api_json"], [])

    def test_bootstrap_and_recent_bodies_are_retained_within_eight(self) -> None:
        for index in range(12):
            self.record(Request(Response(f'{{"n":{index}}}'.encode())))
        self.assertEqual(len(self.observations["api_json"]), 8)
        self.assertEqual([item["body"]["n"] for item in self.observations["api_json"]],
                         [0, 1, 6, 7, 8, 9, 10, 11])
        self.assertEqual(self.observations["api_json_dropped_events"], 4)

    def test_real_chromium_fetch_is_observed_after_request_finishes(self) -> None:
        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                body = (b"<html><body>ready</body></html>" if self.path == "/" else
                        b'{"answer":"observed"}')
                self.send_response(200)
                self.send_header("Content-Type", (
                    "text/html" if self.path == "/" else "application/json"
                ))
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_args: object) -> None:
                pass

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with sync_playwright() as playwright:
                chrome = playwright.chromium.launch(headless=True, channel="chromium")
                try:
                    page = chrome.new_page()
                    browser._attach_api_capture(page.context, self.observations)
                    page.goto(f"http://127.0.0.1:{server.server_port}/")
                    result = page.evaluate("(async()=>{const r=await fetch('/api?token=private');"
                                           "return (await r.json()).answer})()")
                    page.wait_for_timeout(100)
                    self.assertEqual(result, "observed")
                    self.assertEqual(len(self.observations["api_json"]), 1)
                    self.assertEqual(self.observations["api_json"][0]["body"],
                                     {"answer": "observed"})
                finally:
                    chrome.close()
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)

    def _real_cli_click_json(self, *, redirect: bool) -> dict:
        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                if redirect and self.path.startswith("/api-start?"):
                    self.send_response(307)
                    self.send_header("Location", "/api-final")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                if self.path.startswith("/api-start?") or self.path == "/api-final":
                    time.sleep(0.8)
                    body, mime = b'{"answer":"observed"}', "application/json"
                else:
                    body = b'<button id="go" onclick="fetch(\'/api-start?token=private\')">go</button>'
                    mime = "text/html"
                self.send_response(200)
                self.send_header("Content-Type", mime)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_args: object) -> None:
                pass

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with tempfile.TemporaryDirectory() as directory:
                job = Path(directory) / "ctf-job-browser"
                workdir = job / "competition" / "challenge" / "codex-workdir"
                workdir.mkdir(parents=True)
                (workdir / "steps.json").write_text(
                    json.dumps([{"action": "click", "selector": "#go"}]), encoding="utf-8",
                )
                with sync_playwright() as playwright:
                    executable = playwright.chromium.executable_path
                self.assertTrue(Path(executable).is_file())

                def make_runtime(_workdir: Path) -> Path:
                    runtime = workdir / "browser-runtime"
                    (runtime / "tmp").mkdir(parents=True)
                    return runtime

                guard = SimpleNamespace(
                    job_workdir=lambda _cwd: workdir,
                    _make_runtime=make_runtime,
                    _ensure_private_directory=lambda path: path.mkdir(parents=True, exist_ok=True),
                    browser_environment=lambda _runtime: os.environ.copy(),
                    _runtime_parent=lambda _workdir: workdir,
                    CHROMIUM=executable,
                )
                stdout, stderr = StringIO(), StringIO()
                previous = Path.cwd()
                try:
                    os.chdir(workdir)
                    with patch.object(browser, "_load_browser_guard", return_value=guard), \
                         redirect_stdout(stdout), redirect_stderr(stderr):
                        status = browser.main([
                            "--capture-api-json", "--api-drain-ms=5000", "--steps=steps.json",
                            f"http://127.0.0.1:{server.server_port}/",
                        ])
                finally:
                    os.chdir(previous)
                self.assertEqual(status, 0, stderr.getvalue())
                result = json.loads(stdout.getvalue())
                self.assertNotIn("token=private", stdout.getvalue())
                return result
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)

    def test_real_cli_drains_inflight_click_json_before_reporting(self) -> None:
        result = self._real_cli_click_json(redirect=False)
        self.assertEqual(result["api_json"][0]["body"], {"answer": "observed"})
        self.assertGreaterEqual(result["api_capture_wait"]["initial_pending_requests"], 1)
        self.assertEqual(result["api_capture_wait"]["watched_requests_remaining"], 0)
        self.assertFalse(result["api_capture_wait"]["deadline_reached"])

    def test_real_cli_drains_redirected_click_json(self) -> None:
        result = self._real_cli_click_json(redirect=True)
        self.assertEqual(result["api_json"][0]["body"], {"answer": "observed"})
        self.assertGreaterEqual(result["api_capture_wait"]["initial_pending_requests"], 1)
        self.assertEqual(result["api_capture_wait"]["watched_requests_remaining"], 0)
        self.assertFalse(result["api_capture_wait"]["deadline_reached"])

    def test_api_drain_has_no_browser_wait_without_pending_request(self) -> None:
        class Page:
            def wait_for_timeout(self, _milliseconds: int) -> None:
                raise AssertionError("no browser wait is needed")

        observations: dict = {}
        browser._drain_pending_api_requests(Page(), {}, observations, 1000)
        self.assertEqual(observations["api_capture_wait"]["pending_requests"], 0)
        self.assertFalse(observations["api_capture_wait"]["deadline_reached"])

    def test_api_drain_stops_at_cap_when_request_never_finishes(self) -> None:
        class Page:
            def wait_for_timeout(self, milliseconds: int) -> None:
                time.sleep(milliseconds / 1000)

        observations: dict = {}
        start = time.monotonic()
        browser._drain_pending_api_requests(Page(), {object(): "pending"}, observations, 80)
        self.assertLess(time.monotonic() - start, 0.4)
        self.assertEqual(observations["api_capture_wait"]["pending_requests"], 1)
        self.assertTrue(observations["api_capture_wait"]["deadline_reached"])

    def test_chained_request_does_not_extend_initial_drain(self) -> None:
        first, chained = object(), object()
        pending = {first: "initial"}

        class Page:
            calls = 0

            def wait_for_timeout(self, _milliseconds: int) -> None:
                self.calls += 1
                pending.pop(first)
                pending[chained] = "started after initial snapshot"

        page = Page()
        observations: dict = {}
        browser._drain_pending_api_requests(page, pending, observations, 1000)
        self.assertEqual(page.calls, 1)
        self.assertEqual(observations["api_capture_wait"]["initial_pending_requests"], 1)
        self.assertEqual(observations["api_capture_wait"]["watched_requests_remaining"], 0)
        self.assertEqual(observations["api_capture_wait"]["pending_requests"], 1)
        self.assertFalse(observations["api_capture_wait"]["deadline_reached"])

    def test_redirect_hop_remains_in_initial_drain(self) -> None:
        class RedirectRequest:
            def __init__(self, previous=None) -> None:
                self.redirected_from = previous

        first = RedirectRequest()
        second = RedirectRequest(first)
        pending = {first: "initial"}

        class Page:
            calls = 0

            def wait_for_timeout(self, _milliseconds: int) -> None:
                self.calls += 1
                if self.calls == 1:
                    pending.pop(first)
                    pending[second] = "redirect"
                else:
                    pending.pop(second)

        page = Page()
        observations: dict = {}
        browser._drain_pending_api_requests(page, pending, observations, 1000)
        self.assertEqual(page.calls, 2)
        self.assertEqual(observations["api_capture_wait"]["watched_requests_remaining"], 0)
        self.assertFalse(observations["api_capture_wait"]["deadline_reached"])

    def test_finished_request_stays_pending_until_body_is_recorded(self) -> None:
        callbacks = {}

        class Context:
            def on(self, name: str, callback) -> None:
                callbacks[name] = callback

        pending = browser._attach_api_capture(Context(), self.observations)
        response = Response(b'{"answer":"recorded"}')
        request = Request(response)
        request.frame = SimpleNamespace(url="https://target.test/page")
        original_body = response.body

        def body() -> bytes:
            self.assertIn(request, pending)
            return original_body()

        response.body = body
        callbacks["request"](request)
        callbacks["requestfinished"](request)
        self.assertEqual(pending, {})
        self.assertEqual(self.observations["api_json"][0]["body"], {"answer": "recorded"})

    def test_api_drain_reports_page_close_without_failing_observation(self) -> None:
        class Page:
            def wait_for_timeout(self, _milliseconds: int) -> None:
                raise browser.PlaywrightError("Target page, context or browser has been closed")

        observations: dict = {}
        browser._drain_pending_api_requests(Page(), {object(): "pending"}, observations, 1000)
        self.assertEqual(observations["api_capture_wait"]["pending_requests"], 1)
        self.assertTrue(observations["api_capture_wait"]["interrupted"])
        self.assertFalse(observations["api_capture_wait"]["deadline_reached"])

    def test_api_drain_option_requires_capture_mode(self) -> None:
        stderr = StringIO()
        guard = SimpleNamespace(job_workdir=lambda _cwd: Path.cwd())
        with patch.object(browser, "_load_browser_guard", return_value=guard), \
             redirect_stderr(stderr):
            status = browser.main(["--api-drain-ms=100", "https://target.test/"])
        self.assertEqual(status, 2)
        self.assertIn("--api-drain-ms requires --capture-api-json", stderr.getvalue())

    def test_cross_origin_long_poll_is_not_a_drain_dependency(self) -> None:
        callbacks = {}

        class Context:
            def on(self, name: str, callback) -> None:
                callbacks[name] = callback

        pending = browser._attach_api_capture(Context(), self.observations)
        request = type("Request", (), {
            "resource_type": "fetch", "method": "GET",
            "frame": SimpleNamespace(url="https://target.test/page"),
            "url": "https://other.test/long-poll",
        })()
        callbacks["request"](request)
        self.assertEqual(pending, {})

        class Page:
            def wait_for_timeout(self, _milliseconds: int) -> None:
                raise AssertionError("cross-origin polling must not stall capture")

        browser._drain_pending_api_requests(Page(), pending, self.observations, 1000)
        self.assertEqual(self.observations["api_capture_wait"]["pending_requests"], 0)

    def test_delayed_origin_a_json_survives_origin_b_popup(self) -> None:
        started = threading.Event()
        release = threading.Event()

        class OriginA(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                if self.path.startswith("/slow?"):
                    started.set()
                    release.wait(timeout=5)
                    body, mime = b'{"answer":"origin-a"}', "application/json"
                else:
                    body, mime = b"<html><body>origin-a</body></html>", "text/html"
                self.send_response(200)
                self.send_header("Content-Type", mime)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_args: object) -> None:
                pass

        class OriginB(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                body = b"<html><body>origin-b</body></html>"
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_args: object) -> None:
                pass

        first = http.server.ThreadingHTTPServer(("127.0.0.1", 0), OriginA)
        second = http.server.ThreadingHTTPServer(("127.0.0.1", 0), OriginB)
        threads = [threading.Thread(target=server.serve_forever, daemon=True)
                   for server in (first, second)]
        for thread in threads:
            thread.start()
        try:
            with sync_playwright() as playwright:
                chrome = playwright.chromium.launch(headless=True, channel="chromium")
                try:
                    context = chrome.new_context()
                    browser._attach_api_capture(context, self.observations)
                    page = context.new_page()
                    page.goto(f"http://127.0.0.1:{first.server_port}/")
                    page.evaluate("window.pending=fetch('/slow?token=private').then(r=>r.json())")
                    self.assertTrue(started.wait(timeout=5))
                    with page.expect_popup() as popup_info:
                        page.evaluate(f"window.open('http://127.0.0.1:{second.server_port}/')")
                    popup = popup_info.value
                    popup.wait_for_load_state()
                    release.set()
                    self.assertEqual(page.evaluate("window.pending"), {"answer": "origin-a"})
                    page.wait_for_timeout(100)
                    self.assertEqual(len(self.observations["api_json"]), 1)
                    self.assertEqual(self.observations["api_json"][0]["body"],
                                     {"answer": "origin-a"})
                finally:
                    release.set()
                    chrome.close()
        finally:
            release.set()
            for server in (first, second):
                server.shutdown()
                server.server_close()
            for thread in threads:
                thread.join(timeout=5)


if __name__ == "__main__":
    unittest.main()
