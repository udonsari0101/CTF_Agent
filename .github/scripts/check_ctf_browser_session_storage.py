"""Exercise opt-in sessionStorage snapshots with a real local browser."""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
from functools import lru_cache
import http.server
from importlib.machinery import SourceFileLoader
from importlib.util import module_from_spec, spec_from_loader
from io import StringIO
import json
import os
from pathlib import Path
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from playwright.sync_api import CDPSession, Error as PlaywrightError, Page, sync_playwright


SOURCE = Path(__file__).resolve().parents[2] / "deploy" / "ctf-browser-act"
LOADER = SourceFileLoader("ctf_browser_session_storage_check", str(SOURCE))
SPEC = spec_from_loader(LOADER.name, LOADER)
assert SPEC is not None
browser = module_from_spec(SPEC)
LOADER.exec_module(browser)


@lru_cache(maxsize=1)
def _chrome() -> Path | None:
    candidates = [
        Path("/usr/bin/chromium"),
        Path("/usr/bin/chromium-browser"),
        Path(r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
        Path(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"),
    ]
    installed = next((path for path in candidates if path.is_file()), None)
    if installed is not None:
        return installed
    with sync_playwright() as playwright:
        downloaded = Path(playwright.chromium.executable_path)
    return downloaded if downloaded.is_file() else None


class Handler(http.server.BaseHTTPRequestHandler):
    seen: list[str] = []
    seen_referrers: list[tuple[str, str | None]] = []
    seen_fetch_sites: list[tuple[str, str | None]] = []

    def do_GET(self) -> None:
        self.seen.append(self.path)
        self.seen_referrers.append((self.path, self.headers.get("Referer")))
        self.seen_fetch_sites.append((self.path, self.headers.get("Sec-Fetch-Site")))
        if self.path == "/hold":
            time.sleep(0.5)
        if self.path == "/set":
            body = (b'<script>sessionStorage.setItem("tok","STORAGE_SECRET_1213");'
                    b'window.__mem=1;</script>set')
        elif self.path == "/logout-redirect":
            body = (b'<script>const had=sessionStorage.getItem("tok")!==null;'
                    b'sessionStorage.clear();location.replace("/show?had="+had)</script>'
                    b'<img src="/hold">')
        else:
            body = b'<script>window.__initialToken=sessionStorage.getItem("tok");</script>show'
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionAbortedError):
            # The redirect cancels the intentionally delayed /hold resource.
            pass

    def log_message(self, *_args: object) -> None:
        pass


@unittest.skipUnless(_chrome() is not None, "requires local Chrome/Chromium")
class BrowserSessionStorageTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="ctf-browser-storage-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.workdir = self.root / "ctf-job-storage" / "competition" / "challenge" / "codex-workdir"
        self.workdir.mkdir(parents=True)
        (self.workdir / "tmp").mkdir()
        self.server_a = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server_b = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        Handler.seen = []
        Handler.seen_referrers = []
        Handler.seen_fetch_sites = []
        self.threads = [
            threading.Thread(target=server.serve_forever, daemon=True)
            for server in (self.server_a, self.server_b)
        ]
        for thread in self.threads:
            thread.start()
        self.addCleanup(self._stop_servers)
        self.a = f"http://127.0.0.1:{self.server_a.server_port}"
        self.b = f"http://127.0.0.1:{self.server_b.server_port}"
        self.guard = browser._load_browser_guard()
        self.guard.CHROMIUM = str(_chrome())
        self.guard.job_workdir = lambda _cwd: self.workdir
        original_environment = self.guard.browser_environment
        self.guard.browser_environment = lambda runtime: {
            **os.environ, **original_environment(runtime),
        }

    def _stop_servers(self) -> None:
        for server in (self.server_a, self.server_b):
            server.shutdown()
            server.server_close()
        for thread in self.threads:
            thread.join(timeout=5)

    def run_browser(self, session: str, url: str, *, keep: bool,
                    steps: list[dict] | None = None, expected_status: int = 0):
        args = ["--session", session, "--timeout=10000", "--output=tmp/result.json"]
        if keep:
            args.append("--keep-session-storage")
        if steps:
            path = self.workdir / "steps.json"
            path.write_text(json.dumps(steps), encoding="utf-8")
            args.extend(["--steps", str(path)])
        args.append(url)
        stdout, stderr = StringIO(), StringIO()
        prior = Path.cwd()
        try:
            os.chdir(self.workdir)
            with patch.object(browser, "_load_browser_guard", return_value=self.guard), \
                    redirect_stdout(stdout), redirect_stderr(stderr):
                status = browser.main(args)
        finally:
            os.chdir(prior)
        self.assertEqual(status, expected_status, stderr.getvalue())
        output = stdout.getvalue()
        self.assertNotIn("STORAGE_SECRET_1213", output)
        self.assertNotIn("STORAGE_SECRET_1213", stderr.getvalue())
        saved = (self.workdir / "tmp" / "result.json").read_text(encoding="utf-8")
        self.assertNotIn("STORAGE_SECRET_1213", saved)
        self.assertEqual(json.loads(saved), json.loads(output))
        return json.loads(output)

    def test_two_calls_are_opt_in_and_isolated_by_origin_and_name(self) -> None:
        check = [{"action": "evaluate", "expression":
                  "sessionStorage.getItem('tok') === 'STORAGE_SECRET_1213'"}]
        self.run_browser("ordinary", self.a + "/set", keep=False)
        ordinary = self.run_browser("ordinary", self.a + "/show", keep=False, steps=check)
        self.assertIs(ordinary["actions"][-1]["result"], False)

        first = self.run_browser("kept", self.a + "/set", keep=True)
        self.assertIsNone(first["session_state"]["restored_origin"])
        second = self.run_browser("kept", self.a + "/show", keep=True,
                                  steps=check + [{"action": "evaluate", "expression":
                                                  "typeof window.__mem"},
                                                 {"action": "evaluate", "expression":
                                                  "window.__initialToken === 'STORAGE_SECRET_1213'"}])
        self.assertIs(second["actions"][-3]["result"], True)
        self.assertEqual(second["actions"][-2]["result"], "undefined")
        self.assertIs(second["actions"][-1]["result"], True)
        self.assertEqual(second["session_state"]["restored_origin"], self.a)

        other_origin = self.run_browser("kept", self.b + "/show", keep=True, steps=check)
        self.assertIs(other_origin["actions"][-1]["result"], False)
        other_session = self.run_browser("different", self.a + "/show", keep=True, steps=check)
        self.assertIs(other_session["actions"][-1]["result"], False)
        self.assertEqual(Handler.seen.count("/set"), 2)
        self.assertEqual(Handler.seen.count("/show"), 4)

        state = self.guard._persistent_runtime(self.workdir, "kept") / "session-storage.json"
        self.assertTrue(state.is_file())
        self.assertLessEqual(state.stat().st_size, browser.MAX_SESSION_STORAGE_FILE_BYTES)
        if os.name == "posix":
            self.assertEqual(state.stat().st_mode & 0o777, 0o600)

    def test_corrupt_state_never_restores(self) -> None:
        self.run_browser("corrupt", self.a + "/set", keep=True)
        state = self.guard._persistent_runtime(self.workdir, "corrupt") / "session-storage.json"
        state.write_text("broken", encoding="utf-8")
        check = [{"action": "evaluate", "expression":
                  "sessionStorage.getItem('tok') === 'STORAGE_SECRET_1213'"}]
        result = self.run_browser("corrupt", self.a + "/show", keep=True, steps=check)
        self.assertIs(result["actions"][-1]["result"], False)
        self.assertEqual(result["session_state"]["skipped"], "corrupt_state")

    def test_linked_state_never_restores_or_gets_replaced(self) -> None:
        state = self.guard._persistent_runtime(self.workdir, "linked") / "session-storage.json"
        outside = self.root / "outside.json"
        outside.write_text(json.dumps({"version": 1, "origins": {
            self.a: {"tok": "STORAGE_SECRET_1213"},
        }}), encoding="utf-8")
        try:
            state.symlink_to(outside)
        except (OSError, NotImplementedError):
            self.skipTest("symlink creation is unavailable")
        check = [{"action": "evaluate", "expression":
                  "sessionStorage.getItem('tok') === 'STORAGE_SECRET_1213'"}]
        result = self.run_browser("linked", self.a + "/show", keep=True, steps=check)
        self.assertIs(result["actions"][-1]["result"], False)
        self.assertEqual(result["session_state"]["skipped"], "unsafe_state")
        self.assertTrue(state.is_symlink())

    def test_state_schema_rejects_excess_data_and_non_http_origin(self) -> None:
        good = {"version": 1, "origins": {self.a: {"k": "v"}}}
        self.assertEqual(browser._valid_session_storage(good), good["origins"])
        self.assertIsNone(browser._valid_session_storage({
            "version": 1, "origins": {self.a: {"k": "x" * browser.MAX_SESSION_STORAGE_ORIGIN_BYTES}},
        }))
        self.assertIsNone(browser._valid_session_storage({
            "version": 1, "origins": {"file:///tmp/example": {"k": "v"}},
        }))

    def test_failed_step_still_saves_without_exposing_values(self) -> None:
        partial = self.run_browser(
            "failed-step", self.a + "/set", keep=True,
            steps=[{"action": "unsupported"}], expected_status=2,
        )
        self.assertEqual(partial["actions"][-1]["error"], "invalid_action")
        check = [{"action": "evaluate", "expression":
                  "sessionStorage.getItem('tok') === 'STORAGE_SECRET_1213'"}]
        resumed = self.run_browser("failed-step", self.a + "/show", keep=True, steps=check)
        self.assertIs(resumed["actions"][-1]["result"], True)

    def test_non_keep_named_call_invalidates_stale_snapshot(self) -> None:
        check = [{"action": "evaluate", "expression":
                  "sessionStorage.getItem('tok') === 'STORAGE_SECRET_1213'"}]
        self.run_browser("fresh-control", self.a + "/set", keep=True)
        fresh = self.run_browser("fresh-control", self.a + "/show", keep=False, steps=check)
        self.assertIs(fresh["actions"][-1]["result"], False)
        later = self.run_browser("fresh-control", self.a + "/show", keep=True, steps=check)
        self.assertIs(later["actions"][-1]["result"], False)
        self.assertIsNone(later["session_state"]["restored_origin"])

    def test_clear_then_navigate_same_origin_does_not_replay_snapshot(self) -> None:
        self.run_browser("same-logout", self.a + "/set", keep=True)
        check = {"action": "evaluate", "expression":
                 "sessionStorage.getItem('tok') === 'STORAGE_SECRET_1213'"}
        result = self.run_browser("same-logout", self.a + "/show", keep=True,
                                  steps=[{"action": "evaluate", "expression":
                                          "sessionStorage.clear()"},
                                         {"action": "goto", "url": self.a + "/show"},
                                         check])
        self.assertIs(result["actions"][-1]["result"], False)
        later = self.run_browser("same-logout", self.a + "/show", keep=True,
                                 steps=[check])
        self.assertIs(later["actions"][-1]["result"], False)

    def test_cross_origin_logout_does_not_revive_older_origin(self) -> None:
        self.run_browser("cross-logout", self.a + "/set", keep=True)
        self.run_browser("cross-logout", self.a + "/show", keep=True,
                         steps=[{"action": "evaluate", "expression":
                                 "sessionStorage.clear()"},
                                {"action": "goto", "url": self.b + "/show"}])
        state = self.guard._persistent_runtime(self.workdir, "cross-logout") / "session-storage.json"
        self.assertEqual(list(json.loads(state.read_text(encoding="utf-8"))["origins"]), [self.b])
        check = [{"action": "evaluate", "expression":
                  "sessionStorage.getItem('tok') === 'STORAGE_SECRET_1213'"}]
        later = self.run_browser("cross-logout", self.a + "/show", keep=True,
                                 steps=check)
        self.assertIs(later["actions"][-1]["result"], False)

    def test_client_redirect_during_initial_navigation_does_not_replay(self) -> None:
        self.run_browser("redirect-logout", self.a + "/set", keep=True)
        result = self.run_browser("redirect-logout", self.a + "/logout-redirect",
                                  keep=True, steps=[{"action": "evaluate", "expression":
                                                     "sessionStorage.getItem('tok') === null"}])
        self.assertIn("/show?had=true", Handler.seen)
        self.assertIs(result["actions"][-1]["result"], True)
        self.assertFalse(any(".ctf-browser-seed-" in event.get("url", "")
                             for event in result["network"]))

    def test_client_redirect_during_initial_goto_step_does_not_replay(self) -> None:
        self.run_browser("step-redirect", self.a + "/set", keep=True)
        result = self.run_browser("step-redirect", "", keep=True, steps=[
            {"action": "goto", "url": self.a + "/logout-redirect"},
            {"action": "evaluate", "expression": "sessionStorage.getItem('tok') === null"},
        ])
        self.assertIn("/show?had=true", Handler.seen)
        self.assertIs(result["actions"][-1]["result"], True)

    def test_existing_origin_storage_skips_snapshot_without_aborting(self) -> None:
        self.run_browser("already-present", self.a + "/set", keep=True)
        original_evaluate = Page.evaluate
        inserted = False

        def add_existing(page, expression, arg=None):
            nonlocal inserted
            if "sessionStorage.setItem" in expression and not inserted:
                inserted = True
                original_evaluate(page, "sessionStorage.setItem('existing', 'value')")
            return original_evaluate(page, expression, arg)

        with patch.object(Page, "evaluate", add_existing):
            result = self.run_browser("already-present", self.a + "/show", keep=True,
                                      steps=[{"action": "evaluate", "expression":
                                              "sessionStorage.getItem('existing') === 'value' && "
                                              "sessionStorage.getItem('tok') === null"}])
        self.assertTrue(inserted)
        self.assertIs(result["actions"][-1]["result"], True)
        self.assertIsNone(result["session_state"]["restored_origin"])
        self.assertEqual(result["session_state"]["skipped"], "already_present")

    def test_uncapturable_final_state_does_not_retain_old_snapshot(self) -> None:
        self.run_browser("oversize", self.a + "/set", keep=True)
        self.run_browser("oversize", self.a + "/show", keep=True,
                         steps=[{"action": "evaluate", "expression":
                                 "sessionStorage.clear(); sessionStorage.setItem('big','x'.repeat(300*1024)); 1"}])
        check = [{"action": "evaluate", "expression":
                  "sessionStorage.getItem('tok') === 'STORAGE_SECRET_1213'"}]
        later = self.run_browser("oversize", self.a + "/show", keep=True,
                                 steps=check)
        self.assertIs(later["actions"][-1]["result"], False)

    def test_initial_goto_step_restores_once(self) -> None:
        self.run_browser("goto-only", self.a + "/set", keep=True)
        steps = [{"action": "goto", "url": self.a + "/show"},
                 {"action": "evaluate", "expression":
                  "sessionStorage.getItem('tok') === 'STORAGE_SECRET_1213'"}]
        result = self.run_browser("goto-only", "", keep=True, steps=steps)
        self.assertIs(result["actions"][-1]["result"], True)

    def test_restored_navigation_matches_fresh_fetch_site_and_history(self) -> None:
        self.run_browser("baseline", self.a + "/show", keep=False)
        normal_site = [site for path, site in Handler.seen_fetch_sites if path == "/show"][-1]
        self.run_browser("history", self.a + "/set", keep=True)
        result = self.run_browser("history", self.a + "/show", keep=True,
                                  steps=[{"action": "back"}])
        self.assertEqual(result["url"], "about:blank")
        restored_site = [site for path, site in Handler.seen_fetch_sites if path == "/show"][-1]
        self.assertEqual(restored_site, normal_site)
        self.assertTrue(all(referrer is None for path, referrer in Handler.seen_referrers
                            if path == "/show"))

    def test_option_requires_named_session(self) -> None:
        output, error = StringIO(), StringIO()
        prior = Path.cwd()
        try:
            os.chdir(self.workdir)
            with patch.object(browser, "_load_browser_guard", return_value=self.guard), \
                    redirect_stdout(output), redirect_stderr(error):
                status = browser.main(["--keep-session-storage", self.a + "/show"])
        finally:
            os.chdir(prior)
        self.assertEqual(status, 2)
        self.assertIn("requires --session", error.getvalue())
        self.assertEqual(output.getvalue(), "")

    def test_option_rejects_firefox_without_launching(self) -> None:
        output, error = StringIO(), StringIO()
        prior = Path.cwd()
        try:
            os.chdir(self.workdir)
            with patch.object(browser, "_load_browser_guard", return_value=self.guard), \
                    redirect_stdout(output), redirect_stderr(error):
                status = browser.main(["--engine", "firefox", "--session", "login",
                                       "--keep-session-storage", self.a + "/show"])
        finally:
            os.chdir(prior)
        self.assertEqual(status, 2)
        self.assertIn("requires Chromium", error.getvalue())
        self.assertEqual(output.getvalue(), "")

    def test_failed_restore_cleanup_aborts_before_later_actions(self) -> None:
        self.run_browser("cleanup-error", self.a + "/set", keep=True)
        original_send = CDPSession.send

        def fail_cleanup(session, method, params=None):
            if method == "Network.setBypassServiceWorker" and params == {"bypass": False}:
                raise PlaywrightError("cleanup contains STORAGE_SECRET_1213")
            return original_send(session, method, params)

        output, error = StringIO(), StringIO()
        prior = Path.cwd()
        try:
            os.chdir(self.workdir)
            with patch.object(browser, "_load_browser_guard", return_value=self.guard), \
                    patch.object(CDPSession, "send", fail_cleanup), \
                    redirect_stdout(output), redirect_stderr(error):
                status = browser.main(["--session", "cleanup-error",
                                       "--keep-session-storage", self.a + "/show"])
        finally:
            os.chdir(prior)
        self.assertEqual(status, 2)
        self.assertIn("browser session restore cleanup failed", error.getvalue())
        self.assertNotIn("STORAGE_SECRET_1213", error.getvalue())
        self.assertEqual(output.getvalue(), "")
        self.assertNotIn("/show", Handler.seen)

    def test_restore_error_does_not_print_browser_exception_or_value(self) -> None:
        self.run_browser("restore-error", self.a + "/set", keep=True)
        original_evaluate = Page.evaluate

        def fail_seed(page, expression, arg=None):
            if "sessionStorage.setItem" in expression:
                raise PlaywrightError("seed contains STORAGE_SECRET_1213")
            return original_evaluate(page, expression, arg)

        output, error = StringIO(), StringIO()
        prior = Path.cwd()
        try:
            os.chdir(self.workdir)
            with patch.object(browser, "_load_browser_guard", return_value=self.guard), \
                    patch.object(Page, "evaluate", fail_seed), \
                    redirect_stdout(output), redirect_stderr(error):
                status = browser.main(["--session", "restore-error",
                                       "--keep-session-storage", self.a + "/show"])
        finally:
            os.chdir(prior)
        self.assertEqual(status, 2)
        self.assertIn("browser session restore setup failed", error.getvalue())
        self.assertNotIn("STORAGE_SECRET_1213", error.getvalue())
        self.assertEqual(output.getvalue(), "")
        self.assertNotIn("/show", Handler.seen)


if __name__ == "__main__":
    unittest.main()
