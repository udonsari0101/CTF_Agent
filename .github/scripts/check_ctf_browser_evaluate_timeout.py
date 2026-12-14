"""A pending browser evaluation must return a bounded partial result."""

from __future__ import annotations

import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / "deploy" / "ctf-browser-act"


def chrome_executable() -> Path | None:
    configured = os.environ.get("CTF_BROWSER_TEST_CHROME")
    candidates = [Path(configured)] if configured else []
    candidates.extend((
        Path(r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
        Path("/usr/bin/chromium"),
        Path("/usr/bin/chromium-browser"),
    ))
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    try:
        from playwright.sync_api import sync_playwright
        with sync_playwright() as playwright:
            candidate = Path(playwright.chromium.executable_path)
            return candidate if candidate.is_file() else None
    except (ImportError, OSError):
        return None


def run_browser_child(workdir: Path, chrome: Path) -> int:
    loader = importlib.machinery.SourceFileLoader("ctf_browser_evaluate_check", str(SOURCE))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    assert spec is not None
    browser = importlib.util.module_from_spec(spec)
    loader.exec_module(browser)

    def make_runtime(_workdir: Path) -> Path:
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
        CHROMIUM=str(chrome),
    )
    with patch.object(browser, "_load_browser_guard", return_value=guard):
        return browser.main([
            "--steps=tmp/steps.json", "--output=tmp/result.json", "--timeout=1500",
            (workdir / "page.html").as_uri(),
        ])


class BrowserEvaluateTimeoutTests(unittest.TestCase):
    def test_pending_promise_preserves_prior_results_and_times_out(self):
        chrome = chrome_executable()
        if chrome is None:
            self.skipTest("local Chromium executable unavailable")
        with tempfile.TemporaryDirectory(prefix="ctf-browser-evaluate-") as directory:
            workdir = (Path(directory) / "ctf-job-evaluate" / "competition"
                       / "challenge" / "codex-workdir")
            workdir.mkdir(parents=True)
            (workdir / "tmp").mkdir()
            (workdir / "page.html").write_text(
                "<!doctype html><title>evaluate control</title><body>ready</body>",
                encoding="utf-8",
            )
            steps = [
                {"action": "evaluate", "expression": "document.title"},
                {"action": "evaluate", "expression": "() => 7"},
                {"action": "evaluate", "expression": "function () { return 11; }"},
                {"action": "evaluate", "expression": "async function () { return 13; }"},
                {"action": "evaluate", "expression": "globalThis.browserProbe = 17; browserProbe"},
                {"action": "evaluate", "expression":
                 "new Promise(resolve => setTimeout(() => resolve(19), 20))"},
                {"action": "evaluate", "expression": "new Promise(() => {})"},
                {"action": "evaluate", "expression": "41"},
            ]
            (workdir / "tmp" / "steps.json").write_text(json.dumps(steps), encoding="utf-8")

            completed = subprocess.run(
                [sys.executable, str(Path(__file__).resolve()), "--run-browser",
                 str(workdir), str(chrome)],
                cwd=workdir, capture_output=True, text=True, timeout=20, check=False,
            )
            self.assertEqual(completed.returncode, 2, completed.stderr)
            partial = json.loads(completed.stdout)
            saved = json.loads((workdir / "tmp" / "result.json").read_text(encoding="utf-8"))
            self.assertEqual(partial, saved)
            self.assertEqual(
                [action.get("result") for action in partial["actions"][1:7]],
                ["evaluate control", 7, 11, 13, 17, 19],
            )
            self.assertEqual(len(partial["actions"]), 8)
            self.assertEqual(partial["actions"][-1]["error"], "action_timeout")
            self.assertNotIn("ctf-browser-evaluate-timeout-", completed.stderr)


if __name__ == "__main__":
    if len(sys.argv) == 4 and sys.argv[1] == "--run-browser":
        raise SystemExit(run_browser_child(Path(sys.argv[2]), Path(sys.argv[3])))
    unittest.main()
