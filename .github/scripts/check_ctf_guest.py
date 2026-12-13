"""Exercise detached guest lifetime across separate shell-like tool calls."""

from __future__ import annotations

import json
from importlib.machinery import SourceFileLoader
from importlib.util import module_from_spec, spec_from_loader
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.request
from unittest.mock import patch


HELPER = Path(__file__).resolve().parents[2] / "deploy" / "ctf-guest"


@unittest.skipUnless(sys.platform.startswith("linux"), "Linux process namespace required")
class GuestLifecycle(unittest.TestCase):
    def test_zombie_only_group_is_not_reported_as_running(self) -> None:
        loader = SourceFileLoader("ctf_guest_liveness_test", str(HELPER))
        spec = spec_from_loader(loader.name, loader)
        module = module_from_spec(spec)
        loader.exec_module(module)
        state = {"pid": 424242, "start_ticks": 700}
        with patch.object(module, "_process_info", return_value=(700, "Z", 424242)), \
             patch.object(module, "_session_live_groups", return_value=set()):
            self.assertFalse(module._same_guest_group(state))
        with patch.object(module, "_process_info", return_value=(700, "Z", 424242)), \
             patch.object(module, "_session_live_groups", return_value={424243}):
            self.assertTrue(module._same_guest_group(state))

    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="ctf-guest-test-")
        self.addCleanup(self.temporary.cleanup)
        self.workdir = Path(self.temporary.name)
        (self.workdir / "AGENTS.md").write_text("test\n", encoding="utf-8")
        self.names: list[str] = []
        self.addCleanup(self._stop_all)

    def _run(self, *arguments: str, timeout: float = 10) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(HELPER), *arguments],
            cwd=self.workdir, capture_output=True, text=True, timeout=timeout,
        )

    def _state(self, name: str) -> dict[str, object]:
        path = self.workdir / "tmp" / "guests" / name / "state.json"
        return json.loads(path.read_text(encoding="utf-8"))

    def _stop_all(self) -> None:
        for name in self.names:
            self._run("stop", name)

    def test_stop_signals_children_if_leader_exits_during_identity_check(self) -> None:
        loader = SourceFileLoader("ctf_guest_exit_race_test", str(HELPER))
        spec = spec_from_loader(loader.name, loader)
        module = module_from_spec(spec)
        loader.exec_module(module)
        directory = self.workdir / "tmp" / "guests" / "race"
        directory.mkdir(parents=True)
        state_path = directory / "state.json"
        state = {"pid": 424242, "start_ticks": 700, "log": "serial-1.log"}
        state_path.write_text(json.dumps(state), encoding="utf-8")
        with patch.object(module, "_paths", return_value=(directory, directory / ".lock", state_path)), \
             patch.object(module, "_read_state", return_value=state), \
             patch.object(module, "_same_guest_group", return_value=True), \
             patch.object(module, "_alive", return_value=True), \
             patch.object(module.os, "getsid", side_effect=ProcessLookupError), \
             patch.object(module, "_session_live_groups", side_effect=[{424243}, set(), set()]), \
             patch.object(module, "_process_start_ticks", return_value=None), \
             patch.object(module.os, "killpg") as killed:
            self.assertEqual(module._stop("race"), 0)
        killed.assert_called_once_with(424243, signal.SIGTERM)
        self.assertFalse(state_path.exists())

    def test_survives_parent_group_kill_and_reuses_same_pid(self) -> None:
        stub = self.workdir / "tmp" / "stub.py"
        stub.parent.mkdir()
        stub.write_text(
            "import socket,sys,time\n"
            "time.sleep(1.2)\n"
            "listener=socket.socket()\n"
            "listener.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)\n"
            "listener.bind(('127.0.0.1',int(sys.argv[1])))\n"
            "listener.listen()\n"
            "print('GUEST_READY',flush=True)\n"
            "while True:\n"
            " conn,_=listener.accept()\n"
            " with conn: conn.sendall(b'ACK:'+conn.recv(128))\n",
            encoding="utf-8",
        )
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        self.names.append("emulator")
        parent_code = (
            "import subprocess,sys,time; "
            "subprocess.run(sys.argv[1:],check=True,stdout=subprocess.DEVNULL); "
            "time.sleep(30)"
        )
        parent = subprocess.Popen(
            [sys.executable, "-c", parent_code, sys.executable, str(HELPER),
             "start", "emulator", "--", sys.executable, str(stub), str(port)],
            cwd=self.workdir, start_new_session=True,
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True,
        )
        state_path = self.workdir / "tmp" / "guests" / "emulator" / "state.json"
        try:
            until = time.monotonic() + 5
            while not state_path.is_file() and time.monotonic() < until:
                time.sleep(0.05)
            self.assertTrue(state_path.is_file(), "first tool call did not start guest")
            original_pid = self._state("emulator")["pid"]
            os.killpg(parent.pid, signal.SIGKILL)
            parent.wait(timeout=3)
            self.assertEqual(self._run("status", "emulator").returncode, 0)
            waiting = self._run("wait", "emulator", "--contains", "GUEST_READY", "--deadline", "3")
            self.assertEqual(waiting.returncode, 0, waiting.stderr + waiting.stdout)
            self.assertIn("verify target behavior separately", waiting.stdout)
            for payload in (b"first", b"second"):
                with socket.create_connection(("127.0.0.1", port), timeout=2) as client:
                    client.sendall(payload)
                    self.assertEqual(client.recv(128), b"ACK:" + payload)
                self.assertEqual(self._state("emulator")["pid"], original_pid)
            self.assertEqual(self._run("stop", "emulator").returncode, 0)
            self.assertEqual(self._run("status", "emulator").returncode, 4)
        finally:
            if parent.poll() is None:
                os.killpg(parent.pid, signal.SIGKILL)
                parent.wait(timeout=3)
            if parent.stderr:
                parent.stderr.close()

    def test_detached_http_callback_listener_lifecycle(self) -> None:
        listener = self.workdir / "tmp" / "callback.py"
        listener.parent.mkdir(exist_ok=True)
        listener.write_text(
            "from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer\n"
            "class Handler(BaseHTTPRequestHandler):\n"
            " def do_GET(self):\n"
            "  print('HIT:'+self.path,flush=True)\n"
            "  self.send_response(204);self.end_headers()\n"
            " def log_message(self,*args): pass\n"
            "server=ThreadingHTTPServer(('127.0.0.1',0),Handler)\n"
            "print('READY:'+str(server.server_port),flush=True)\n"
            "server.serve_forever()\n",
            encoding="utf-8",
        )
        self.names.append("callback")
        started = self._run("start", "callback", "--", sys.executable, str(listener))
        self.assertEqual(started.returncode, 0, started.stderr + started.stdout)
        ready = self._run("wait", "callback", "--contains", "READY:", "--deadline", "3")
        self.assertEqual(ready.returncode, 0, ready.stderr + ready.stdout)
        log_path = (self.workdir / "tmp" / "guests" / "callback"
                    / str(self._state("callback")["log"]))
        lines = log_path.read_text(encoding="utf-8").splitlines()
        port = int(next(line.split(":", 1)[1] for line in lines if line.startswith("READY:")))
        self.assertEqual(self._run("status", "callback").returncode, 0)
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/probe?tag=harmless", timeout=2) as response:
            self.assertEqual(response.status, 204)
        observed = self._run(
            "wait", "callback", "--contains", "HIT:/probe?tag=harmless", "--deadline", "2",
        )
        self.assertEqual(observed.returncode, 0, observed.stderr + observed.stdout)
        self.assertEqual(self._run("stop", "callback").returncode, 0)
        self.assertEqual(self._run("status", "callback").returncode, 4)

    def test_bounded_wait_reports_alive_without_marker(self) -> None:
        self.names.append("quiet")
        started = self._run("start", "quiet", "--", sys.executable, "-c", "import time;time.sleep(30)")
        self.assertEqual(started.returncode, 0, started.stderr)
        before = time.monotonic()
        wait = self._run("wait", "quiet", "--contains", "GUEST_READY", "--deadline", "0.2")
        self.assertEqual(wait.returncode, 3, wait.stderr + wait.stdout)
        self.assertLess(time.monotonic() - before, 2)
        self.assertIn("marker=absent", wait.stdout)

    def test_start_uses_explicit_workdir_for_relative_guest_assets(self) -> None:
        launch_dir = self.workdir / "extracted" / "chal" / "deploy"
        launch_dir.mkdir(parents=True)
        (launch_dir / "asset.txt").write_text("ASSET_READY\n", encoding="utf-8")
        script = launch_dir / "run.sh"
        script.write_text("#!/bin/sh\ncat ./asset.txt\nsleep 30\n", encoding="utf-8")
        script.chmod(0o700)
        self.names.append("relative")
        started = self._run(
            "start", "--cwd", "extracted/chal/deploy", "relative", "--", "./run.sh",
        )
        self.assertEqual(started.returncode, 0, started.stderr + started.stdout)
        guest_dir = self.workdir / "tmp" / "guests" / "relative"
        state = self._state("relative")
        serial_log = guest_dir / str(state["log"])
        self.assertEqual(serial_log.resolve().parent, guest_dir.resolve())
        self.assertTrue(serial_log.resolve().is_relative_to(self.workdir.resolve()))
        self.assertIn(str(serial_log), started.stdout)
        waited = self._run("wait", "relative", "--contains", "ASSET_READY", "--deadline", "3")
        self.assertEqual(waited.returncode, 0, waited.stderr + waited.stdout)

    def test_start_rejects_cwd_escape_and_symlink(self) -> None:
        launch_dir = self.workdir / "extracted"
        launch_dir.mkdir()
        (launch_dir / "link").symlink_to(self.workdir.parent, target_is_directory=True)
        inside = self.workdir / "safe" / "deploy"
        inside.mkdir(parents=True)
        (launch_dir / "link-inside").symlink_to(inside.parent, target_is_directory=True)
        for path in (
            "../", str(self.workdir.parent), "extracted/link",
            "extracted/link-inside/deploy", "extracted/missing",
        ):
            with self.subTest(path=path):
                result = self._run(
                    "start", "--cwd", path, "rejected", "--", sys.executable, "-c", "pass",
                )
                self.assertEqual(result.returncode, 2, result.stderr + result.stdout)
                self.assertIn("guest cwd", result.stderr)
                self.assertFalse((self.workdir / "tmp" / "guests" / "rejected").exists())

    def test_early_marker_survives_large_serial_output(self) -> None:
        self.names.append("verbose")
        command = "import time;print('GUEST_READY',flush=True);print('x'*180000,flush=True);time.sleep(30)"
        started = self._run("start", "verbose", "--", sys.executable, "-c", command)
        self.assertEqual(started.returncode, 0, started.stderr)
        waited = self._run("wait", "verbose", "--contains", "GUEST_READY", "--deadline", "2")
        self.assertEqual(waited.returncode, 0, waited.stderr + waited.stdout[:200])

    def test_stop_kills_process_group_after_leader_exits(self) -> None:
        self.names.append("children")
        command = (
            "import subprocess,signal,sys,time;"
            "subprocess.Popen([sys.executable,'-c',"
            "'import signal,time;signal.signal(signal.SIGTERM,signal.SIG_IGN);time.sleep(30)']);"
            "print('GUEST_READY',flush=True);time.sleep(30)"
        )
        started = self._run("start", "children", "--", sys.executable, "-c", command)
        self.assertEqual(started.returncode, 0, started.stderr)
        state = self._state("children")
        ready = self._run("wait", "children", "--contains", "GUEST_READY", "--deadline", "2")
        self.assertEqual(ready.returncode, 0, ready.stderr + ready.stdout)
        stopped = self._run("stop", "children", timeout=5)
        self.assertEqual(stopped.returncode, 0, stopped.stderr + stopped.stdout)
        # No live process in the original guest group may remain. Zombies may
        # be pending reaping by the worker's private PID-1 supervisor.
        for entry in Path("/proc").iterdir():
            if not entry.name.isdigit():
                continue
            try:
                fields = (entry / "stat").read_text().split(") ", 1)[1].split()
            except (OSError, IndexError):
                continue
            if int(fields[2]) == state["pid"] and fields[0] != "Z":
                self.fail("guest process group retained a live child")

    def test_stop_kills_child_when_original_leader_already_exited(self) -> None:
        self.names.append("orphan")
        command = (
            "import subprocess,sys;"
            "subprocess.Popen([sys.executable,'-c','import time;time.sleep(30)']);"
            "print('GUEST_READY',flush=True)"
        )
        started = self._run("start", "orphan", "--", sys.executable, "-c", command)
        self.assertEqual(started.returncode, 0, started.stderr)
        state = self._state("orphan")
        ready = self._run("wait", "orphan", "--contains", "GUEST_READY", "--deadline", "2")
        self.assertEqual(ready.returncode, 0, ready.stderr + ready.stdout)
        time.sleep(0.1)
        self.assertEqual(self._run("status", "orphan").returncode, 0)
        self.assertEqual(self._run("stop", "orphan", timeout=5).returncode, 0)
        for entry in Path("/proc").iterdir():
            if not entry.name.isdigit():
                continue
            try:
                fields = (entry / "stat").read_text().split(") ", 1)[1].split()
            except (OSError, IndexError):
                continue
            if int(fields[2]) == state["pid"] and fields[0] != "Z":
                self.fail("orphan guest process group retained a live child")

    def test_dead_guest_and_stale_pid_are_not_signalled(self) -> None:
        self.names.append("dead")
        started = self._run("start", "dead", "--", sys.executable, "-c", "raise SystemExit(0)")
        self.assertEqual(started.returncode, 0, started.stderr)
        time.sleep(0.15)
        wait = self._run("wait", "dead", "--contains", "GUEST_READY", "--deadline", "0.2")
        self.assertEqual(wait.returncode, 4, wait.stderr + wait.stdout)
        self.assertEqual(self._run("stop", "dead").returncode, 0)

        self.names.append("stale")
        started = self._run("start", "stale", "--", sys.executable, "-c", "import time;time.sleep(30)")
        self.assertEqual(started.returncode, 0, started.stderr)
        state = self._state("stale")
        pid = state["pid"]
        state["start_ticks"] += 1
        state_path = self.workdir / "tmp" / "guests" / "stale" / "state.json"
        state_path.write_text(json.dumps(state), encoding="utf-8")
        try:
            self.assertEqual(self._run("status", "stale").returncode, 4)
            self.assertEqual(self._run("stop", "stale").returncode, 0)
            self.assertTrue(Path(f"/proc/{pid}").exists(), "stale PID was signalled")
        finally:
            os.killpg(pid, signal.SIGKILL)


if __name__ == "__main__":
    unittest.main()
