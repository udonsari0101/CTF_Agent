"""Check that an interactive guest PTY survives separate tool calls."""

from __future__ import annotations

import os
from pathlib import Path
import shlex
import signal
import subprocess
import sys
import tempfile
import time
import unittest


@unittest.skipUnless(sys.platform.startswith("linux"), "Linux PTY required")
class PwnTmuxSession(unittest.TestCase):
    def test_interactive_guest_survives_parent_shell_and_keeps_pid(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ctf-pwn-tmux-") as temporary:
            root = Path(temporary)
            socket_path = root / "guest.sock"
            log = root / "serial.log"
            stub = root / "stub.py"
            stub.write_text(
                "import sys,time\n"
                "time.sleep(0.5)\n"
                "print('GUEST_READY',flush=True)\n"
                "for line in sys.stdin: print('ACK:'+line.strip(),flush=True)\n",
                encoding="utf-8",
            )

            def tmux(*arguments: str) -> subprocess.CompletedProcess[str]:
                return subprocess.run(
                    ["tmux", "-S", str(socket_path), *arguments],
                    cwd=root, capture_output=True, text=True, timeout=5,
                )

            launch = [
                "tmux", "-S", str(socket_path), "new-session", "-d", "-s", "guest",
                f"{shlex.quote(sys.executable)} -u {shlex.quote(str(stub))}",
            ]
            parent_code = (
                "import subprocess,sys,time; "
                "subprocess.run(sys.argv[1:],check=True,stdout=subprocess.DEVNULL); "
                "time.sleep(30)"
            )
            parent = subprocess.Popen(
                [sys.executable, "-c", parent_code, *launch],
                cwd=root, start_new_session=True,
                stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True,
            )
            try:
                until = time.monotonic() + 5
                while not socket_path.exists() and time.monotonic() < until:
                    time.sleep(0.05)
                self.assertTrue(socket_path.exists(), "tmux socket not created")
                pipe = tmux("pipe-pane", "-t", "guest", "-o", f"cat >> {shlex.quote(str(log))}")
                self.assertEqual(pipe.returncode, 0, pipe.stderr)
                pane = tmux("display-message", "-p", "-t", "guest", "#{pane_pid}")
                self.assertEqual(pane.returncode, 0, pane.stderr)
                pid = int(pane.stdout.strip())
                os.killpg(parent.pid, signal.SIGKILL)
                parent.wait(timeout=3)

                until = time.monotonic() + 3
                while time.monotonic() < until:
                    capture = tmux("capture-pane", "-p", "-t", "guest", "-S", "-2000")
                    if "GUEST_READY" in capture.stdout:
                        break
                    time.sleep(0.05)
                self.assertIn("GUEST_READY", capture.stdout)
                for text in ("first", "second"):
                    sent = tmux("send-keys", "-t", "guest", text, "Enter")
                    self.assertEqual(sent.returncode, 0, sent.stderr)
                    until = time.monotonic() + 3
                    while time.monotonic() < until:
                        capture = tmux("capture-pane", "-p", "-t", "guest", "-S", "-2000")
                        if f"ACK:{text}" in capture.stdout:
                            break
                        time.sleep(0.05)
                    self.assertIn(f"ACK:{text}", capture.stdout)
                    self.assertEqual(
                        int(tmux("display-message", "-p", "-t", "guest", "#{pane_pid}").stdout.strip()),
                        pid,
                    )
                self.assertTrue(log.is_file())
                self.assertIn("ACK:second", log.read_text(encoding="utf-8", errors="replace"))
            finally:
                tmux("kill-server")
                if parent.poll() is None:
                    os.killpg(parent.pid, signal.SIGKILL)
                    parent.wait(timeout=3)
                if parent.stderr:
                    parent.stderr.close()


if __name__ == "__main__":
    unittest.main()
