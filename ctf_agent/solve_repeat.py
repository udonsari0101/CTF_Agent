"""Bounded, private observation of repeated root shell results during a solve.

No command, output, or stable digest leaves this object. A repeated result is
only an advisory for re-evaluation in the active or next provider turn,
never a stop rule.
"""

from __future__ import annotations

from collections import Counter, deque
import hashlib
import re
import secrets


class SolveRepeatObserver:
    def __init__(self) -> None:
        self._key = secrets.token_bytes(32)
        self._pending: dict[str, tuple[bytes, bool]] = {}
        self._recent: deque[tuple[bytes, bytes]] = deque(maxlen=6)
        self._recent_route_misses: deque[int] = deque(maxlen=6)
        self._hint_pending = False
        self._route_hint_pending = False

    def started(self, activity_id: str | None, command: object) -> None:
        if not isinstance(activity_id, str) or not isinstance(command, str):
            return
        data = command.encode("utf-8", errors="replace")
        if not data or len(data) > 64 * 1024:
            return
        if len(self._pending) >= 128:
            self._pending.clear()
        # Browser network logs can include automatic favicon and asset 404s.
        # Keep only a boolean so the observer never retains the command text.
        browser_observation = "ctf-browser-act" in command or "ctf-browser " in command
        self._pending[activity_id] = (self._digest(data), browser_observation)

    def completed(self, activity_id: str | None, output: object, exit_code: object) -> None:
        pending = self._pending.pop(activity_id, None) if isinstance(activity_id, str) else None
        if pending is None or not isinstance(output, str):
            return
        command, browser_observation = pending
        data = output.encode("utf-8", errors="replace")
        if not data or len(data) > 1024 * 1024:
            return
        result = self._digest(data + b"\0" + str(exit_code if type(exit_code) is int else "unknown").encode())
        signature = (command, result)
        self._recent.append(signature)
        if Counter(self._recent)[signature] >= 3:
            self._hint_pending = True

        # A different guessed URL changes both the command and its printed
        # output, although a framework's default 404 answers the same question.
        # Keep only bounded counts; never retain routes or response bodies.
        # A browser trace is evidence about the page, not a batch of guessed
        # URLs.  Leave its asset misses out of the route-enumeration advisory.
        route_misses = 0 if browser_observation else sum(
            bool(re.search(r"\b404\b", line))
            and bool(re.search(
                r"(?:not found|no route|unknown endpoint|cannot (?:get|post)|text/html)",
                line, re.IGNORECASE,
            ))
            for line in output[:16384].splitlines()
        )
        prior_route_misses = sum(self._recent_route_misses)
        self._recent_route_misses.append(min(route_misses, 3))
        if prior_route_misses < 3 <= sum(self._recent_route_misses):
            self._route_hint_pending = True

    def take_hint(self) -> bool:
        pending = self._hint_pending
        self._hint_pending = False
        return pending

    def take_route_hint(self) -> bool:
        pending = self._route_hint_pending
        self._route_hint_pending = False
        return pending

    def has_route_hint(self) -> bool:
        """Allow the active turn to deliver the advisory without consuming it.

        A failed or unsupported steer leaves the hint for the next turn.
        """
        return self._route_hint_pending

    def _digest(self, value: bytes) -> bytes:
        return hashlib.blake2s(value, key=self._key, digest_size=16).digest()
