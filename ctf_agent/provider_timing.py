"""Content-free, monotonic timing for one provider turn.

The worker owns this object.  It never receives a prompt, response, command,
or provider-assigned identifier in its durable snapshot. ``setup_ms`` is the
turn time before a provider request is dispatched, including preparation of
another attempt before the first event; ``await_first_event_ms`` counts time
after dispatch while waiting for that event. Older records without
``setup_ms`` included setup in ``await_first_event_ms``. ``provider_gap`` is
time outside observed tools and explicit retries; it does not distinguish
model inference from network or client overhead. ``tool_ms`` is wall-clock
time with a completed root tool active, not time exclusively blocked on that
tool: provider events and other work may overlap it.
``tool_inflight_ms`` is the clipped wall time in an undrained overlap group;
it can include completed tools that overlapped an unfinished one. Neither
bucket measures time exclusively blocked on a tool.
"""

from __future__ import annotations

import time
from collections.abc import Callable


MAX_ACTIVE_TOOLS = 64
MAX_COUNT = 2**31 - 1


class ProviderTurnTiming:
    def __init__(self, clock_ns: Callable[[], int] = time.monotonic_ns):
        self.clock_ns = clock_ns
        self.started_ns = clock_ns()
        self.last_ns = self.started_ns
        self.first_event_ns: int | None = None
        self.request_dispatched_flag = False
        self.active_tools: set[str] = set()
        self.tool_overflow = False
        self.tool_identity_incomplete = False
        self.retry_active = False
        self.pending_tool_ns = 0
        self.pending_retry_ns = 0
        self.setup_ns = 0
        self.await_ns = 0
        self.tool_ns = 0
        self.retry_ns = 0
        self.provider_gap_ns = 0
        self.unknown_ns = 0
        self.event_count = 0
        self.provider_events_during_tool = 0
        self.tool_count = 0
        self.retry_count = 0
        self.max_gap_ns = 0
        self.current_gap_ns = 0
        self.finished = False

    def _advance(self) -> None:
        now = max(self.last_ns, self.clock_ns())
        delta = now - self.last_ns
        self.last_ns = now
        if self.tool_overflow or self.tool_identity_incomplete:
            self.unknown_ns += delta
        elif self.retry_active:
            self.pending_retry_ns += delta
        elif self.active_tools:
            self.pending_tool_ns += delta
        elif self.first_event_ns is None:
            if self.request_dispatched_flag:
                self.await_ns += delta
            else:
                self.setup_ns += delta
        else:
            self.provider_gap_ns += delta
            self.current_gap_ns += delta

    def request_dispatched(self) -> None:
        """Mark the content-free boundary immediately before sending a turn."""
        if self.finished:
            return
        self._advance()
        if self.first_event_ns is None:
            self.request_dispatched_flag = True

    def request_preparing(self) -> None:
        """Mark preparation of another attempt before any provider event."""
        if self.finished:
            return
        self._advance()
        if self.first_event_ns is None:
            self.request_dispatched_flag = False

    def provider_event(self) -> None:
        if self.finished:
            return
        self._advance()
        self.event_count = min(MAX_COUNT, self.event_count + 1)
        if self.active_tools:
            self.provider_events_during_tool = min(
                MAX_COUNT, self.provider_events_during_tool + 1
            )
        if self.first_event_ns is None:
            self.first_event_ns = self.last_ns
        elif not self.active_tools and not self.retry_active:
            self.max_gap_ns = max(self.max_gap_ns, self.current_gap_ns)
            self.current_gap_ns = 0

    def tool_started(self, activity_id: str | None) -> None:
        if self.finished:
            return
        self._advance()
        self.max_gap_ns = max(self.max_gap_ns, self.current_gap_ns)
        self.current_gap_ns = 0
        if not activity_id:
            self.tool_identity_incomplete = True
            return
        if len(self.active_tools) < MAX_ACTIVE_TOOLS and activity_id not in self.active_tools:
            self.active_tools.add(activity_id)
            self.tool_count = min(MAX_COUNT, self.tool_count + 1)
        elif activity_id not in self.active_tools:
            # Once the bounded identity table fills, subsequent durations
            # cannot be assigned safely to a tool or provider wait.
            self.tool_overflow = True

    def tool_completed(self, activity_id: str | None) -> None:
        if self.finished:
            return
        self._advance()
        if not activity_id or activity_id not in self.active_tools:
            self.tool_identity_incomplete = True
            return
        self.active_tools.remove(activity_id)
        if not self.active_tools:
            self.tool_ns += self.pending_tool_ns
            self.pending_tool_ns = 0

    def retry_started(self) -> None:
        if self.finished:
            return
        self._advance()
        self.max_gap_ns = max(self.max_gap_ns, self.current_gap_ns)
        self.current_gap_ns = 0
        self.retry_count = min(MAX_COUNT, self.retry_count + 1)
        self.retry_active = True

    def retry_recovered(self) -> None:
        if self.finished or not self.retry_active:
            return
        self._advance()
        self.retry_active = False
        self.retry_ns += self.pending_retry_ns
        self.pending_retry_ns = 0

    def finish(self, outcome: str) -> dict[str, int | str | bool | None]:
        if self.finished:
            raise RuntimeError("provider turn timing already finalized")
        self._advance()
        self.finished = True
        self.max_gap_ns = max(self.max_gap_ns, self.current_gap_ns)
        identified_tools = not (self.tool_overflow or self.tool_identity_incomplete)
        tool_inflight_ns = (
            self.pending_tool_ns if identified_tools and self.active_tools else 0
        )
        retry_inflight_ns = self.pending_retry_ns if self.retry_active else 0
        self.unknown_ns += (
            self.pending_tool_ns - tool_inflight_ns
            + self.pending_retry_ns - retry_inflight_ns
        )
        total_ms = (self.last_ns - self.started_ns) // 1_000_000
        parts = {
            "setup_ms": self.setup_ns // 1_000_000,
            "await_first_event_ms": self.await_ns // 1_000_000,
            "tool_ms": self.tool_ns // 1_000_000,
            "tool_inflight_ms": tool_inflight_ns // 1_000_000,
            "retry_ms": self.retry_ns // 1_000_000,
            "retry_inflight_ms": retry_inflight_ns // 1_000_000,
            "provider_gap_ms": self.provider_gap_ns // 1_000_000,
            "unknown_identity_ms": self.unknown_ns // 1_000_000,
        }
        # Only sub-millisecond rounding remains unattributed. Pending intervals
        # are clipped by _advance() at the turn end and exported separately.
        parts["unattributed_ms"] = total_ms - sum(parts.values())
        return {
            "outcome": outcome,
            "total_ms": total_ms,
            "first_event_ms": (
                (self.first_event_ns - self.started_ns) // 1_000_000
                if self.first_event_ns is not None else None
            ),
            "max_provider_gap_ms": self.max_gap_ns // 1_000_000,
            "event_count": self.event_count,
            "provider_events_during_tool": self.provider_events_during_tool,
            "tool_count": self.tool_count,
            "retry_count": self.retry_count,
            "unpaired_tool_count": len(self.active_tools),
            "tool_overflow": self.tool_overflow,
            "tool_identity_incomplete": self.tool_identity_incomplete,
            "timing_complete": not (
                self.active_tools or self.retry_active or self.tool_overflow
                or self.tool_identity_incomplete
            ),
            **parts,
        }
