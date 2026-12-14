"""Bounded, private observation of repeated root shell results during a solve.

No command, output, or stable digest leaves this object. A repeated result is
only an advisory for re-evaluation in the active or next provider turn,
never a stop rule.
"""

from __future__ import annotations

from collections import Counter, deque
import ast
import hashlib
import json
import re
import secrets
import shlex


_NETWORK_COMMAND = re.compile(
    r"https?://|\b(?:curl|wget|httpx|requests|urllib|fetch|ncat|nc)\b",
    re.IGNORECASE,
)
_DIRECT_NETWORK_CLIENTS = frozenset({
    "curl", "wget", "httpx", "ncat", "nc", "ctf-browser", "ctf-browser-act",
})
_TRUSTED_SHELL_WRAPPER = "/usr/local/libexec/ctf-command/bash"
_PYTHON_EXECUTABLE = re.compile(r"^(?:python|python3(?:\.[0-9]+)?)$")
_PYTHON_HTTP_METHODS = frozenset({
    "get", "post", "request", "put", "patch", "delete", "head", "options",
})
_MAX_CLASSIFIER_PYTHON_BYTES = 8192
_AUTH_COMMAND = re.compile(
    r"\b(?:authorization|bearer|aws4-hmac|sigv4|x-api-key)\b|"
    r"(?:--user|-u)\s+[^\s]+:",
    re.IGNORECASE,
)
_CREDENTIAL_PAIRS = (
    ({"accesskeyid", "accesskey"}, {"secretaccesskey", "secretkey"}),
    ({"clientid"}, {"clientsecret"}),
    ({"username", "user"}, {"password", "passwd"}),
)
_CREDENTIAL_SINGLES = {"apikey", "accesstoken", "sessiontoken", "refreshtoken"}
_JSON_DOCUMENT_START = re.compile(r"[\[{]")


def _direct_network_execution(command: str) -> bool:
    """Conservatively count a launched network client, not a printed URL.

    This intentionally misses network calls hidden in scripts and shell chains;
    false negatives only suppress the optional second checkpoint.
    """
    try:
        words = shlex.split(command)
    except (ValueError, MemoryError, RecursionError):
        return False
    if not words:
        return False
    if words[0] == _TRUSTED_SHELL_WRAPPER and len(words) == 3 and words[1] == "-lc":
        return _trusted_shell_network_execution(words[2])
    index = 0
    while index < len(words) and re.fullmatch(r"[A-Za-z_][A-Za-z_0-9]*=.*", words[index]):
        index += 1
    if index < len(words) and words[index] == "timeout" and index + 2 < len(words):
        index += 2
    if index >= len(words):
        return False
    client = words[index].rsplit("/", 1)[-1].casefold()
    return (
        client in _DIRECT_NETWORK_CLIENTS
        and index + 1 < len(words)
        and words[index + 1] not in {"--help", "--version", "-h", "-V"}
    )


def _trusted_shell_network_execution(script: str) -> bool:
    """Use bounded static evidence from a trusted wrapper's first command.

    An AST call may sit on an untaken branch, so this is still an inference,
    not proof that a network request was actually dispatched.
    """
    first_line, _, rest = script.lstrip().partition("\n")
    try:
        words = shlex.split(first_line)
    except (ValueError, MemoryError, RecursionError):
        # A quoted `python -c` body can itself span multiple lines.
        try:
            words = shlex.split(script)
        except (ValueError, MemoryError, RecursionError):
            return False
    if not words:
        return False
    if _direct_network_execution(first_line):
        return True
    executable = words[0].rsplit("/", 1)[-1].casefold()
    if not _PYTHON_EXECUTABLE.fullmatch(executable):
        return False
    code = ""
    if len(words) >= 3 and words[1] == "-c":
        # shlex on the full script handles quoted multiline -c bodies.
        try:
            full_words = shlex.split(script)
        except (ValueError, MemoryError, RecursionError):
            return False
        if len(full_words) >= 3 and full_words[1] == "-c":
            code = full_words[2]
    elif len(words) >= 3 and words[1] == "-":
        delimiter = re.search(r"<<-?\s*['\"]?([A-Za-z_][A-Za-z_0-9]*)['\"]?", first_line)
        if delimiter is not None:
            marker = delimiter.group(1)
            code = rest.split("\n" + marker, 1)[0]
    if not code or len(code.encode("utf-8", errors="replace")) > _MAX_CLASSIFIER_PYTHON_BYTES:
        return False
    try:
        tree = ast.parse(code)
        nodes = tuple(ast.walk(tree))
    except (SyntaxError, ValueError, MemoryError, RecursionError):
        return False
    for node in nodes:
        if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute):
            continue
        call = node.func
        if (
            isinstance(call.value, ast.Name)
            and call.value.id in {"requests", "httpx"}
            and call.attr in _PYTHON_HTTP_METHODS
        ):
            return True
        if (
            call.attr == "urlopen"
            and isinstance(call.value, ast.Attribute)
            and call.value.attr == "request"
            and isinstance(call.value.value, ast.Name)
            and call.value.value.id == "urllib"
        ):
            return True
    return False


def _credential_opportunity(output: str, material: list[str] | None = None) -> bool:
    """Recognize structured credential fields; optionally return transient values.

    Callers must turn ``material`` into keyed fingerprints before returning.
    The observer never stores the parsed credential text.
    """

    if not 0 < len(output) <= 64 * 1024:
        return False

    def inspect(value: object, depth: int) -> bool:
        if depth > 4:
            return False
        if isinstance(value, dict):
            fields = {
                re.sub(r"[^a-z0-9]", "", name.casefold()): field.strip()
                for name, field in value.items()
                if isinstance(name, str) and isinstance(field, str) and len(field.strip()) >= 4
            }
            keys = set(fields)
            for first, second in _CREDENTIAL_PAIRS:
                first_match, second_match = keys & first, keys & second
                if first_match and second_match:
                    if material is not None:
                        material.extend((fields[next(iter(first_match))], fields[next(iter(second_match))]))
                    return True
            for key, field in fields.items():
                if key in _CREDENTIAL_SINGLES and len(field) >= 16:
                    if material is not None:
                        material.append(field)
                    return True
            return any(inspect(child, depth + 1) for child in value.values())
        if isinstance(value, list):
            return any(inspect(child, depth + 1) for child in value[:32])
        if isinstance(value, str) and value.lstrip().startswith(("{", "[")) and len(value) <= 64 * 1024:
            try:
                nested, _ = json.JSONDecoder().raw_decode(value.lstrip())
            except (TypeError, ValueError):
                return False
            return inspect(nested, depth + 1)
        return False

    # A shell result may contain a status prefix and several independent JSON
    # documents. Bound both input size and decode attempts; skip malformed
    # braces without keeping any parsed value after this call returns.
    decoder = json.JSONDecoder()
    position = 0
    for _ in range(32):
        marker = _JSON_DOCUMENT_START.search(output, position)
        if marker is None:
            break
        try:
            document, end = decoder.raw_decode(output, marker.start())
        except (TypeError, ValueError):
            position = marker.end()
            continue
        if inspect(document, 0):
            return True
        position = max(end, marker.end())
    return False


class SolveRepeatObserver:
    def __init__(self) -> None:
        self._key = secrets.token_bytes(32)
        self._pending: dict[str, tuple[bytes, bool, bool, bool, bool]] = {}
        self._recent: deque[tuple[bytes, bytes]] = deque(maxlen=6)
        self._recent_route_misses: deque[int] = deque(maxlen=6)
        self._hint_pending = False
        self._route_hint_pending = False
        self._credential_seen = False
        self._credential_fingerprints: tuple[tuple[int, bytes], ...] = ()
        self._credential_unvalidated_calls = 0
        self._credential_hint_pending = False
        self._credential_hint_issued = False
        self._credential_followup_armed = False
        self._credential_followup_calls = 0
        self._credential_followup_pending = False
        self._credential_followup_issued = False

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
        network_observation = bool(_NETWORK_COMMAND.search(command))
        direct_network_execution = _direct_network_execution(command)
        # A generic Authorization header can belong to an unrelated metadata
        # request. Only a command containing one of the observed values can
        # clear this particular credential opportunity.
        authenticated_request = bool(_AUTH_COMMAND.search(command)) and self._uses_observed_credential(data)
        self._pending[activity_id] = (
            self._digest(data), browser_observation, network_observation,
            authenticated_request, direct_network_execution,
        )

    def completed(self, activity_id: str | None, output: object, exit_code: object) -> None:
        pending = self._pending.pop(activity_id, None) if isinstance(activity_id, str) else None
        if pending is None:
            return
        command, browser_observation, network_observation, authenticated_request, direct_network_execution = pending
        # An apparent credential-use attempt can have no printable output or
        # an oversized response. Clear the opportunity before output filtering
        # so the next probes cannot produce a false advisory.
        if self._credential_seen and network_observation and authenticated_request:
            self._credential_seen = False
            self._credential_hint_pending = False
            self._credential_followup_armed = False
            self._credential_followup_pending = False
            self._credential_fingerprints = ()
        # A completed network call counts even if its output is silent or too
        # large to inspect. Provenance-linked credential use above clears the
        # opportunity before this checkpoint can advance.
        if (
            self._credential_seen and direct_network_execution
            and self._credential_followup_armed and not self._credential_followup_pending
        ):
            self._credential_followup_calls += 1
            if self._credential_followup_calls >= 6:
                self._credential_followup_pending = True
        if not isinstance(output, str):
            return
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

        material: list[str] = []
        if (
            not self._credential_hint_issued
            and network_observation
            and _credential_opportunity(output, material)
        ):
            self._credential_seen = True
            self._credential_unvalidated_calls = 0
            fingerprints = []
            for field in material[:8]:
                value = field.encode("utf-8", errors="replace")
                if 4 <= len(value) <= 512:
                    fingerprints.append((len(value), self._digest(value)))
            self._credential_fingerprints = tuple(fingerprints)
        elif self._credential_seen and network_observation:
            if not self._credential_hint_pending:
                self._credential_unvalidated_calls += 1
                if self._credential_unvalidated_calls >= 3:
                    self._credential_hint_pending = True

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

    def take_credential_hint(self) -> bool:
        pending = self._credential_hint_pending and not self._credential_hint_issued
        if pending:
            self._credential_hint_pending = False
            self._credential_hint_issued = True
        return pending

    def has_credential_hint(self) -> bool:
        return self._credential_hint_pending and not self._credential_hint_issued

    def acknowledge_credential_steer(self) -> bool:
        """Consume the first hint only on app-server acknowledgement.

        A next-turn prompt can consume the hint without arming this same-turn
        checkpoint.
        """
        if not self.take_credential_hint():
            return False
        if self._credential_seen:
            self._credential_followup_armed = True
            self._credential_followup_calls = 0
        return True

    def has_credential_followup(self) -> bool:
        return self._credential_followup_pending and not self._credential_followup_issued

    def take_credential_followup(self) -> bool:
        pending = self.has_credential_followup()
        if pending:
            self._credential_followup_pending = False
            self._credential_followup_issued = True
            self._credential_followup_armed = False
        return pending

    def end_credential_turn(self) -> None:
        """A later turn must not finish counting this same-turn checkpoint."""
        self._credential_followup_armed = False

    def has_credential_opportunity(self) -> bool:
        """Report only whether a live structured opportunity is still unvalidated."""

        return self._credential_seen

    def _digest(self, value: bytes) -> bytes:
        return hashlib.blake2s(value, key=self._key, digest_size=16).digest()

    def _uses_observed_credential(self, command: bytes) -> bool:
        if not self._credential_seen or not self._credential_fingerprints or len(command) > 8192:
            return False
        # Paired credentials must be linked as a pair. One copied value in an
        # unrelated Authorization header does not show that the pair was used.
        for length, fingerprint in self._credential_fingerprints:
            if not any(
                self._digest(command[index:index + length]) == fingerprint
                for index in range(len(command) - length + 1)
            ):
                return False
        return True
