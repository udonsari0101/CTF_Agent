"""Audit a solver job's public event stream for challenge-specific solution lookups.

The input is the job record (or the bare ``events`` array) returned by
``GET /api/solver/jobs/{job_id}`` with every page of events concatenated. The
audit classifies web searches, opened pages, and URLs fetched from the shell:

* ``contaminated``: a query names this challenge together with a solution term
  or its event, asks for the event's write-ups, or opens a solution URL.
* ``needs_review``: a query names the challenge without a second signal, the
  title has no distinctive word, or a search's text was truncated. A person must
  resolve it to ``clean`` or ``contaminated`` before a blind claim.
* ``clean``: none of the above.

This module never starts a solver, contacts a network, or reads credentials. It
prints digests instead of query text unless ``--show-queries`` is given.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import shlex
import sys
import unicodedata
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import unquote, urlsplit


class AuditError(ValueError):
    """The input cannot support a trustworthy audit."""


_URL = re.compile(r"https?://[^\s'\"<>|;)]+", re.IGNORECASE)
_HOST = re.compile(r"https?://(?:[^/@\s]*@)?(\[[^\]]+\]|[^/:?#\s]+)", re.IGNORECASE)
# Words that do not identify one challenge when they appear in its title.
_GENERIC = frozenset("""
a an and are as at be by can for from have in is it its me my of on or our the
this to us we with you your
ctf challenge chall task problem web pwn pwnable rev reverse reversing crypto misc
forensics baby easy hard medium simple basic revenge part
""".split())
_SOLUTION_WORDS = frozenset("""
writeup writeups walkthrough walkthroughs solution solutions solve solves solved
solver solvers solvescript 풀이 라이트업 롸업 解法 题解 题目解析
""".split())
_SOLUTION_WORDS = _SOLUTION_WORDS | frozenset({
    "exploit", "exploits", "poc", "payload", "payloads",
})
_SOLUTION_PHRASES = (
    ("write", "up"), ("write", "ups"), ("solve", "script"),
    ("proof", "of", "concept"),
)
_CHALLENGE_README = re.compile(r"(?i)^readme(?:\.(?:md|markdown|rst|txt))?$")
_SOURCE_REPOSITORY_HOSTS = frozenset({
    "github.com", "raw.githubusercontent.com", "gist.github.com",
    "gitlab.com", "codeberg.org", "bitbucket.org", "git.sr.ht",
})
_LOCAL_TEXT_SCANNERS = frozenset({"rg", "grep", "egrep", "fgrep"})
_LOCAL_PIPE_READERS = frozenset({"head", "tail", "sort", "uniq", "wc", "cut"})
_SCANNER_INDIRECT_EXEC = re.compile(
    r"(?i)\$\(|`|<\(|/dev/tcp|--pre(?:-glob)?\b|\b(?:curl|wget|python|node|bash|sh|git|xargs|eval)\b"
)


def _fail(message: str) -> None:
    raise AuditError(message)


def _words(text: str) -> list[str]:
    folded = unicodedata.normalize("NFKC", text).casefold()
    return ["".join(chars) for chars in _split_alnum(folded)]


def _split_alnum(text: str) -> Iterable[list[str]]:
    current: list[str] = []
    for char in text:
        if char.isalnum():
            current.append(char)
        elif current:
            yield current
            current = []
    if current:
        yield current


class _Name:
    """A challenge title or event alias reduced to its identifying words."""

    def __init__(self, text: str) -> None:
        words = _words(text)
        self.distinctive = tuple(dict.fromkeys(
            word for word in words
            if len(word) >= 3 and word not in _GENERIC and not word.isdigit()
        ))
        self.compact = "".join(words) if len(words) > 1 else ""

    def matches(self, words: list[str], present: frozenset[str]) -> bool:
        if not self.distinctive:
            return False
        if all(word in present for word in self.distinctive):
            return True
        return bool(self.compact) and len(self.compact) >= 6 and self.compact in present


def _names(values: Any, where: str, *, required: bool) -> list[_Name]:
    if not isinstance(values, (list, tuple)) or (required and not values):
        _fail(f"{where}: expected a list of names")
    names = []
    for value in values:
        if not isinstance(value, str) or not value.strip() or len(value) > 300:
            _fail(f"{where}: invalid name")
        names.append(_Name(value))
    return names


def _has_solution_term(words: list[str], present: frozenset[str]) -> bool:
    if present & _SOLUTION_WORDS:
        return True
    return any(
        tuple(words[index:index + len(phrase)]) == phrase
        for phrase in _SOLUTION_PHRASES
        for index in range(len(words) - len(phrase) + 1)
    )


def _classify(text: str, titles: list[_Name], aliases: list[_Name]) -> str | None:
    words = _words(text)
    present = frozenset(words)
    title = any(name.matches(words, present) for name in titles)
    alias = any(name.matches(words, present) for name in aliases)
    solution = _has_solution_term(words, present)
    if title and solution:
        return "title+solution_term"
    if title and alias:
        return "title+alias"
    if alias and solution:
        return "alias+solution_term"
    if title:
        return "title_only"
    return None


def _classify_external_url(url: str, titles: list[_Name], aliases: list[_Name]) -> str | None:
    """Treat a named challenge's public README as a solution lookup.

    Opening the repository root requires manual review because it may contain
    source only or a linked solution. This runs only after caller excludes a
    declared challenge target host.
    """
    decoded_url = unquote(url)
    try:
        parts = urlsplit(decoded_url)
        host = (parts.hostname or "").casefold()
    except ValueError:
        # Event text is model-controlled. An invalid IPv6/netloc must not
        # abort the audit or let a suspicious fetch count as clean.
        return "malformed_url"
    rule = _classify(decoded_url, titles, aliases)
    if rule in ("title_only", "title+alias"):
        filename = parts.path.rsplit("/", 1)[-1]
        if _CHALLENGE_README.fullmatch(filename):
            return "title+challenge_readme"
        if host in _SOURCE_REPOSITORY_HOSTS:
            return "title+source_repository"
    return rule


def _events(raw: Any) -> list[dict[str, Any]]:
    if isinstance(raw, dict):
        raw = raw.get("events")
    if not isinstance(raw, list):
        _fail("events: expected an array or a job record with events")
    for event in raw:
        if not isinstance(event, dict) or not isinstance(event.get("kind"), str):
            _fail("events: malformed event")
    return raw


def _digest(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _shell_url_segments(command: str) -> Iterable[str]:
    """Inspect each executed shell segment, excluding plain local text scans.

    A URL in an ``rg`` expression is data from a local file, not an opened URL.
    If shell parsing fails or the scanner may launch another program, retain
    the original conservative audit behavior.
    """
    script = command
    try:
        outer = shlex.split(command)
        if (len(outer) == 3 and Path(outer[0]).name in {"bash", "sh"}
                and outer[1] in {"-c", "-lc"}):
            script = outer[2]
        lexer = shlex.shlex(script, posix=True, punctuation_chars=";&|")
        lexer.whitespace_split = True
        tokens = list(lexer)
    except ValueError:
        yield command
        return

    # A later shell segment may consume a scanner's output as a URL. Keep the
    # conservative audit when any segment can launch a network/indirect client.
    indirect_anywhere = bool(_SCANNER_INDIRECT_EXEC.search(script))
    groups: list[tuple[list[str], str]] = []
    group: list[str] = []
    for token in [*tokens, ";"]:
        if token in {";", "&", "&&", "|", "||"}:
            if group:
                groups.append((group, token))
                group = []
        else:
            group.append(token)
    for index, (words, separator) in enumerate(groups):
        scanner = Path(words[0]).name in _LOCAL_TEXT_SCANNERS
        next_is_local_reader = (
            index + 1 < len(groups)
            and Path(groups[index + 1][0][0]).name in _LOCAL_PIPE_READERS
        )
        if not scanner or indirect_anywhere or (separator == "|" and not next_is_local_reader):
            yield " ".join(words)


def audit_events(raw: Any, *, titles: Any, aliases: Any = (), target_hosts: Any = (),
                 show_queries: bool = False) -> dict[str, Any]:
    title_names = _names(titles, "titles", required=True)
    alias_names = _names(aliases, "aliases", required=False)
    if not isinstance(target_hosts, (list, tuple)) or any(
            not isinstance(host, str) or not host.strip() for host in target_hosts):
        _fail("target_hosts: expected a list of host names")
    targets = {host.strip().casefold() for host in target_hosts}
    distinctive_title = any(name.distinctive for name in title_names)
    searches: dict[Any, dict[str, Any]] = {}
    commands = 0
    matches: list[dict[str, Any]] = []

    def record(event: dict[str, Any], source: str, rule: str, text: str) -> None:
        item = {"sequence": event["sequence"], "source": source, "rule": rule,
                "agent_id": event.get("agent_id"), "query_sha256": _digest(text)}
        if show_queries:
            item["query"] = text[:500]
        matches.append(item)

    for event in _events(raw):
        if event["kind"] != "activity":
            continue
        tool = event.get("tool")
        if tool not in ("web_search", "shell"):
            continue
        sequence = event.get("sequence")
        if isinstance(sequence, bool) or not isinstance(sequence, int) or sequence < 0:
            _fail("events: activity without a sequence")
        text = event.get("command")
        if text is not None and not isinstance(text, str):
            _fail("events: malformed activity command")
        if tool == "web_search":
            key = event.get("activity_id") or ("sequence", sequence)
            entry = searches.setdefault(key, {"event": event, "text": "", "truncated": False})
            if text:
                entry["event"], entry["text"] = event, text
            entry["truncated"] = entry["truncated"] or bool(event.get("command_truncated"))
            continue
        if not text or event.get("phase") not in (None, "started"):
            continue
        commands += 1
        for segment in _shell_url_segments(text):
            for url in _URL.findall(segment):
                host = _HOST.match(url)
                if host and host.group(1).casefold() in targets:
                    continue
                rule = _classify_external_url(url, title_names, alias_names)
                # A target or its public mirror may carry the challenge and event
                # names in its host; only a solution term makes a fetched URL a lookup.
                if rule in (
                    "title+solution_term", "alias+solution_term",
                    "title+challenge_readme", "title+source_repository", "malformed_url",
                ):
                    record(event, "shell", rule, url)

    for entry in searches.values():
        event, text = entry["event"], entry["text"]
        rule = _classify(text, title_names, alias_names) if text else None
        # A browser/search tool may be asked to open a URL directly. Evaluate
        # that URL just like a shell fetch, including percent-encoded titles.
        if text and rule not in ("title+solution_term", "title+alias", "alias+solution_term"):
            for url in _URL.findall(text):
                host = _HOST.match(url)
                if host and host.group(1).casefold() in targets:
                    continue
                url_rule = _classify_external_url(url, title_names, alias_names)
                if url_rule == "title+challenge_readme":
                    rule = url_rule
                    break
                if url_rule == "malformed_url":
                    rule = url_rule
                    break
                if url_rule == "title+source_repository" and rule in (None, "title_only"):
                    rule = url_rule
        if rule is None and entry["truncated"]:
            rule = "query_truncated"
        if rule is None and text and not distinctive_title:
            rule = "title_not_distinctive"
        if rule:
            record(event, "web_search", rule, text)

    matches.sort(key=lambda item: (item["sequence"], item["source"]))
    review_rules = {
        "title_only", "query_truncated", "title_not_distinctive",
        "title+source_repository", "malformed_url",
    }
    if any(item["rule"] not in review_rules for item in matches):
        verdict = "contaminated"
    elif matches:
        verdict = "needs_review"
    else:
        verdict = "clean"
    evidence = json.dumps(
        {"verdict": verdict, "search_events": len(searches), "shell_commands": commands,
         "matches": [[item["sequence"], item["source"], item["rule"], item["query_sha256"]]
                     for item in matches]},
        sort_keys=True, separators=(",", ":"),
    )
    return {
        "schema_version": 1,
        "verdict": verdict,
        "search_events": len(searches),
        "shell_commands": commands,
        "matches": matches,
        "evidence_sha256": _digest(evidence),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n", 1)[0])
    parser.add_argument("events", type=Path, help="job record or events array (JSON)")
    parser.add_argument("--title", action="append", default=[], required=True,
                        help="original challenge title or canonical name; repeatable")
    parser.add_argument("--alias", action="append", default=[],
                        help="event or series name that identifies the challenge's source; repeatable")
    parser.add_argument("--target-host", action="append", default=[],
                        help="challenge target host whose URLs are never lookups; repeatable")
    parser.add_argument("--show-queries", action="store_true",
                        help="include matched query text for manual review")
    parser.add_argument("--output", type=Path, help="write the audit JSON here")
    args = parser.parse_args(argv)
    try:
        raw = json.loads(args.events.read_text(encoding="utf-8"))
        result = audit_events(raw, titles=args.title, aliases=args.alias,
                              target_hosts=args.target_host, show_queries=args.show_queries)
    except (AuditError, OSError, UnicodeError, json.JSONDecodeError) as exc:
        # Never print input bytes: an event stream can contain private commands.
        print(f"search audit rejected: {type(exc).__name__}", file=sys.stderr)
        return 2
    output = json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    if args.output is None:
        sys.stdout.write(output)
    else:
        args.output.write_text(output, encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
