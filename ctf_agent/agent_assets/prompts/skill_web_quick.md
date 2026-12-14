# Skill Module: web (quick entry)

Use this entry for the first observation. The complete web playbook is `../../skills/web_full.md`, and the optional technique guide is `../../skills/web_reference.md`. Open the relevant section before testing a technique; the base manual still controls notes, remote requests, Flag verification, and submission.

## First observation

1. Read `../chal_desc.md`, then inspect supplied files and any stated endpoint. If an endpoint exists, make one normal control request; if none exists, run the supplied app or inspect its reachable handlers. Record the request, response, and actor.
2. Write a compact path map in `notes/NEXT.md`: controlled input → reachable route/handler → guard → consumer → possible path to the Flag. For a black-box service, use observed links, forms, scripts, and API calls. Carry cookies, CSRF state, and returned IDs through one harmless write/readback in the same session.
   On retry or VM replacement, read restored observations first. Refresh changed addresses, session credentials, IDs, and one normal control per service. Reuse route and parser negatives only if the build and authorization are comparable; otherwise recheck one representative negative. Continue from the missing consumer instead of repeating the entire inventory. A prior handoff is evidence to check, not a substitute for a changed-condition control.
3. Rank two hypotheses by the cheapest test that could disprove each. Record the expected result, request/time budget, and actual difference from the normal control. A stored upload or accepted request is only one link in the chain; find the observed consumer before claiming its effect.
   For repeated scripts, use `timeout 30s python -u tmp/probe.py > tmp/probe.log 2>&1` (or a shorter cap), set per-request timeouts, and inspect partial results.

## Open the matching section before a specialised test

| Observation | Read |
|---|---|
| Supplied source, multiple handlers, or an async job | `../../skills/web_full.md` → `## Source-first when source ships` |
| Noisy oracle, rate limit, or broad scan under consideration | `../../skills/web_full.md` → `## Evidence budget on a live target` |
| Browser or admin bot behavior | `../../skills/web_reference.md` → `## Browser and callback experiments`; for client-side controls also `## Client-side (XSS, admin bot, CSP) — verify the bot's context` |
| Cache, navigation history, or session-dependent response | `../../skills/web_full.md` → opening paragraphs on browser context and action order; `../../skills/web_reference.md` → `## Browser and callback experiments` |
| Sanitizer or named framework component | `../../skills/web_reference.md` → `## Deviation table by stack — SAFE idiom → SMELL → probe` |
| A verified primitive needs a path to the Flag | `../../skills/web_reference.md` → `## Confirm the primitive against the live target (before escalating)` or `## Weaponization recipes (primitive → flag)` |

Name a probe family before testing it. Two rejected probes with the same control and the same observed response close that family until a new observation supports reopening it. A different actor, session, or action ordering is a different control; an async job still pending is not a rejection. Record the decisive observation and next missing link in `notes/NEXT.md` rather than expanding unchanged guesses.

For a browser-dependent path, keep dependent actions in one context. This minimal example checks the page without assuming a vulnerability:

```bash
cat > tmp/browser-steps.json <<'JSON'
[{"action":"wait_for","selector":"body"}]
JSON
ctf-browser-act --steps tmp/browser-steps.json https://TARGET/
```

For login, upload, popup, callback, and Firefox-specific examples, read `../../skills/web_reference.md` before the first test in that area. A local browser observation is a diagnostic control; verify the claimed effect through the actual attacker-controlled action and target actor.
