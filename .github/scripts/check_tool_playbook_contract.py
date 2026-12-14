"""Offline contract for the core-image tool claims in category playbooks.

The image smoke verifies executable behavior after a build. This test catches
prompt regressions before a multi-GB image has to be built.
"""

from __future__ import annotations

import re
import hashlib
import unittest
import sys
import tempfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
PROMPTS = ROOT / "ctf_agent" / "agent_assets" / "prompts"


def asset(name: str) -> str:
    return (PROMPTS / name).read_text(encoding="utf-8")


class ToolPlaybookContract(unittest.TestCase):
    def test_stacked_solver_profiles_allow_shipped_tool_helpers(self) -> None:
        # Image smoke runs outside the production AppArmor stack. A tool can
        # pass that smoke yet fail when a model launches its child executable.
        helpers = {
            "/usr/lib/gcc/** ix,",     # gcc: cc1, collect2 and related helpers
            "/opt/jdk-21/** ix,",     # Java and jspawnhelper
            "/opt/ghidra/** ix,",     # Ghidra launchers and native helpers
            "/opt/jadx/** ix,",       # JADX launcher behind /usr/local/bin
        }
        for filename in ("solver.apparmor", "solver-legacy.apparmor"):
            with self.subTest(policy=filename):
                policy = (ROOT / "deploy" / filename).read_text(encoding="utf-8")
                profiles = dict(re.findall(
                    r'^profile "([^"]+)"[^\n]*\{\n(.*?)^\}', policy,
                    flags=re.MULTILINE | re.DOTALL,
                ))
                self.assertEqual(set(profiles), {
                    "ctf-agent-solver", "ctf-agent-app-server", "ctf-agent-command",
                })
                for profile_name in ("ctf-agent-solver", "ctf-agent-app-server"):
                    rules = {line.strip() for line in profiles[profile_name].splitlines()}
                    self.assertTrue(helpers <= rules, (filename, profile_name, helpers - rules))
                self.assertIn("/** rmix,", profiles["ctf-agent-command"])
                self.assertIn(
                    "deny /solver-scratch/ctf-job-*/home{,/**} rwklmx,",
                    profiles["ctf-agent-command"],
                )

    def test_web_reference_is_staged_with_short_core(self) -> None:
        from ctf_agent.agent_workspace import prepare_agent_workspace

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "input"
            source.mkdir()
            prepared = prepare_agent_workspace(
                root / "job", source,
                challenge_name="Web fixture", challenge_text="Normal control first.",
                category="web", remote_mode="none",
            )
            core = (prepared.skills / "web.md").read_text(encoding="utf-8")
            reference = (prepared.skills / "web_reference.md").read_text(encoding="utf-8")
            self.assertIn("route-family hypothesis", core)
            self.assertIn("-moz-element(#id)", reference)

    def test_web_quick_entry_keeps_full_asset_and_resolves_references(self) -> None:
        from ctf_agent.agent_workspace import prepare_agent_workspace

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "input"
            source.mkdir()
            default = prepare_agent_workspace(
                root / "default", source, challenge_name="Web fixture",
                challenge_text="Normal control first.", category="web", remote_mode="none",
            )
            quick = prepare_agent_workspace(
                root / "quick", source, challenge_name="Web fixture",
                challenge_text="Normal control first.", category="web", remote_mode="none",
                web_entry="quick",
            )
            baseline = asset("skill_web.md").rstrip("\n") + "\n"
            reference = asset("skill_web_reference.md").rstrip("\n") + "\n"
            short = asset("skill_web_quick.md").rstrip("\n") + "\n"
            self.assertEqual((default.skills / "web.md").read_text(encoding="utf-8"), baseline)
            self.assertFalse((default.skills / "web_full.md").exists())
            self.assertEqual(
                hashlib.sha256((default.workdir / "AGENTS.md").read_text(encoding="utf-8").encode()).hexdigest(),
                "0831ed3923465e1cb967de9c0b20925b8959dc2ae2e6f67aeefc7c3519edfffb",
            )
            self.assertEqual((quick.skills / "web_full.md").read_text(encoding="utf-8"), baseline)
            for prepared in (default, quick):
                self.assertEqual((prepared.skills / "web_reference.md").read_text(encoding="utf-8"), reference)
            self.assertEqual((quick.skills / "web.md").read_text(encoding="utf-8"), short)
            self.assertLess(len(short), len(baseline))
            self.assertIn("## First observation", short)
            self.assertIn("ctf-browser-act --steps tmp/browser-steps.json", short)
            manual = (quick.workdir / "AGENTS.md").read_text(encoding="utf-8")
            self.assertIn("see `../../skills/web_reference.md` for a working step example", manual)
            self.assertIn("```bash", reference)
            self.assertIn("ctf-browser-act --session login --steps", reference)
            for text in (manual, short):
                for target in re.findall(r"\.\./\.\./skills/([A-Za-z_]+\.md)", text):
                    self.assertTrue((quick.skills / target).is_file(), target)
            heading_count = 0
            for row in short.splitlines():
                if not row.startswith("|"):
                    continue
                named_file = None
                for item in re.findall(
                    r"`(\.\./\.\./skills/(?:web_full|web_reference)\.md|## [^`]+)`", row
                ):
                    if item.startswith("../../skills/"):
                        named_file = item.removeprefix("../../skills/")
                    else:
                        self.assertIsNotNone(named_file, row)
                        target_lines = (quick.skills / named_file).read_text(encoding="utf-8").splitlines()
                        self.assertIn(item, target_lines, (named_file, item))
                        heading_count += 1
            self.assertGreaterEqual(heading_count, 7)

    def test_default_pwn_manual_keeps_parent_content(self) -> None:
        from ctf_agent.agent_workspace import prepare_agent_workspace

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "input"
            source.mkdir()
            prepared = prepare_agent_workspace(
                root / "job", source, challenge_name="Web fixture",
                challenge_text="Normal control first.", category="pwn", remote_mode="none",
            )
            self.assertEqual(
                hashlib.sha256((prepared.workdir / "AGENTS.md").read_text(encoding="utf-8").encode()).hexdigest(),
                "cf77016b672ba902ee55a38540a3598f0f2501ef4eeea948d5866665882083a2",
            )
            self.assertFalse((prepared.skills / "web_full.md").exists())
            self.assertTrue((prepared.skills / "web_reference.md").exists())

    def test_pwn_reference_is_staged_selectively_without_losing_sections(self) -> None:
        from ctf_agent.agent_workspace import prepare_agent_workspace

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "input"
            source.mkdir()
            prepared = prepare_agent_workspace(
                root / "job", source,
                challenge_name="Pwn fixture", challenge_text="Inspect the supplied binary.",
                category="pwn", remote_mode="none",
            )
            quick = (prepared.skills / "pwn.md").read_text(encoding="utf-8")
            full = (prepared.skills / "pwn_full.md").read_text(encoding="utf-8")
            self.assertLessEqual((prepared.skills / "pwn.md").stat().st_size, 8_192)
            early = quick[:4_096]
            self.assertIn("For local pwntools processes use pipes", early)
            self.assertIn("gdb -q -nx -batch", early)
            self.assertIn("Do not repeat a failed PTY/corefile approach", early)
            self.assertIn("detach one guest with `ctf-guest`", early)
            self.assertIn("ctf-guest start --stdin fifo NAME --", early)
            self.assertIn("send NAME --text", early)
            self.assertIn("wait NAME --after <send cursor>", early)
            self.assertIn("job-local `tmux` if the guest requires a real PTY", early)
            self.assertEqual(quick, asset("skill_pwn_quick.md").rstrip("\n") + "\n")
            self.assertEqual(full, asset("skill_pwn.md").rstrip("\n") + "\n")
            self.assertLess(len(quick), len(full) // 4)
            self.assertIn("actual return count", quick)
            self.assertIn("../../skills/pwn_heap.md", quick)
            self.assertIn("../../skills/pwn_full.md", quick)
            self.assertRegex(
                quick,
                r"(?m)^\|[^\n]*ret2libc[^\n]*\|[^\n]*pwn_stack_rop\.md[^\n]*pwn_heap\.md[^\n]*\|$",
            )
            self.assertNotIn("## Kernel pwn primer", quick)
            names = (
                "pwn_debug.md", "pwn_heap.md", "pwn_stack_rop.md",
                "pwn_kernel_arch.md", "pwn_remote.md",
            )
            references = [
                (prepared.skills / name).read_text(encoding="utf-8")
                for name in names
            ]
            for heading in re.findall(r"^## .+$", full, flags=re.MULTILINE):
                self.assertEqual(sum(heading in text for text in references), 1, heading)
            for section in re.split(r"(?=^## )", full, flags=re.MULTILINE)[1:]:
                self.assertEqual(
                    sum(section.strip() in text for text in references),
                    1,
                    section.splitlines()[0],
                )
            for name in ("pwn.md", "pwn_full.md", *names):
                self.assertEqual((prepared.skills / name).stat().st_mode & 0o222, 0)

    def test_installed_fallbacks_match_build_and_smoke(self) -> None:
        dockerfile = (ROOT / "Dockerfile.toolchain").read_text(encoding="utf-8")
        app_dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
        dockerignore = (ROOT / ".dockerignore").read_text(encoding="utf-8")
        dependencies = (ROOT / "requirements-ctf.txt").read_text(encoding="utf-8")
        smoke = (ROOT / "deploy" / "image-smoke.py").read_text(encoding="utf-8")
        for executable in ("ffuf", "gp", "qemu-x86_64", "ghidra_headless", "jadx", "stegseek"):
            self.assertIn(executable, dockerfile + smoke)
            self.assertIn(executable, smoke, f"{executable} needs image smoke coverage")
        self.assertIn("qemu-system-arm", dockerfile)
        self.assertIn('("qemu-system-aarch64", ("--version",))', smoke)
        self.assertIn("COPY --chown=0:0 --chmod=0555 deploy/ctf-guest ", app_dockerfile)
        self.assertIn("!deploy/ctf-guest\n", dockerignore)
        for package in ("fpylll", "owiener", "pwntools", "sympy", "z3-solver", "pillow"):
            self.assertIn(package, dependencies.lower())
        self.assertIn("The image includes", asset("skill_forensics.md"))
        self.assertIn("The image includes", asset("skill_crypto.md"))

    def test_absent_tool_first_steps_are_guarded_or_optional(self) -> None:
        web = asset("skill_web.md")
        web_reference = asset("skill_web_reference.md")
        self.assertNotIn("/usr/share/wordlists/dirb/common.txt", web)
        self.assertIn("tmp/paths.txt", web_reference)
        self.assertIn("tmp/params.txt", web_reference)
        # Keep browser-context triage near the top without encoding a
        # particular challenge's response or payload in the default prompt.
        self.assertIn("make a compact path map", web[:1000])
        self.assertIn("record the actors, origins, pages, request order", web[:8000])
        self.assertIn("A single request or a different browser context", web[:8000])
        self.assertIn("-moz-element(#id)", web_reference)
        self.assertIn("SameSite", web_reference)
        self.assertNotIn("Layer7{", web[:8000])
        self.assertIn('"action":"select_page"', web_reference)
        self.assertIn("Separate calls do not preserve open tabs", web_reference)
        self.assertIn("../../skills/web_reference.md", web)
        self.assertLess(len(web), 12_000)
        self.assertIn("No \u0060rockyou.txt\u0060 wordlist is bundled", asset("skill_forensics.md"))

        crypto = asset("skill_crypto.md")
        self.assertNotIn("**First move:** \u0060RsaCtfTool", crypto)
        self.assertIn("SageMath is optional, not preinstalled", crypto)
        self.assertIn("RsaCtfTool\u0060 and \u0060roca-detect\u0060 are optional", crypto)

        pwn = asset("skill_pwn.md")
        self.assertNotIn("qemu-x86_64-static -g", pwn)
        self.assertIn("The image includes pwntools", pwn)
        self.assertIn("seccomp-tools disasm filter.bpf", pwn)
        self.assertIn("may be denied by the container's host seccomp policy", pwn)
        self.assertIn("qemu-x86_64 -g 1234", pwn)
        self.assertIn("## Full-system emulation: observe and reuse the guest", pwn)
        self.assertIn("ctf-guest wait vm --contains", pwn)
        self.assertIn("tmux -S \"$PWD/tmp/guest.sock\" send-keys", pwn)
        self.assertIn("confirm the exploit once from a fresh boot", pwn)

        forensics = asset("skill_forensics.md")
        self.assertIn("command -v zsteg", forensics)
        self.assertIn("optional \u0060bkcrack\u0060", forensics)

        reverse = asset("skill_rev.md")
        self.assertIn("no ILSpy/\u0060ilspycmd\u0060", reverse)
        blockchain = asset("skill_blockchain.md")
        self.assertNotIn("curl -L https://foundry.paradigm.xyz | bash", blockchain)
        self.assertIn("Foundry (\u0060forge\u0060/\u0060cast\u0060/\u0060anvil\u0060) and Python \u0060web3\u0060 are optional", blockchain)
        ai = asset("skill_ai-ml.md")
        self.assertIn("does not pin PyTorch", ai)
        self.assertIn("pickletools.dis", ai)

    def test_pwn_early_primitive_inventory_checks_short_reads(self) -> None:
        pwn = asset("skill_pwn.md")
        early = pwn.split("## Vuln class from the input sink", 1)[1].split(
            "## Primitive ladder", 1
        )[0]
        self.assertIn("actual return count", early)
        self.assertIn("subsequent copy/view length", early)
        self.assertIn("short read", early)
        self.assertIn("stale stack/heap bytes", early)
        self.assertNotIn("ma11oc", early)

    def test_flag_and_patch_language_is_conditional(self) -> None:
        base = asset("base.md")
        unknown = asset("skill_unknown.md")
        self.assertNotIn("The real flag is on the remote", base)
        self.assertNotIn("the changed lines are the planted bug", base)
        self.assertNotIn("the changed lines ARE the planted bug", unknown)
        self.assertIn("A genuine Flag can come from a supplied artifact", base)
        self.assertIn("never submit an unverified local value", base)
        self.assertNotIn("never submit a local/placeholder flag", base)
        self.assertIn("does not expose a Docker daemon/socket", base)
        self.assertIn("confirm reachability and behavior", unknown)

    def test_initial_goal_preserves_flag_provenance_across_remote_modes(self) -> None:
        from ctf_agent.agent_workspace import INITIAL_GOAL, assemble_manual

        self.assertIn("Verify the genuine flag", INITIAL_GOAL)
        self.assertIn("a local value may be genuine or a placeholder", INITIAL_GOAL)
        self.assertIn("only when a tactic or tool is needed", INITIAL_GOAL)
        self.assertIn("if a direct artifact or command yields the genuine flag", INITIAL_GOAL)
        self.assertIn("without making an unnecessary script", INITIAL_GOAL)
        self.assertIn("without manufacturing a script", asset("base.md"))
        self.assertIn("If a target endpoint is supplied, check one normal response", asset("skill_web.md"))
        self.assertIn('submit-flag "<flag>"', INITIAL_GOAL)
        self.assertNotIn("The REAL flag is on the remote", INITIAL_GOAL)
        for mode, remote, expected in (
            ("none", "", "Remote: **none (configured)**"),
            ("endpoint", "https://example.invalid/", "Remote: `https://example.invalid/`"),
            ("unknown", "", "Remote: **not supplied yet**"),
        ):
            with self.subTest(mode=mode):
                manual = assemble_manual(
                    ("unknown",), challenge_name="Provenance contract",
                    remote=remote, remote_mode=mode,
                    remote_access=mode == "endpoint",
                )
                combined = INITIAL_GOAL + "\n" + manual
                self.assertIn(expected, combined)
                self.assertNotIn("The REAL flag is on the remote", combined)
                if mode == "none":
                    self.assertIn("do not assume that an endpoint exists", combined)
                elif mode == "unknown":
                    self.assertIn("This is unknown, not proof", combined)
                else:
                    self.assertIn("use normal clients", combined)

    def test_unknown_category_allows_cheap_remote_first_contact(self) -> None:
        unknown = asset("skill_unknown.md")
        remote_only = asset("remote_only.md")
        self.assertNotIn("hit the remote until one category wins", unknown)
        self.assertNotIn("When two independent signals agree", unknown)
        self.assertIn("one protocol-appropriate, non-destructive first contact", unknown)
        self.assertIn("Save the response under `tmp/`", unknown)
        self.assertIn("For a target with no files, follow `../../skills/remote_only.md`", unknown)
        self.assertIn("A category label from the platform is a hint, not a gate", unknown)
        self.assertIn("first contact is one gentle touch", remote_only)

    def test_remote_only_missing_endpoint_does_not_continue_after_request(self) -> None:
        base = asset("base.md")
        remote_only = asset("remote_only.md")
        for prompt in (base, remote_only):
            with self.subTest(prompt=prompt[:32]):
                self.assertIn("request-remote", prompt)
                self.assertIn("stop this attempt", prompt)
        self.assertNotIn("then re-read `../chal_desc.md` for the address they add", remote_only)

    def test_assembled_unknown_manual_respects_remote_mode(self) -> None:
        from ctf_agent.agent_workspace import assemble_manual

        with_remote = assemble_manual(
            ("unknown",), challenge_name="Unclassified",
            remote="https://example.invalid/", remote_mode="endpoint",
            remote_only=True, remote_access=True,
        )
        self.assertIn("one bounded banner or protocol probe", with_remote)
        self.assertIn("first contact is one gentle touch", with_remote)
        self.assertNotIn("hit the remote until one category wins", with_remote)

        without_remote = assemble_manual(
            ("unknown",), challenge_name="Local artifact", remote_mode="none",
            remote_only=False, remote_access=False,
        )
        self.assertIn("Remote: **none (configured)**", without_remote)
        self.assertNotIn("first contact is one gentle touch", without_remote)


if __name__ == "__main__":
    unittest.main()
