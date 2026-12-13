# Solver CTF toolchain

The production image carries the default Python and system toolchain from the
original `ctf_agent.zip` `setup.sh`, including radare2, and a pinned subset of
the original `--full` tools. The category playbooks distinguish image tools
from optional tools, so a solve can choose an installed path before deciding
whether a challenge needs a job-local extra.

Debian 12 (bookworm) packages provide:

- binary analysis and tracing: GDB, GDB multiarch, binutils, QEMU user and x86
  system emulation, strace, ltrace, patchelf, GDB server and Apktool;
- forensics and steganography: Binwalk, Foremost, ExifTool, Sleuth Kit,
  Steghide, pngcheck, Poppler tools, MediaInfo, SoX, FFmpeg, Tesseract OCR,
  TShark, YARA, multimon-ng and TestDisk/PhotoRec;
- password, archive and kernel work: John the Ripper, p7zip and cpio;
- number theory: PARI/GP (`gp`);
- web and protocol analysis: headless Chromium through the `ctf-browser`
  job-local launcher, ffuf, sqlmap, nmap, DNS utilities, socat, whois, WABT and zbar;
- general analysis: Git, file, `xxd`, jq, ripgrep, netcat, OpenSSL, tmux and a C/C++
  build toolchain.

Radare2 is not shipped in bookworm. The image therefore installs the official
radare2 6.2.2 amd64 release package after verifying its pinned SHA-256 digest.
It installs the official statically linked ffuf 2.2.1 amd64 release the same
way. StegSeek 0.6 is installed from its verified upstream amd64 Debian package.
This repository and its deployment workflow target amd64.

Pwndbg 2026.10.22 is installed from its verified upstream Debian package and
provides the separate `pwndbg` debugger command. Websocat 1.14.1 is installed
from its verified static Linux release for interactive WebSocket problems.
GoReSym 3.4.1 is installed from its verified Linux release for Go symbol and
type recovery. `seccomp-tools` 1.6.1 and its `os` dependency are installed
from SHA-256-verified Ruby gems. The newer 1.7.1 gem was rejected after a
runtime check reproduced a Ruby syntax error on Debian 12's Ruby 3.1. Static
`disasm`/`emu` work without ptrace; `dump` needs ptrace and may be denied by
the host's container policy. These tools are selected from the challenge's
observed format and constraints, not run for every problem.

Native decompilation uses Ghidra 12.1.4 headless with Temurin JDK 21; Android
and JVM bytecode decompilation uses JADX 1.5.6. All three upstream archives are
SHA-256 verified in the Docker build. `ghidra_headless` and `jadx` are on
`PATH`. The original reverse and pwn skill commands can call the installed
`DecompileAll.java` and `DecompileFn.java` scripts. They write C output under
the current job's `tmp/` directory by default, or to an explicit output path.
`GHIDRA_HEADLESS_MAXMEM` defaults to 4G and may be overridden for a large binary.

Apktool, GDB server, Nmap, sqlmap and TestDisk/PhotoRec are installed from
bookworm packages. Image smoke checks their executables and runs their version
commands where those are available. Apktool adds a Java runtime to the image;
it does not replace native reverse engineering with radare2 or angr.

The Python analysis set pins the mutually compatible native-wheel versions
used by CI: angr 9.2.223 with Capstone 5.0.6, Unicorn 2.1.2 and Z3 4.13.0.0;
fpylll 0.6.4 with its otherwise undeclared cysignals 1.12.6 runtime;
LIEF 0.17.6; owiener 1.0.10; pefile 2024.8.26; Volatility 3 2.28.0; and
yara-python 4.5.4. Volatility's `full` extra is deliberately not used because
its Pillow constraint conflicts with the image's current Pillow version; the
specific Capstone, cryptography, Pillow and YARA capabilities it needs are
already installed independently. NetworkX is a direct dependency for graph
and path puzzles.

CI checks this toolchain twice. The networkless image smoke runs representative
local operations: radare2 parses `/bin/true`, angr loads it, Claripy solves a
small constraint, fpylll reduces a lattice, LIEF parses an ELF, owiener recovers
a known weak RSA key, YARA compiles and matches a rule, and Volatility reports
the pinned framework version. It compiles and decompiles tiny native and Java
programs with Ghidra and JADX, evaluates a PARI/GP factorization, and checks
StegSeek startup. It also renders a local page to PNG through the
same `ctf-browser` launcher available to a solve. Pwndbg's `vmmap` command
and Websocat's CLI are checked in the image. A byte round-trip through `xxd`
verifies that hex conversion works, rather than merely finding the executable.
The worker readiness canary
repeats a compact set and the browser render through Codex's real AppArmor
command profile. Claude jobs check the provider-to-command inspection
boundary before sending a model request. The readiness canary also attempts a
child-process strace and publishes `toolchain_trace_functional` as a capability
diagnostic. That check does not gate readiness because Docker's default seccomp
on some older kernels denies ptrace even though the AppArmor command boundary
is intact. It allocates separate writable `HOME`, `XDG_CACHE_HOME` and `TMPDIR`
directories below the dedicated job scratch so a parser never needs access to
the provider's credential home.

Solve jobs have direct DNS and Internet sockets, so the restored playbooks can
use curl, ffuf, pwntools, Git, public symbol downloads and remote RPC endpoints
the same way as the original CLI agent. A challenge command keeps local caches
below `codex-workdir/tmp` and sets `HOME`, `XDG_CACHE_HOME` and `TMPDIR` to
writable job paths. Job scratch is a dedicated disk-backed bind mount; Compose
does not impose a solver memory, process-count or scratch-size ceiling.
Archive expansion likewise has no default byte, member, time, compression-ratio
or helper-memory ceiling. Deployments can opt into each ceiling with
`CTF_SOLVER_ARCHIVE_MAX_*`; streamed writes always preserve
`CTF_SOLVER_MIN_FREE_BYTES` on the scratch filesystem (5 GiB for the managed
Windows installation; 1 GiB for the generic container default).

`ctf-browser` uses headless Chromium with a fresh profile, cache, crash
directory and short runtime directory under the current job scratch by default.
`ctf-browser --session NAME` reuses a named profile within that job, preserving
persistent cookies and localStorage across calls. Session-only cookies,
sessionStorage, and open tabs do not survive a one-shot Chromium exit; keep one
Chromium/DevTools process running or use an explicit cookie jar for those flows.
Named profiles are job-local and are not carried into a restarted solve. A solve
may request a DevTools port for browser automation; its address is fixed to
`127.0.0.1` inside that solver container. General Internet access remains
available to Chromium and every other challenge tool.

`ctf-browser-act` also defaults to Chromium. For a browser behavior that depends
on Firefox, run its first local check with `--engine firefox --install-missing`;
later calls in the same solve job use `--engine firefox`. The pinned Playwright
Firefox build is downloaded into that job's scratch directory only (about
315 MiB in the 2026-11-28 smoke test), after checking enough free space to
preserve the configured solver storage floor plus installation headroom. It is
removed with the job and does not enlarge the distributed container image.
Named Firefox and Chromium sessions use separate profiles. The optional
download requires network access; a failed browser launch is a tool error, not
evidence that a challenge payload failed.

`ctf-browser-act --session NAME --keep-session-storage` optionally saves up to
256 KiB of the final active top-level HTTP(S) page's `sessionStorage` in a private,
job-local file and restores it once for the next call's initial exact origin.
The option requires Chromium and an initial URL or a first `goto` step. The
file is written atomically with mode 0600 under the existing session lock.
Only origin and diagnostic status appear in the JSON result; storage values
remain in the browser state file. This does not restore tabs, history,
JavaScript heap, or WebSockets, and it does not automatically revisit a URL.
Navigating to another origin replaces the old origin's snapshot, so returning
later cannot resurrect storage that was cleared before navigation.
Without this flag, the existing fresh-tab behavior remains in effect.
A named `ctf-browser-act` call without the flag also invalidates any earlier
opt-in snapshot for that name, so a later opt-in call cannot revive stale state.

QEMU system emulation uses software TCG and can run with `-nographic` and
`-snapshot`. The solver can debug its own child processes with GDB or strace
when the host seccomp implementation permits it. Host KVM, GPU, USB, display
sockets, Docker control and privileged mode are not mounted into a solver:
each would give the challenge workload access to shared host resources and
therefore cannot satisfy the requirement that the server remain unaffected.

A separate `bwrap` executable is not installed in the solver image. On the
server, the dedicated AppArmor command profile and `no-new-privileges` form
the external execution boundary, so Codex uses its external-sandbox policy.
The Docker Desktop local profile instead permits the unprivileged namespace
operations needed by Codex's workspace-write path; see
[local solver namespace profile](../../deploy/local-seccomp.README.md).

The playbooks' installed first paths are: ffuf/curl/Python httpx for web;
PARI/GP, fpylll, gmpy2, SymPy, Z3, PyCryptodome and owiener for crypto;
pwntools, ROPgadget, ropper, GDB/pwndbg, seccomp-tools, QEMU user/system,
GoReSym and Ghidra for
pwn/reverse; and Binwalk, ExifTool, pngcheck, Pillow, StegSeek, Steghide,
Sleuth Kit, TShark, Volatility 3 and John for forensics. The image does not
bundle a web or password wordlist. The playbooks construct small,
challenge-derived lists before using ffuf or a password cracker.

Optional extras outside the core image include SageMath, RsaCtfTool,
roca-detect, cvc5, Foundry, Python web3, REA, ILSpy/ilspycmd,
Il2CppDumper, Blutter, AFL++, one_gadget, bkcrack, zsteg,
hashcat, outguess, ImageMagick, Aircrack-ng, specialized web scanners,
and deep-learning frameworks such as PyTorch/Transformers. Their absence
does not imply the corresponding category is unsupported: each playbook now
starts with installed inspection tools and identifies where a specialized
dependency would be needed. This is a source/image contract; run the image
smoke against a built release digest to verify a specific deployment.
