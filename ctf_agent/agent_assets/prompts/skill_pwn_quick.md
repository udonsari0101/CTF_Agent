# Skill Module: pwn (short entry point)

Use this short guide to choose the first experiment. The full, unchanged playbook is `../../skills/pwn_full.md`; open a topic reference below only when the evidence calls for it. The base manual controls the solve loop, notes, remote requests, Flag provenance, and submission.

## First evidence

1. Read `../chal_desc.md` and inventory `attachments/` and `extracted/`. Identify the executable, **target** architecture (separately from the solver host), supplied libc/loader, source, Dockerfile, and remote protocol. A ZIP-extracted ELF may lack its executable bit; if needed, `chmod u+x` the **working copy** before running it. For a non-native target or QEMU guest, open `../../skills/pwn_kernel_arch.md` before choosing debugger commands or gadgets.
2. Run `file`, `checksec`, and one normal input. Inspect the input-reading function and record requested length, actual return count, destination size, and visible output. One changed input is enough to test an initial hypothesis; do not start a broad scan before locating the relevant sink.
3. Prove one primitive locally: an out-of-bounds read/write, use-after-free, overwrite offset, format-string leak, or other behavior shown by the actual binary. Use GDB, a small reproducer, or source instrumentation. Save the exact input and observed effect. For a candidate write, distinguish control of a value from a usable write to a chosen target; record the first crash and the next unproved link in `notes/NEXT.md`.
4. Choose the shortest evidenced route to a genuine Flag. Match the supplied or remote libc before using symbol offsets. A local dummy Flag is not proof of the remote Flag. Keep a reproducible `solver.py`; verify the final path on the real target when one is supplied.

The solver sandbox may not provide a working PTY or core dump. For local pwntools processes use pipes when an interactive terminal is unnecessary; for offsets use direct `gdb -q -nx -batch` with a matching input transcript. Do not repeat a failed PTY/corefile approach. Check `command -v` before relying on optional tools. The sandbox does not expose Docker to solve jobs.

For VM-backed services, measure a normal launch from gate acceptance to the first guest response and inspect the supplied launch timeout. A client timeout before guest readiness is not an exploit verdict. Compare a clean request and the changed request on the same ready service, and keep the probe timeout within the instance lifetime. Start a long-lived local guest or service with a short startup call and a separate bounded readiness probe; do not let one foreground shell call wait for the service's entire lifetime. If you background it, record its PID and log path so you can inspect or stop only that process.

## Open a reference when the primitive requires it

| Evidence or next step | Read |
|---|---|
| Need sink inventory, crash localization, sanitizer/GDB experiments, a comparison oracle | `../../skills/pwn_debug.md` |
| Heap allocation, freed chunks, tcache, libc leak or exact glibc offsets | `../../skills/pwn_heap.md` |
| Saved return address, ROP, ret2libc, no-leak return, or seccomp | `../../skills/pwn_stack_rop.md`; for ret2libc identification and offsets also read `../../skills/pwn_heap.md` |
| Kernel image/rootfs, non-native CPU, AArch64 target, or QEMU system debugging | `../../skills/pwn_kernel_arch.md` |
| Build a pwntools solver, handle PoW, remote state, ASLR, or Flag output | `../../skills/pwn_remote.md` |

Read only the applicable reference; a cross-category target can need more than one. If the topic files leave a gap, consult `../../skills/pwn_full.md` rather than guessing. Continue to use `notes/{ANALYSIS,VULN,NEXT}.md` for findings and `submit-flag` only for a verified candidate.
