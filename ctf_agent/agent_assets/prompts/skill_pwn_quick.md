# Skill Module: pwn (short entry point)

Use this short guide to choose the first experiment. The full, unchanged playbook is `../../skills/pwn_full.md`; open a topic reference below only when the evidence calls for it. The base manual controls the solve loop, notes, remote requests, Flag provenance, and submission.

## First evidence

1. Read `../chal_desc.md` and inventory `attachments/` and `extracted/`. Identify the executable, architecture, supplied libc/loader, source, Dockerfile, and remote protocol. A ZIP-extracted ELF may lack its executable bit; if needed, `chmod u+x` the **working copy** before running it.
2. Run `file`, `checksec`, and one normal input. Inspect the input-reading function and record requested length, actual return count, destination size, and visible output. One changed input is enough to test an initial hypothesis; do not start a broad scan before locating the relevant sink.
3. Prove one primitive locally: an out-of-bounds read/write, use-after-free, overwrite offset, format-string leak, or other behavior shown by the actual binary. Use GDB, a small reproducer, or source instrumentation. Record the observed value and what it enables next.
4. Choose the shortest evidenced route to a genuine Flag. Match the supplied or remote libc before using symbol offsets. A local dummy Flag is not proof of the remote Flag. Keep a reproducible `solver.py`; verify the final path on the real target when one is supplied.

The solver sandbox may not provide a working PTY or core dump. For local pwntools processes use pipes when an interactive terminal is unnecessary; for offsets use direct `gdb -q -nx -batch` with a matching input transcript. Do not repeat a failed PTY/corefile approach. Check `command -v` before relying on optional tools. The sandbox does not expose Docker to solve jobs.

For a full-system QEMU target, measure one boot to an observable ready marker before choosing timeouts. If the guest supports repeated tests in one session, keep that guest and its serial/debug connection alive; do not reboot it for every payload. When a boot or test times out, inspect the saved serial output and process state before repeating it. A fixed `sleep` followed by `timeout` is not evidence that the guest failed. Use KVM only if the job actually exposes `/dev/kvm` and the host CPU matches the guest architecture; otherwise account for TCG boot time. Record the exact command and readiness observation in `notes/NEXT.md` so the next attempt does not pay for the same discovery.

## Open a reference when the primitive requires it

| Evidence or next step | Read |
|---|---|
| Need sink inventory, crash localization, sanitizer/GDB experiments, a comparison oracle | `../../skills/pwn_debug.md` |
| Heap allocation, freed chunks, tcache, libc leak or exact glibc offsets | `../../skills/pwn_heap.md` |
| Saved return address, ROP, ret2libc, no-leak return, or seccomp | `../../skills/pwn_stack_rop.md`; for ret2libc identification and offsets also read `../../skills/pwn_heap.md` |
| Kernel image/rootfs, non-native CPU, or QEMU system debugging | `../../skills/pwn_kernel_arch.md` |
| Build a pwntools solver, handle PoW, remote state, ASLR, or Flag output | `../../skills/pwn_remote.md` |

Read only the applicable reference; a cross-category target can need more than one. If the topic files leave a gap, consult `../../skills/pwn_full.md` rather than guessing. Continue to use `notes/{ANALYSIS,VULN,NEXT}.md` for findings and `submit-flag` only for a verified candidate.
