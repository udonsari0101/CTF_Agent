# Skill Module: pwn (short entry point)

Use this short guide to choose the first experiment. The full, unchanged playbook is `../../skills/pwn_full.md`; open a topic reference below only when the evidence calls for it. The base manual controls the solve loop, notes, remote requests, Flag provenance, and submission.

## First evidence

1. Read `../chal_desc.md` and inventory `attachments/` and `extracted/`. Identify the executable, architecture, supplied libc/loader, source, Dockerfile, and remote protocol. A ZIP-extracted ELF may lack its executable bit; if needed, `chmod u+x` the **working copy** before running it.
2. Run `file`, `checksec`, and one normal input. Inspect the input-reading function and record requested length, actual return count, destination size, and visible output. One changed input is enough to test an initial hypothesis; do not start a broad scan before locating the relevant sink.
3. Prove one primitive locally: an out-of-bounds read/write, use-after-free, overwrite offset, format-string leak, or other behavior shown by the actual binary. Use GDB, a small reproducer, or source instrumentation. Record the observed value and what it enables next.
4. Choose the shortest evidenced route to a genuine Flag. Match the supplied or remote libc before using symbol offsets. A local dummy Flag is not proof of the remote Flag. Keep a reproducible `solver.py`; verify the final path on the real target when one is supplied.

The solver sandbox may not provide a working PTY or core dump. For local pwntools processes use pipes when an interactive terminal is unnecessary; for offsets use direct `gdb -q -nx -batch` with a matching input transcript. Do not repeat a failed PTY/corefile approach. Check `command -v` before relying on optional tools. The sandbox does not expose Docker to solve jobs.

For full-system QEMU or firmware, detach one guest with `ctf-guest`. If `run.sh` refers to files relative to its own directory, launch from the challenge workdir with `ctf-guest start --cwd extracted/chal/deploy NAME -- ./run.sh` (replace the example directory with the real one). If serial input is needed, use `ctf-guest start --stdin fifo NAME -- ...` (add `--cwd` before `NAME` when needed), then `send NAME --text ...` and `wait NAME --after <send cursor> --contains ...`; use job-local `tmux` if the guest requires a real PTY. Poll observed output instead of a fixed sleep, and stop the old guest before a fresh boot. See `../../skills/pwn_kernel_arch.md`; a ready marker does not prove the exploit worked.

## Open a reference when the primitive requires it

| Evidence or next step | Read |
|---|---|
| Need sink inventory, crash localization, sanitizer/GDB experiments, a comparison oracle | `../../skills/pwn_debug.md` |
| Heap allocation, freed chunks, tcache, libc leak or exact glibc offsets | `../../skills/pwn_heap.md` |
| Saved return address, ROP, ret2libc, no-leak return, or seccomp | `../../skills/pwn_stack_rop.md`; for ret2libc identification and offsets also read `../../skills/pwn_heap.md` |
| Full-system QEMU/firmware, kernel image/rootfs, or non-native CPU | `../../skills/pwn_kernel_arch.md` |
| Build a pwntools solver, handle PoW, remote state, ASLR, or Flag output | `../../skills/pwn_remote.md` |

Read only the applicable reference; a cross-category target can need more than one. If the topic files leave a gap, consult `../../skills/pwn_full.md` rather than guessing. Continue to use `notes/{ANALYSIS,VULN,NEXT}.md` for findings and `submit-flag` only for a verified candidate.
