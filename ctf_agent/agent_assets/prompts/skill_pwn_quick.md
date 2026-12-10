# Skill Module: pwn (short entry point)

Use this short guide to choose the first experiment. The full, unchanged playbook is `../../skills/pwn_full.md`; open a topic reference below only when the evidence calls for it. The base manual controls the solve loop, notes, remote requests, Flag provenance, and submission.

## First evidence

1. Read `../chal_desc.md` and inventory `attachments/` and `extracted/`. Identify the executable, architecture, supplied libc/loader, source, Dockerfile, and remote protocol. A ZIP-extracted ELF may lack its executable bit; if needed, `chmod u+x` the **working copy** before running it.
2. Run `file`, `checksec`, and one normal input. Inspect the input-reading function and record requested length, actual return count, destination size, and visible output. One changed input is enough to test an initial hypothesis; do not start a broad scan before locating the relevant sink.
3. Prove one primitive locally: an out-of-bounds read/write, use-after-free, overwrite offset, format-string leak, or other behavior shown by the actual binary. Use GDB, a small reproducer, or source instrumentation. Record the observed value and what it enables next.
4. Choose the shortest evidenced route to a genuine Flag. Match the supplied or remote libc before using symbol offsets. If a Dockerfile or pinned image is supplied, extract libc and the loader from that exact image or its layers before guessing a distribution package URL. A local dummy Flag is not proof of the remote Flag. Keep a reproducible `solver.py`; verify the final path on the real target when one is supplied.

The solver sandbox may not provide a working PTY or core dump. For local pwntools processes use pipes when an interactive terminal is unnecessary; for offsets use direct `gdb -q -nx -batch` with a matching input transcript. Do not repeat a failed PTY/corefile approach. Check `command -v` before relying on optional tools. The sandbox does not expose Docker to solve jobs.

If an exploit uses `environ` to locate a saved return address, treat a local `environ`-to-return-address delta as a hypothesis: argv, environment, and call depth can change it remotely. When an arbitrary read is available, confirm the target address in the same remote process before writing. Without a read primitive, test only bounded, justified candidates and record the result.

## Open a reference when the primitive requires it

| Evidence or next step | Read |
|---|---|
| Need sink inventory, crash localization, sanitizer/GDB experiments, a comparison oracle | `../../skills/pwn_debug.md` |
| Heap allocation, freed chunks, tcache, libc leak or exact glibc offsets | `../../skills/pwn_heap.md` |
| Saved return address, ROP, ret2libc, no-leak return, or seccomp | `../../skills/pwn_stack_rop.md`; for ret2libc identification and offsets also read `../../skills/pwn_heap.md` |
| Kernel image/rootfs, non-native CPU, or QEMU system debugging | `../../skills/pwn_kernel_arch.md` |
| Build a pwntools solver, handle PoW, remote state, ASLR, or Flag output | `../../skills/pwn_remote.md` |

Read only the applicable reference; a cross-category target can need more than one. If the topic files leave a gap, consult `../../skills/pwn_full.md` rather than guessing. Continue to use `notes/{ANALYSIS,VULN,NEXT}.md` for findings and `submit-flag` only for a verified candidate.
