# Crafting eBPF

> **From Raw Bytecode to Linux Kernel Internals and Research Frontiers**  
> *A hands-on, build-it-from-scratch technical book inspired by Robert Nystrom’s [Crafting Interpreters](https://craftinginterpreters.com/).*

Linux eBPF sits where operating systems, compilers, static program analysis, and computer architecture collide. Rather than hiding that machinery behind high-level boilerplate—or cramming five unfamiliar subsystems into a single chapter—*Crafting eBPF* takes an unhurried, one-concept-per-chapter climb across **six progressive stages**:

1. **Part I — Welcome & the Machine Model**: Survey the end-to-end map, then slow right down to master the 11-register virtual CPU, the 512-byte stack, 64-bit opcode bitfields, and a hand-written disassembler.
2. **Part II — Speaking Raw eBPF to Ring 0**: Talk directly to `syscall(__NR_bpf, ...)` without `libbpf` or Clang, build kernel prerequisites (`anon_inode` FDs, IRQ contexts, Per-CPU storage, RCU) from plain C first principles, wire up maps and shared ring buffers, and hook live events.
3. **Part III — Compilers, ELF, BTF, and CO-RE**: Re-introduce `clang -target bpf` cleanly—learning ELF anatomy from scratch before writing our own minimal C ELF loader, BTF reader, and CO-RE field relocator.
4. **Part IV — Crafting `minibpf`: Concrete VM & Storage**: Build the concrete execution engine of our user-space C subsystem **`minibpf`** (`bpf_prog`, ALU64/ALU32 interpreter, call frames, and Array/Hash maps) mirrored against `kernel/bpf/core.c` and `hashtab.c`.
5. **Part V — Crafting the Verifier: Static Analysis Step by Step**: Conquer `kernel/bpf/verifier.c` gently, starting from an **Abstract Interpretation 101** toy analyzer and adding one layer per chapter (`tnum`, intervals, reduced products, branch refinement, pointer provenance, stack spills, locks/references, liveness pruning, and Spectre hardening).
6. **Part VI — Native JIT & Programmable Kernel Frontiers**: Learn raw x86-64 machine code from scratch, write a multi-pass x86-64 JIT for `minibpf`, and dissect BPF trampolines, `bpf_arena`, `kfuncs`, `struct_ops`, `sched_ext`, and open OSDI/SOSP/SIGCOMM/ASPLOS/PLDI/CAV research frontiers.

---

## Repository Layout

```text
ebpf_learning/
├── _quarto.yml                        # Quarto book configuration
├── Makefile                           # Build, test-code, and HTML/SVG QA targets
├── index.qmd                          # Preface & full living chapter roadmap
├── book/
│   ├── assets/                        # Hand-inked vector SVG diagrams
│   ├── part1-welcome/                 # Part I: Welcome & the Machine Model (Ch 1–5)
│   ├── part2-raw-ebpf/                # Part II: Speaking Raw eBPF to Ring 0 (Ch 6–11+)
│   ├── part3-minibpf-and-kernel/      # Parts III–VI: Loaders, minibpf, Verifier & JIT
│   └── appendix/                      # Living RFC 9669 & Linux UAPI ISA desk card (A1)
├── code/
│   ├── include/                       # Shared headers: bpf_insn_macros.h, tiny_disasm.h (Ch 5+) & raw_bpf.h (Ch 6+)
│   ├── ch01/                          # Ch 1: 16-byte raw sys_bpf() probe (knock_bpf.c)
│   ├── ch02/                          # Ch 2: Live kernel territory surveyor (survey_territory.c)
│   ├── ch03/                          # Ch 3: Virtual CPU register & 512B stack model (toy_cpu.c)
│   ├── ch04/                          # Ch 4: 64-bit struct bpf_insn byte decoder (decode_insn.c)
│   ├── ch05/                          # Ch 5: Builder macros & disassembler (tiny_disasm.c)
│   ├── ch06/                          # Ch 6: sys_bpf() gates, capabilities, FDs & pinning (explore_sys_bpf.c)
│   ├── ch07/                          # Ch 7: XDP bounds check & Ring 0 benchmark (test_run_lab.c)
│   ├── ch08/                          # Ch 8: Six log_level=2 Verifier conversations (verifier_conversations.c)
│   ├── ch09/                          # Ch 9: Array/Hash Maps & BPF_PSEUDO_MAP_FD relocations (maps_and_relocs.c)
│   ├── ch10/                          # Ch 10: Helper ABI, R6 survival & NULL refinement (helpers_and_null_refinement.c)
│   └── ch11/                          # Ch 11: Multi-CPU races, BPF_ATOMIC, Per-CPU & RCU (concurrency_and_percpu.c)
├── scripts/
│   ├── ci_sketch.py                   # Deterministic hand-inked pen-and-ink SVG engine
│   └── gen_chXX_diagrams.py           # Reproducible chapter diagram generators
├── filters/                           # Quarto Lua filters (snippet.lua, headings.lua, inline-code.lua)
└── theme/                             # Bundled Crimson Text / Source Sans Pro / Source Code Pro & SCSS
```

## Tested Baseline & Dependencies

* **Linux kernel & UAPI headers**: Reference upstream and tested baseline is **Linux 6.18** (`x86_64`, `<linux/bpf.h>` and `<linux/btf.h>`, `CONFIG_DEBUG_INFO_BTF=y`, `bpf_jit_enable = 1`).
* **C toolchain**: **GCC** (`-std=c11 -Wall -Wextra -Werror -O2`, plus `pthread` for Chapter 11).
* **Book & diagram build**: **Quarto 1.11.9+** and **Python 3** (for `scripts/gen_chXX_diagrams.py` and `make check`).

## Building & Running

Compile and run the zero-dependency C companion programs (either one chapter at a time or all at once):

```bash
# Build and run a single chapter (e.g., ch01, ch08, ch11, ...):
make -C code/ch01 run

# Compile and run every chapter's unprivileged check at once (PASS / SKIP / FAIL):
make test-code
```

*(Chapters that load live bytecode, enumerate object IDs, or pin objects in Ring 0 print the exact `sudo ./code/chXX/...` command when `CAP_BPF`, `CAP_NET_ADMIN`, `CAP_SYS_ADMIN`, or a mounted `/sys/fs/bpf` `bpffs` is required.)*

Render the Quarto HTML book into `_book/` and run all automated snippet, font, layout, and SVG checks:

```bash
make check
# Or preview locally with live reload:
make preview
```
