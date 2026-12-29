# Crafting eBPF

> **Volume I — From Raw Bytecode to a Working Loader**  
> *A hands-on, build-it-from-scratch technical book series inspired by Robert Nystrom’s [Crafting Interpreters](https://craftinginterpreters.com/).*

Linux eBPF sits where operating systems, compilers, binary object formats, static program analysis, and computer architecture meet. Rather than hiding that machinery behind high-level frameworks—or cramming four subfields into a single rushed survey—*Crafting eBPF* builds the stack from first principles across **four focused volumes**, one clear mechanism per chapter:

| Volume | Title | Scope & Verifiable Milestone |
| :--- | :--- | :--- |
| **Volume I** *(this repo)* | ***From Raw Bytecode to a Working Loader*** | Assemble raw 64-bit instructions, drive `sys_bpf()`, Maps, ring buffers, and live hooks in plain C, and build an ELF / BTF / CO-RE loader verified on two end-to-end programs (29 chapters) |
| **Volume II** | ***Building `minibpf`*** | Implement a clean user-space eBPF interpreter, subprogram call frames, and Array/Hash Maps in C, differential-tested against Volume I’s programs and inputs |
| **Volume III** | ***Crafting the Verifier*** | Build a static bytecode verifier step by step (`check_cfg`, `tnum`, intervals, branch refinement, pointers, stack spills, state pruning) with minimal accept/reject test pairs |
| **Volume IV** | ***Native Code & the Programmable Kernel*** | Compile verified bytecode to native x86-64 machine code in a multi-pass JIT, then dissect modern kernel extension frontiers (`trampolines`, `bpf_arena`, `kfuncs`, `struct_ops`, `sched_ext`) |

---

## Volume I Learning Arc (Chapters 1–29)

1. **Part I — Welcome & the Machine Model (Ch 1–5)**: Trace the seven-stop territory map, then master the 11-register virtual CPU, the 512-byte stack frame, 64-bit `struct bpf_insn` encodings, C99 builder macros (`bpf_insn_macros.h`), and a shared table-driven disassembler (`tiny_disasm.h`).
2. **Part II — Speaking Raw eBPF to Ring 0 (Ch 6–17)**: Talk directly to `syscall(__NR_bpf, ...)` without `libbpf` or Clang (`raw_bpf.h`), read `log_level = 2` Verifier transcripts, wire up Array/Hash/Per-CPU Maps, helpers, multi-CPU atomic updates, and `mmap`ped ring buffers, and attach live Socket Filter, XDP (`veth`), and syscall Tracepoint probes.
3. **Part III — Compilers, ELF, BTF, and CO-RE (Ch 18–29)**: Re-introduce `clang -target bpf` with zero black boxes—comparing compiled C against our hand-written bytecode, diagnosing compiler–Verifier disagreements, and building our own C ELF64 section extractor, Map/global relocator, BTF type-graph reader, automatic `.maps` creator, and CO-RE field-offset patcher.

---

## Repository Layout

```text
ebpf_learning/
├── _quarto.yml                        # Quarto book configuration (Volume I)
├── Makefile                           # Build, test-code, and HTML/SVG QA targets
├── index.qmd                          # Preface, series overview & 29-chapter roadmap
├── book/
│   ├── assets/                        # Hand-inked vector SVG diagrams
│   ├── part1-welcome/                 # Part I: Welcome & the Machine Model (Ch 1–5)
│   ├── part2-raw-ebpf/                # Part II: Speaking Raw eBPF to Ring 0 (Ch 6–17)
│   ├── part3-minibpf-and-kernel/      # Part III: Compilers, ELF, BTF, and CO-RE (Ch 18–29)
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
