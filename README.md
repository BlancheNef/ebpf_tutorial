# Crafting eBPF

> **From Raw Bytecode to Linux Kernel Internals and Research Frontiers**  
> *A hands-on, build-it-from-scratch technical book inspired by Robert Nystrom’s [Crafting Interpreters](https://craftinginterpreters.com/).*

Instead of hiding Linux eBPF behind high-level boilerplate, *Crafting eBPF* demystifies the subsystem from bare metal to the bleeding edge of kernel internals and systems/PL research:

1. **Part I — Welcome (Ch 1–3)**: Map the full lifecycle from restricted C across `sys_bpf()` down to JIT trampolines, and master the 11-register eBPF machine and 64-bit ISA encoding.
2. **Part II — Speaking Raw eBPF (Ch 4–13)**: Hand-assemble `struct bpf_insn` arrays in C, call `syscall(__NR_bpf, ...)` without `libbpf`, argue directly with the Verifier, `mmap` lock-free ring buffers, and build a 300-line custom ELF/BTF/CO-RE loader.
3. **Part III — Crafting `minibpf` & Dissecting `kernel/bpf/` (Ch 14–30)**: Build a modular user-space eBPF engine in clean C (interpreter, CFG analyzer, `tnum` tristate domain, 64/32-bit intervals, abstract-interpreting Verifier with liveness pruning, maps, and an x86-64 JIT) **mirrored side-by-side against Linux 6.x `kernel/bpf/`**, closing each chapter with a **Design & Research Note** tied to OSDI, SOSP, SIGCOMM, ASPLOS, PLDI, and CAV papers.

---

## Repository Layout

```text
ebpf_learning/
├── _quarto.yml                        # Quarto book configuration
├── index.qmd                          # Preface & complete 30-chapter roadmap
├── book/
│   ├── assets/                        # Bespoke portrait vector SVG diagrams
│   ├── part1-welcome/                 # Part I: Welcome (Ch 1–3 .qmd chapters)
│   ├── part2-raw-ebpf/                # Part II: Speaking Raw eBPF (Ch 4–13)
│   ├── part3-minibpf-and-kernel/      # Part III: minibpf & kernel/bpf/ (Ch 14–30)
│   └── appendix/                      # Appendices I & II
├── code/
│   ├── ch01/                          # Ch 1: 16-byte raw sys_bpf() probe
│   └── ch02/                          # Ch 2: Live /sys/kernel/btf/vmlinux explorer
├── filters/
│   └── snippet.lua                    # Build-time source-synced C snippet extractor
└── theme/                             # Bundled Libertine / Biolinum / JetBrains Mono & SCSS
```

## Building & Running

Compile and run the zero-dependency C companion programs:

```bash
make -C code/ch01 run
make -C code/ch02 run
```

Render the Quarto HTML book into `_book/`:

```bash
quarto render
# Or preview locally with live reload:
quarto preview
```
