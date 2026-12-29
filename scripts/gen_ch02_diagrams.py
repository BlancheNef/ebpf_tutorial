#!/usr/bin/env python3
"""
scripts/gen_ch02_diagrams.py
Generate Chapter 2's three Crafting Interpreters-style pen-and-ink SVG diagrams:
  1. book/assets/ch02-seven-stops.svg         (End-to-end 7-stop pipeline across Ring 3 & Ring 0)
  2. book/assets/ch02-bpf-check-phases.svg    (Three ordered stages inside bpf_check())
  3. book/assets/ch02-btf-vmlinux-layout.svg  (Layout of /sys/kernel/btf/vmlinux)
"""
from pathlib import Path
from ci_sketch import Sketch

ASSETS = Path(__file__).resolve().parent.parent / "book" / "assets"


def draw_seven_stops() -> None:
    s = Sketch(
        680, 316,
        "Seven stops in the life of an eBPF program: Stop 1 Clang frontend and Stop 2 user-space loader in Ring 3 cross sys_bpf() into Stop 3 syscall gate, Stop 4 Verifier, Stop 5A Interpreter or Stop 5B Native JIT, Stop 6 hooks, and Stop 7 Maps and helpers",
        seed=201,
    )

    # --- ROW 1: RING 3 (USER SPACE) ---
    s.box(22, 18, 186, 62)
    s.divider_h(22, 45, 186, gap=3.0)
    s.text(115, 38, "1. Clang (-target bpf)", size=15.0, anchor="middle")
    s.text(115, 67, "counter.c -> counter.o", size=14.2, anchor="middle")

    s.rounded_path([(210, 49), (232, 49)], arrow=True)

    s.box(236, 18, 232, 62)
    s.divider_h(236, 45, 232, gap=3.0)
    s.text(352, 38, "2. User-Space Loader", size=15.2, anchor="middle")
    s.text(352, 67, "Map fd=3, ELF & CO-RE", size=14.2, anchor="middle")

    s.box(502, 18, 156, 62)
    s.divider_h(502, 45, 156, gap=3.0)
    s.text(580, 38, "Ring 3 Reader", size=15.2, anchor="middle")
    s.text(580, 67, "poll via map_fd = 3", size=14.0, anchor="middle")

    # --- SYSCALL BORDER ---
    s.line(20, 105, 622, 105, width=1.35, dashed=True)
    s.text(448, 97, "RING 3 (USER)", size=13.0, anchor="middle")
    s.text(448, 119, "RING 0 (KERNEL)", size=13.0, anchor="middle")

    # Loader -> Stop 3 Syscall Gate across border
    s.rounded_path([(290, 82), (290, 93), (107, 93), (107, 130)], radius=8.0, arrow=True)
    s.text(116, 119, "sys_bpf()", size=13.8)

    # --- ROW 2: RING 0 LOAD TIME ---
    s.box(22, 132, 170, 66)
    s.divider_h(22, 159, 170, gap=3.0)
    s.text(107, 152, "3. Syscall Gate", size=15.2, anchor="middle")
    s.text(107, 184, "CAP_BPF & copy", size=14.2, anchor="middle")

    s.rounded_path([(194, 165), (216, 165)], arrow=True)

    s.box(220, 132, 196, 66)
    s.divider_h(220, 159, 196, gap=3.0)
    s.text(318, 152, "4. Verifier", size=15.5, anchor="middle")
    s.text(318, 184, "resolve -> prove -> lower", size=13.8, anchor="middle")

    # Fork to 5A (top, dashed fallback) and 5B (bottom, solid JIT)
    s.rounded_path([(418, 148), (432, 148), (432, 141), (444, 141)], radius=6.0, arrow=True)
    s.box(446, 124, 172, 34, dashed=True)
    s.text(532, 146, "5A. Interpreter (core.c)", size=14.0, anchor="middle")

    s.rounded_path([(418, 183), (444, 183)], arrow=True)
    s.box(446, 164, 172, 38)
    s.text(532, 188, "5B. Native JIT (x86-64)", size=14.8, anchor="middle")

    # --- ROW 3: RING 0 RUNTIME ---
    s.rounded_path([(490, 204), (490, 220), (260, 220), (260, 236)], radius=8.0, arrow=True)
    s.text(375, 215, "attach to hook", size=13.5, anchor="middle")

    s.box(144, 238, 232, 62)
    s.divider_h(144, 265, 232, gap=3.0)
    s.text(260, 258, "6. Hooks & Trampolines", size=15.0, anchor="middle")
    s.text(260, 287, "XDP, socket, fentry, LSM", size=13.8, anchor="middle")

    # Two-way runtime link between Stop 6 and Stop 7
    s.rounded_path([(380, 258), (442, 258)], arrow=True)
    s.rounded_path([(442, 280), (380, 280)], arrow=True)

    s.box(446, 238, 212, 62)
    s.divider_h(446, 265, 212, gap=3.0)
    s.text(552, 258, "7. Maps & Helpers", size=15.2, anchor="middle")
    s.text(552, 287, "shared state & allowlist", size=13.8, anchor="middle")

    # Far-right vertical bridge: Ring 3 Reader <-> Stop 7 Maps via fd=3
    s.rounded_path([(634, 234), (634, 84)], arrow=True)
    s.text(641, 166, "fd=3", size=13.5)

    s.save(ASSETS / "ch02-seven-stops.svg")


def draw_bpf_check_phases() -> None:
    s = Sketch(
        680, 224,
        "Three ordered stages inside bpf_check() in kernel/bpf/verifier.c: Stage 1 resolve_pseudo_ldimm64 resolves map_fd before path checking, Stage 2 check_cfg and do_check_main verify safety using Map sizes, and Stage 3 rewrites context accesses and helper calls after verification",
        seed=202,
    )

    # Stage 1: Pre-verification Map FD resolution
    s.step_badge(34, 24, "1", "PRE-CHECK", size=15.0)
    s.box(22, 46, 192, 90)
    s.divider_h(22, 76, 192, gap=3.0)
    s.text(118, 66, "resolve_pseudo_ldimm64", size=11.8, anchor="middle", mono=True)
    s.text(118, 99, "map_fd=3 -> bpf_map *", size=14.8, anchor="middle")
    s.text(118, 123, "reads value_size = 8", size=14.2, anchor="middle")

    s.hollow_arrow(218, 91, 242, 91, bend=-2.0)

    # Stage 2: CFG & path safety verification
    s.step_badge(258, 24, "2", "SAFETY WALK", size=15.0)
    s.box(246, 46, 192, 90)
    s.divider_h(246, 76, 192, gap=3.0)
    s.text(342, 66, "check_cfg + do_check", size=11.8, anchor="middle", mono=True)
    s.text(342, 99, "jumps, stack & loops", size=14.8, anchor="middle")
    s.text(342, 123, "NULL & 8-byte bounds", size=14.5, anchor="middle")

    s.hollow_arrow(442, 91, 466, 91, bend=-2.0)

    # Stage 3: Post-verification lowering
    s.step_badge(482, 24, "3", "POST-CHECK", size=15.0)
    s.box(470, 46, 188, 90)
    s.divider_h(470, 76, 188, gap=3.0)
    s.text(564, 66, "ctx + do_misc_fixups", size=11.8, anchor="middle", mono=True)
    s.text(564, 99, "rewrite ctx offsets", size=14.8, anchor="middle")
    s.text(564, 123, "inline helpers -> JIT", size=14.5, anchor="middle")
    s.burst_ticks(470, 46, 188, 90, sides="r")

    s.curly_brace_h(22, 438, 146, "MAP SIZES KNOWN BEFORE PATH PROOF", size=13.8)
    s.curly_brace_h(470, 658, 146, "TRUSTED LOWERING", size=13.8)

    s.text(340, 208,
           "Inside bpf_check() (kernel/bpf/verifier.c): Map resolution precedes do_check_main()",
           size=14.0, anchor="middle")

    s.save(ASSETS / "ch02-bpf-check-phases.svg")


def draw_btf_vmlinux_layout() -> None:
    s = Sketch(
        680, 212,
        "Binary layout of /sys/kernel/btf/vmlinux: 24-byte btf_header (magic 0xeb9f), binary type section (BTF_KIND_STRUCT and field offsets), and flat null-terminated string table scanned in survey_territory.c",
        seed=203,
    )

    s.text(340, 24, "/sys/kernel/btf/vmlinux   (Built-In Kernel BTF Section)",
           size=16.0, anchor="middle")

    sx, sy, sw, sh = 24, 42, 632, 74
    s.box(sx, sy, sw, sh)
    s.divider_v(180, sy, sh, gap=2.5)
    s.divider_v(416, sy, sh, gap=2.5)

    # Compartment 1: 24-byte btf_header
    s.text(102, 70, "btf_header (24 B)", size=15.0, anchor="middle")
    s.text(102, 98, "magic = 0xeb9f", size=13.0, anchor="middle", mono=True)

    # Compartment 2: Binary Type Section
    s.text(298, 70, "Binary Type Section (type_len)", size=14.6, anchor="middle")
    s.text(298, 98, "BTF_KIND_STRUCT, field offsets", size=13.8, anchor="middle")

    # Compartment 3: Flat String Table
    s.text(536, 70, "String Table (str_len)", size=15.0, anchor="middle")
    s.text(536, 98, "\\0bpf_prog\\0bpf_map\\0...", size=12.6, anchor="middle", mono=True)

    # Braces contrasting what each section proves
    s.curly_brace_h(182, 414, 124, "PROVES STRUCTS & OFFSETS (Part III)", size=13.5)
    s.curly_brace_h(418, 656, 124, "SCANNED IN CH 2 (names only)", size=13.5)

    # Pointer hop from header offset to string table
    s.ptr_ring(86, 134, [(86, 194), (536, 194), (536, 168)], arrow=True)
    s.text(308, 187, "fseek(hdr_len + str_off)", size=12.8, anchor="middle", mono=True)

    s.save(ASSETS / "ch02-btf-vmlinux-layout.svg")


if __name__ == "__main__":
    draw_seven_stops()
    draw_bpf_check_phases()
    draw_btf_vmlinux_layout()
    print("Generated ch02-seven-stops.svg, ch02-bpf-check-phases.svg, and ch02-btf-vmlinux-layout.svg!")
