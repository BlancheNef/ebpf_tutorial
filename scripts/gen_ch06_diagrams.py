#!/usr/bin/env python3
"""
scripts/gen_ch06_diagrams.py
Generate Chapter 6's two Crafting Interpreters-style pen-and-ink SVG diagrams:
  1. book/assets/ch06-bpf-attr-compat.svg  (union bpf_attr size compatibility & tail-zero check)
  2. book/assets/ch06-fd-pin-refcnt.svg    (anon_inode FD, bpffs pin, and bpf_link holding refcnt)
"""
from pathlib import Path
from ci_sketch import Sketch

ASSETS = Path(__file__).resolve().parent.parent / "book" / "assets"


def draw_bpf_attr_compat() -> None:
    s = Sketch(
        680, 256,
        "Forward and backward compatibility of union bpf_attr via size: zero-filling newer kernel fields when size is smaller, and checking extra user tail bytes for zero when size is larger",
        seed=601,
    )

    # --- CASE 1: OLD USER BINARY ON NEWER KERNEL ---
    s.text(24, 25, "CASE 1:  OLD BINARY (size = 112)  ON  NEWER KERNEL (168 B)",
           size=16.5, letter_spacing=0.03)

    s.box(24, 36, 520, 42)
    s.divider_v(364, 36, 42, gap=2.5)
    s.text(194, 63, "copied from User Space  (0..111)", size=16.0, anchor="middle")
    s.text(454, 63, "zero-filled  (112..167 = 0)", size=15.5, anchor="middle")

    s.hollow_arrow(552, 57, 584, 57, bend=-2.0)
    s.box(588, 39, 68, 36)
    s.text(622, 63, "OK!", size=17.0, anchor="middle")
    s.burst_ticks(588, 39, 68, 36, sides="r")

    # --- CASE 2: NEW USER BINARY ON OLDER KERNEL ---
    s.text(24, 116, "CASE 2:  NEW BINARY (size = 168)  ON  OLDER KERNEL (144 B)",
           size=16.5, letter_spacing=0.03)

    s.box(24, 126, 520, 44)
    s.divider_v(414, 126, 44, gap=2.5)
    s.hatch_rect(414, 126, 130, 44, spacing=6.2)
    s.text(219, 154, "known fields copied  (0..143)", size=16.0, anchor="middle")

    # Crisp white cutout pill over hatched unknown tail bytes
    s.box(431, 136, 96, 24, fill="#ffffff", heavy_bottom=False)
    s.text(479, 154, "tail 144..167", size=14.5, anchor="middle")

    s.curly_brace_h(24, 410, 178, "OLDER KERNEL KNOWS 144 B", size=14.5)

    # Tail inspection outcome box (`bpf_check_uarg_tail_zero`)
    s.rounded_path([(479, 172), (479, 192)], arrow=True)
    s.box(426, 194, 232, 50)
    s.text(542, 214, "all tail == 0   ->  OK!", size=15.5, anchor="middle")
    s.text(542, 235, "any tail != 0   ->  -E2BIG", size=15.5, anchor="middle")

    s.save(ASSETS / "ch06-bpf-attr-compat.svg")


def draw_fd_pin_refcnt() -> None:
    s = Sketch(
        680, 264,
        "Three kinds of handles—an open anon_inode file descriptor, a pinned path in /sys/fs/bpf, and an attached bpf_link hook—each hold +1 on struct bpf_prog refcnt in Ring 0 RAM",
        seed=602,
    )

    holders = [
        (32,  "drops on close() / exit",   "Process:  prog_fd = 3"),
        (106, "bpffs pin (survives exit!)", "/sys/fs/bpf/my_prog"),
        (180, "active event attachment",    "Attached hook (bpf_link)"),
    ]

    for y, tag, label in holders:
        s.text(117, y - 8, tag, size=14.0, anchor="middle")
        s.box(24, y, 216, 42)
        s.divider_v(210, y, 42, gap=2.5)
        s.text(117, y + 27, label, size=16.0, anchor="middle")

    # Central Ring 0 object: struct bpf_prog
    kx, ky, kw, kh = 314, 75, 202, 104
    s.box(kx, ky, kw, kh)
    s.divider_h(kx, ky + 32, kw, gap=3.0)
    s.divider_h(kx, ky + 68, kw, gap=3.0)
    s.text(kx + kw / 2, ky + 22, "struct bpf_prog", size=17.0, anchor="middle")
    s.text(kx + kw / 2, ky + 56, "refcnt = 3", size=17.5, anchor="middle")
    s.text(kx + kw / 2, ky + 92, "id · xlated · JIT code", size=15.0, anchor="middle")

    # Three open pointer rings converging cleanly onto struct bpf_prog
    s.ptr_ring(225, 53,  [(274, 53), (274, 96), (kx - 3, 96)], arrow=True, r=4.2)
    s.text(255, 45, "+1", size=14.5, anchor="middle")

    s.ptr_ring(225, 127, [(kx - 3, 127)], arrow=True, r=4.2)
    s.text(268, 119, "+1", size=14.5, anchor="middle")

    s.ptr_ring(225, 201, [(274, 201), (274, 158), (kx - 3, 158)], arrow=True, r=4.2)
    s.text(255, 193, "+1", size=14.5, anchor="middle")

    # Right dashed box: freed when refcnt drops to 0
    s.hollow_arrow(kx + kw + 6, 127, 558, 127, bend=-2.0)
    s.box(562, 99, 98, 56, dashed=True)
    s.text(611, 121, "refcnt -> 0", size=15.0, anchor="middle")
    s.text(611, 143, "FREED!", size=16.0, anchor="middle")

    s.text(340, 250,
           "As long as at least one handle holds +1, struct bpf_prog stays alive in Ring 0",
           size=15.0, anchor="middle")

    s.save(ASSETS / "ch06-fd-pin-refcnt.svg")


if __name__ == "__main__":
    draw_bpf_attr_compat()
    draw_fd_pin_refcnt()
    print("Generated ch06-bpf-attr-compat.svg and ch06-fd-pin-refcnt.svg!")
