#!/usr/bin/env python3
"""
scripts/gen_ch03_diagrams.py
Generate Chapter 3's three Crafting Interpreters-style pen-and-ink SVG diagrams:
  1. book/assets/ch03-register-zones-and-stack.svg  (11 registers R0..R10 & 512-B downward stack)
  2. book/assets/ch03-helper-call-abi.svg           (Caller-saved R1..R5 vs callee-saved R6..R9)
  3. book/assets/ch03-subreg-zero-ext.svg           (32-bit w3 write zeroing upper 32 bits of R3)
"""
from pathlib import Path
from ci_sketch import Sketch

ASSETS = Path(__file__).resolve().parent.parent / "book" / "assets"


def draw_register_zones_and_stack() -> None:
    s = Sketch(
        680, 302,
        "eBPF single-frame virtual CPU model: 11 64-bit registers grouped into R0 return, R1..R5 caller-saved arguments, R6..R9 callee-saved lockers, and R10 read-only frame pointer pointing to the top ceiling (fp+0) of a 512-byte downward-growing stack",
        seed=301,
    )

    # --- LEFT: 11 64-BIT VIRTUAL REGISTERS ---
    s.text(184, 24, "11 VIRTUAL REGISTERS  (64-BIT)", size=16.0, anchor="middle")

    rx, ry, rw, rh = 22, 40, 324, 206
    s.box(rx, ry, rw, rh)
    s.divider_v(96, ry, rh, gap=2.5)

    # Band 1: R0 (y=40..82)
    s.text(59, 67, "R0", size=16.0, anchor="middle")
    s.text(108, 67, "Return value", size=15.2)
    s.text(336, 67, "%rax", size=12.6, anchor="end", mono=True)
    s.divider_h(rx, 82, rw, gap=3.0)

    # Band 2: R1..R5 (y=82..148)
    s.text(59, 121, "R1..R5", size=15.5, anchor="middle")
    s.text(108, 107, "Args 1..5 (caller-saved)", size=15.0)
    s.text(108, 134, "entry: R1 = ctx", size=14.2)
    s.text(336, 134, "%rdi..%r8", size=12.4, anchor="end", mono=True)
    s.divider_h(rx, 148, rw, gap=3.0)

    # Band 3: R6..R9 (y=148..200)
    s.text(59, 180, "R6..R9", size=15.5, anchor="middle")
    s.text(108, 171, "Callee-saved lockers", size=15.0)
    s.text(108, 192, "%rbx, %r13..%r15", size=12.4, mono=True)
    s.divider_h(rx, 200, rw, gap=3.0)

    # Band 4: R10 + dedicated pointer ring cell (y=200..246)
    s.text(59, 228, "R10", size=16.0, anchor="middle")
    s.text(108, 220, "Read-only fp0", size=15.0)
    s.text(108, 239, "x86: %rbp", size=12.4, mono=True)
    s.divider_v(312, 200, 46, gap=2.2)

    # --- RIGHT: 512-BYTE DOWNWARD STACK ---
    s.text(534, 24, "512-B FRAME STACK", size=16.0, anchor="middle")

    sx, sy, sw, sh = 412, 58, 244, 188
    # Ceiling marker line at fp + 0 (&stack[512])
    s.text(534, 49, "fp + 0  (&stack[512] ceiling)", size=12.4, anchor="middle", mono=True)
    s.line(408, sy, 660, sy, width=2.5)

    # Pointer ring from R10 compartment up to stack ceiling fp + 0
    s.ptr_ring(329, 223, [(376, 223), (376, sy), (406, sy)], arrow=True, r=4.4)

    s.box(sx, sy, sw, sh)
    col_split = sx + 82  # 494: left side holds offset labels, right side holds data/hatching
    s.divider_v(col_split, sy, sh, gap=2.5)

    # Row 1: fp - 8 (y=58..104)
    s.text(453, 86, "fp - 8", size=12.6, anchor="middle", mono=True)
    s.text(575, 79, "[504..511]", size=12.2, anchor="middle", mono=True)
    s.text(575, 98, "spill = 1000", size=14.2, anchor="middle")
    s.divider_h(sx, 104, sw, gap=3.0)

    # Row 2: fp - 16 (y=104..150, uninitialized -> pure diagonal hatching in right cell!)
    s.text(453, 132, "fp - 16", size=12.6, anchor="middle", mono=True)
    s.hatch_rect(col_split, 104, sx + sw - col_split, 46, spacing=6.5)
    s.divider_h(sx, 150, sw, gap=3.0)

    # Row 3: middle uninitialized region (y=150..202)
    s.text(453, 181, "...", size=16.0, anchor="middle")
    s.hatch_rect(col_split, 150, sx + sw - col_split, 52, spacing=6.5)
    s.divider_h(sx, 202, sw, gap=3.0)

    # Row 4: fp - 512 floor (y=202..246)
    s.text(453, 229, "fp - 512", size=12.4, anchor="middle", mono=True)
    s.text(575, 229, "[0..7]  floor", size=12.4, anchor="middle", mono=True)

    # Braces below both columns
    s.curly_brace_h(rx, rx + rw, 254, "88 B IN TOY STRUCT", size=13.6)
    s.curly_brace_h(sx, sx + sw, 254, "MAX_BPF_STACK = 512 B", size=13.6)

    s.save(ASSETS / "ch03-register-zones-and-stack.svg")


def draw_helper_call_abi() -> None:
    s = Sketch(
        680, 272,
        "Register state before and after simulate_helper_add in toy_cpu.c: R0 receives 1024, caller-saved R1..R5 become unreadable (hatched NOT_INIT), and callee-saved R6 (&pkt) and R10 (fp0) survive intact",
        seed=302,
    )

    lx, ly, lw, rh = 28, 44, 208, 32
    rows = ["R0", "R1", "R2", "R3..5", "R6..9", "R10"]

    # --- LEFT: BEFORE CALL ---
    s.text(lx + lw / 2, 26, "BEFORE  call", size=16.5, anchor="middle", letter_spacing=0.04)
    s.box(lx, ly, lw, rh * 6)
    s.hatch_rect(lx + 60, ly, lw - 60, rh, spacing=6.2)
    s.hatch_rect(lx + 60, ly + rh * 3, lw - 60, rh, spacing=6.2)

    for i, name in enumerate(rows):
        if i > 0:
            s.divider_h(lx, ly + rh * i, lw, gap=3.0)
        s.divider_v(lx + 60, ly + rh * i, rh, gap=2.4)
        s.text(lx + 30, ly + rh * i + 22, name, size=14.8, anchor="middle")

    s.text(lx + 70, ly + rh * 1 + 22, "1000 (from fp-8)", size=14.5)
    s.text(lx + 70, ly + rh * 2 + 22, "24", size=15.0)
    s.text(lx + 70, ly + rh * 4 + 22, "R6 = &pkt", size=15.0)
    s.text(lx + 70, ly + rh * 5 + 22, "fp0 (&stack[512])", size=14.2)

    # --- CENTER TRANSITION ---
    s.text(340, 108, "call helper", size=16.5, anchor="middle")
    s.text(340, 127, "(1000 + 24)", size=14.2, anchor="middle")
    s.hollow_arrow(264, 144, 414, 144, bend=-4.0)
    s.text(340, 172, "may clobber R1..R5", size=14.0, anchor="middle")

    # --- RIGHT: AFTER CALL ---
    rx, ry, rw = 442, 44, 212
    s.text(rx + rw / 2, 26, "AFTER  call", size=16.5, anchor="middle", letter_spacing=0.04)
    s.box(rx, ry, rw, rh * 6)
    s.hatch_rect(rx + 60, ry + rh * 1, rw - 60, rh * 3, spacing=6.2)

    for i, name in enumerate(rows):
        if i > 0:
            s.divider_h(rx, ry + rh * i, rw, gap=3.0)
        s.divider_v(rx + 60, ry + rh * i, rh, gap=2.4)
        s.text(rx + 30, ry + rh * i + 22, name, size=14.8, anchor="middle")

    s.text(rx + 70, ry + rh * 0 + 22, "1024 (return)", size=15.0)
    s.burst_ticks(rx, ry, rw, rh, sides="r")
    s.text(rx + 70, ry + rh * 4 + 22, "R6 = &pkt (safe!)", size=15.0)
    s.text(rx + 70, ry + rh * 5 + 22, "fp0 (unchanged)", size=14.2)

    s.text(340, 258,
           "Hatched slots = NOT_INIT in Verifier  (unreadable until written again)",
           size=14.2, anchor="middle")

    s.save(ASSETS / "ch03-helper-call-abi.svg")


def draw_subreg_zero_ext() -> None:
    s = Sketch(
        680, 206,
        "32-bit subregister zero-extension on R3: writing w3 = 0x55667788 replaces lower bits 31..0 and automatically zeroes upper bits 63..32 from 0xffffffff to 0x00000000",
        seed=303,
    )

    bx, bw_half = 128, 256  # two 256px halves: 128..384 (upper 32b) and 384..640 (lower 32b)
    s.text(256, 22, "UPPER 32 BITS  (63..32)", size=14.0, anchor="middle")
    s.text(512, 22, "LOWER 32 BITS  (31..0 = w3)", size=14.0, anchor="middle")

    # Top strip: BEFORE
    s.text(114, 57, "BEFORE  R3", size=15.2, anchor="end")
    s.box(bx, 32, bw_half * 2, 38)
    s.divider_v(bx + bw_half, 32, 38, gap=2.5)
    s.text(256, 56, "0xffffffff", size=14.0, anchor="middle", mono=True)
    s.text(512, 56, "0x11223344", size=14.0, anchor="middle", mono=True)

    # Vertical hollow arrow
    s.hollow_arrow(384, 76, 384, 108, bend=0.0)
    s.text(402, 98, "w3 = 0x55667788", size=13.5, mono=True)

    # Bottom strip: AFTER
    s.text(114, 139, "AFTER   R3", size=15.2, anchor="end")
    s.box(bx, 114, bw_half * 2, 38)
    s.divider_v(bx + bw_half, 114, 38, gap=2.5)
    s.text(256, 138, "0x00000000  (zeroed!)", size=13.4, anchor="middle", mono=True)
    s.text(512, 138, "0x55667788", size=14.0, anchor="middle", mono=True)
    s.burst_ticks(bx, 114, bw_half * 2, 38, sides="r")

    s.curly_brace_h(bx + bw_half, bx + bw_half * 2, 160,
                    "32-BIT SUBREGISTER w3", size=13.8)

    s.save(ASSETS / "ch03-subreg-zero-ext.svg")


if __name__ == "__main__":
    draw_register_zones_and_stack()
    draw_helper_call_abi()
    draw_subreg_zero_ext()
    print("Generated ch03-register-zones-and-stack.svg, ch03-helper-call-abi.svg, and ch03-subreg-zero-ext.svg!")
