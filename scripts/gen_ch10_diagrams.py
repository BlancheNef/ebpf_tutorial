#!/usr/bin/env python3
"""
scripts/gen_ch10_diagrams.py
Generate Chapter 10's two Crafting Interpreters-style pen-and-ink SVG diagrams:
  1. book/assets/ch10-helper-abi.svg       (Helper call R1/R2 setup, R1..R5 clobber, R6 survival)
  2. book/assets/ch10-null-refinement.svg  (Flow-sensitive `if r0 == 0` type refinement)
"""
from pathlib import Path
from ci_sketch import Sketch

ASSETS = Path(__file__).resolve().parent.parent / "book" / "assets"


def draw_helper_abi() -> None:
    s = Sketch(
        680, 304,
        "Register state before and after call bpf_map_lookup_elem#1: R1..R5 are wiped while R0 gets return value and callee-saved R6 survives",
        seed=1001,
    )

    # --- LEFT COLUMN: BEFORE CALL ---
    lx, ly, lw, rh = 34, 52, 192, 36
    s.text(lx + lw / 2, 28, "BEFORE  call #1", size=18.0, anchor="middle", letter_spacing=0.05)

    # 5 rows: R0, R1, R2, R3..R5, R6
    s.box(lx, ly, lw, rh * 5)
    s.hatch_rect(lx + 52, ly, lw - 52, rh, spacing=6.5)
    for i in range(1, 5):
        s.divider_h(lx, ly + rh * i, lw, gap=3.0)

    labels_l = ["R0", "R1", "R2", "R3..5", "R6"]
    for i, lab in enumerate(labels_l):
        s.divider_v(lx + 52, ly + rh * i, rh, gap=3.0)
        s.text(lx + 26, ly + rh * i + 24, lab, size=16.5, anchor="middle")

    s.text(lx + 62, ly + rh * 1 + 24, "map_ptr", size=16.5)
    # Dedicated pointer ring compartment on R2 row
    s.divider_v(lx + lw - 30, ly + rh * 2, rh, gap=2.5)
    s.text(lx + 62, ly + rh * 2 + 24, "fp - 4", size=16.5)
    s.text(lx + 62, ly + rh * 3 + 24, "scratch", size=16.0)
    s.text(lx + 62, ly + rh * 4 + 24, "pkt[14] = 10", size=17.0)

    # Stack slot fp-8 below left column: [ //// (fp-8..-5) | key = 0 (fp-4..-1) ]
    sx, sy, sw, sh = 46, 254, 168, 34
    s.box(sx, sy, sw, sh)
    s.divider_v(sx + sw / 2, sy, sh, gap=2.5)
    s.hatch_rect(sx, sy, sw / 2, sh, spacing=6.2)
    s.text(sx + sw * 0.75, sy + 23, "key = 0", size=16.0, anchor="middle")
    s.text(sx - 8, sy + 23, "fp-8", size=14.5, anchor="end")

    # Pointer ring from R2 compartment curving cleanly into right half (`key = 0` at fp-4)!
    s.ptr_ring(lx + lw - 15, ly + rh * 2 + 18,
               [(lx + lw + 22, ly + rh * 2 + 18), (lx + lw + 22, sy + 17), (sx + sw + 2, sy + 17)],
               arrow=True, r=4.2)

    # --- CENTER CALL TRANSITION ---
    s.text(344, 108, "call #1", size=18.5, anchor="middle", letter_spacing=0.04)
    s.text(344, 128, "bpf_map_lookup_elem", size=14.5, anchor="middle")
    s.hollow_arrow(278, 146, 408, 146, bend=-5.0)
    s.text(344, 176, "wipes R1..R5!", size=15.5, anchor="middle")

    # --- RIGHT COLUMN: AFTER CALL ---
    rx, ry, rw = 446, 52, 204
    s.text(rx + rw / 2, 28, "AFTER  call #1", size=18.0, anchor="middle", letter_spacing=0.05)

    s.box(rx, ry, rw, rh * 5)
    s.hatch_rect(rx + 52, ry + rh * 1, rw - 52, rh * 3, spacing=6.5)
    for i in range(1, 5):
        s.divider_h(rx, ry + rh * i, rw, gap=3.0)

    for i, lab in enumerate(labels_l):
        s.divider_v(rx + 52, ry + rh * i, rh, gap=3.0)
        s.text(rx + 26, ry + rh * i + 24, lab, size=16.5, anchor="middle")

    s.text(rx + 60, ry + rh * 0 + 24, "map_value_or_null", size=16.0)
    s.burst_ticks(rx, ry, rw, rh, sides="r")

    s.text(rx + 60, ry + rh * 4 + 24, "pkt[14] = 10", size=17.0)
    s.burst_ticks(rx, ry + rh * 4, rw, rh, sides="r")

    s.text(rx + rw / 2, 260, "R1..R5 = NOT_INIT  (!read_ok)", size=15.0, anchor="middle")
    s.text(rx + rw / 2, 282, "R6..R9 = SAFE LOCKERS!", size=15.0, anchor="middle")

    s.save(ASSETS / "ch10-helper-abi.svg")


def draw_null_refinement() -> None:
    s = Sketch(
        680, 308,
        "Flow-sensitive type refinement across if r0 == 0: taken branch sees R0=0 and exits, while fallthrough branch upgrades R0 from map_value_or_null to map_value",
        seed=1002,
    )

    # Top return state from call #1
    tx, ty, tw, th = 162, 18, 356, 38
    s.box(tx, ty, tw, th)
    s.text(tx + tw / 2, ty + 25, "R0 = map_value_or_null(id=1, vs=16)", size=17.0, anchor="middle")

    s.rounded_path([(340, ty + th), (340, 80)], arrow=True)

    bx, by, bw, bh = 212, 82, 256, 36
    s.box(bx, by, bw, bh)
    s.text(bx + bw / 2, by + 24, "SLOT 12:   if r0 == 0 goto exit", size=17.0, anchor="middle")

    # --- LEFT BRANCH: r0 == 0 (NULL -> XDP_ABORTED EXIT) ---
    s.text(118, 90, "TRUE (r0 == 0)", size=15.0, anchor="middle")
    s.rounded_path([(bx, by + 18), (118, by + 18), (118, 166)], radius=12.0, arrow=True)

    nx, ny, nw, nh = 24, 168, 188, 62
    s.box(nx, ny, nw, nh, dashed=True)
    s.text(nx + nw / 2, ny + 25, "R0 = 0  (XDP_ABORTED)", size=15.5, anchor="middle")
    s.text(nx + nw / 2, ny + 48, "SLOT 22:  exit", size=16.0, anchor="middle")

    # --- RIGHT BRANCH: r0 != 0 (REFINED TO SAFE POINTER!) ---
    s.text(566, 90, "FALSE (r0 != 0)", size=15.0, anchor="middle")
    s.rounded_path([(bx + bw, by + 18), (506, by + 18), (506, 152)], radius=12.0, arrow=True)

    rx, ry, rw, rh = 330, 154, 248, 38
    s.box(rx, ry, rw, rh)
    s.divider_v(rx + rw - 34, ry, rh, gap=2.5)
    s.text(rx + 14, ry + 25, "R0 = map_value(vs=16)", size=17.0)
    s.burst_ticks(rx, ry, rw, rh, sides="l")

    # Target 16-byte struct xdp_stats inside kernel Map!
    mx, my, mw, mh = 304, 222, 344, 38
    s.box(mx, my, mw, mh)
    s.divider_v(mx + mw / 2, my, mh, gap=2.5)
    s.text(mx + 86, my + 25, "+0: packets (8B)", size=16.0, anchor="middle")
    s.text(mx + 258, my + 25, "+8: tag_sum (8B)", size=16.0, anchor="middle")

    # Pointer ring from refined R0 compartment curving down onto top of Map value!
    s.ptr_ring(rx + rw - 17, ry + 19,
               [(616, ry + 19), (616, my - 2)],
               arrow=True, r=4.3)

    s.curly_brace_h(mx, mx + mw, my + mh + 6, "16 SAFE BYTES [0..15] UNLOCKED!", size=14.5)

    s.save(ASSETS / "ch10-null-refinement.svg")


if __name__ == "__main__":
    draw_helper_abi()
    draw_null_refinement()
    print("Generated ch10-helper-abi.svg and ch10-null-refinement.svg!")
