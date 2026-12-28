#!/usr/bin/env python3
"""
scripts/gen_ch07_diagrams.py
Generate Chapter 7's two Crafting Interpreters-style pen-and-ink SVG diagrams:
  1. book/assets/ch07-xdp-bounds-proof.svg  (R2 data, R4 = r2 + 16, R3 data_end unlocking [0..15])
  2. book/assets/ch07-prog-test-run.svg     (One syscall crossing into net/bpf/test_run.c 100k JIT loop)
"""
from pathlib import Path
from ci_sketch import Sketch

ASSETS = Path(__file__).resolve().parent.parent / "book" / "assets"


def draw_xdp_bounds_proof() -> None:
    s = Sketch(
        680, 222,
        "XDP packet bounds check: R2 points to byte 0 (data), R4 points to r2 + 16, and R3 points to data_end (byte 18), unlocking safe access to bytes 0..15 when r4 <= r3",
        seed=701,
    )

    # Top pointer boxes: R4 = r2 + 16 (drops to x=414) and R3: data_end (drops to x=506)
    r4x, r4y, r4w, r4h = 212, 20, 160, 36
    s.box(r4x, r4y, r4w, r4h)
    s.divider_v(r4x + 130, r4y, r4h, gap=2.5)
    s.text(r4x + 65, r4y + 24, "R4 = r2 + 16", size=16.5, anchor="middle")
    s.ptr_ring(r4x + 145, r4y + 18,
               [(414, r4y + 18), (414, 99)],
               arrow=True, r=4.2)

    r3x, r3y, r3w, r3h = 526, 20, 138, 36
    s.box(r3x, r3y, r3w, r3h)
    s.divider_v(r3x + 30, r3y, r3h, gap=2.5)
    s.text(r3x + 84, r3y + 24, "R3: data_end", size=16.0, anchor="middle")
    s.ptr_ring(r3x + 15, r3y + 18,
               [(506, r3y + 18), (506, 99)],
               arrow=True, r=4.2)

    # Proof condition cleanly centered between the two vertical pointer lines (414..506)
    s.text(460, 74, "r4 <= r3", size=15.5, anchor="middle")

    # Left pointer box: R2 (data -> byte 0 at x=114)
    s.text(41, 100, "data", size=14.5, anchor="middle")
    s.box(18, 108, 76, 38)
    s.divider_v(64, 108, 38, gap=2.5)
    s.text(41, 133, "R2", size=17.0, anchor="middle")
    s.ptr_ring(79, 127, [(111, 127)], arrow=True, r=4.2)

    # 18-byte packet strip: [ Eth Header (0..13) | [14] 0x10 | [15] 0x25 | //// 16..17 //// ]
    px, py, pw, ph = 114, 102, 392, 50
    s.box(px, py, pw, ph)
    s.hatch_rect(414, py, 92, ph, spacing=6.2)

    s.divider_v(290, py, ph, gap=2.5)
    s.divider_v(352, py, ph, gap=2.5)
    s.divider_v(414, py, ph, gap=2.5)

    s.text(202, py + 31, "Eth Header  (0..13)", size=16.5, anchor="middle")

    s.text(321, py + 21, "[14]", size=14.0, anchor="middle")
    s.text(321, py + 41, "0x10", size=16.0, anchor="middle")

    s.text(383, py + 21, "[15]", size=14.0, anchor="middle")
    s.text(383, py + 41, "0x25", size=16.0, anchor="middle")

    # Small white pill over hatched unverified tail bytes 16..17
    s.box(434, py + 12, 52, 26, fill="#ffffff", heavy_bottom=False)
    s.text(460, py + 31, "16..17", size=15.0, anchor="middle")

    s.text(518, py + 31, "(18B pkt)", size=14.5, anchor="start")

    # Curly brace spanning only the 16 verified safe bytes [0..15]
    s.curly_brace_h(114, 414, py + ph + 8,
                    "16 VERIFIED SAFE BYTES  [0..15]  (r=16)", size=14.5)

    s.save(ASSETS / "ch07-xdp-bounds-proof.svg")


def draw_prog_test_run() -> None:
    s = Sketch(
        680, 266,
        "BPF_PROG_TEST_RUN crosses from User Space into Ring 0 once, executes the JIT-compiled XDP program 100,000 times inside net/bpf/test_run.c, and returns the edited packet and average nanoseconds",
        seed=702,
    )

    # User Space Input (top left)
    ix, iy, iw, ih = 58, 20, 232, 62
    s.box(ix, iy, iw, ih)
    s.text(ix + iw / 2, iy + 24, "data_in:  [Eth][0x10][0x25]", size=16.0, anchor="middle")
    s.text(ix + iw / 2, iy + 47, "repeat = 100,000", size=15.5, anchor="middle")

    # User Space Output (top right): cumulative 100,000 in-place edits -> 0x30!
    ox, oy, ow, oh = 392, 20, 252, 62
    s.box(ox, oy, ow, oh)
    s.text(ox + ow / 2, oy + 24, "data_out: [Eth][0x30][0x25]", size=16.0, anchor="middle")
    s.text(ox + ow / 2, oy + 47, "retval = PASS  ·  mean = 5 ns", size=15.5, anchor="middle")
    s.burst_ticks(ox, oy, ow, oh, sides="r")

    # User / Kernel privilege boundary
    s.text(22, 108, "USER", size=14.0)
    s.line(20, 118, 660, 118, width=1.4, dashed=True)
    s.text(22, 137, "RING 0", size=14.0)

    # Single crossing in & single crossing out
    s.rounded_path([(152, iy + ih + 2), (152, 156)], arrow=True)
    s.text(162, 108, "1 syscall in", size=14.5)

    s.rounded_path([(488, 150), (488, oy + oh + 3)], arrow=True)
    s.text(498, 108, "1 copy out", size=14.5)

    # Ring 0: single reused struct xdp_buff + tight timed JIT loop
    bx, by, bw, bh = 56, 158, 186, 58
    s.box(bx, by, bw, bh)
    s.text(bx + bw / 2, by + 23, "1 reused xdp_buff", size=16.0, anchor="middle")
    s.text(bx + bw / 2, by + 45, "pkt[14] += 0x25 (-> 0x30)", size=14.5, anchor="middle")

    s.hollow_arrow(248, 187, 282, 187, bend=-2.5)

    lx, ly, lw, lh = 286, 152, 254, 70
    s.box(lx, ly, lw, lh)
    s.divider_h(lx, ly + 28, lw, gap=3.0)
    s.text(lx + lw / 2, ly + 20, "ktime_get_ns()  ·  bh_disable", size=14.5, anchor="middle")
    s.text(lx + lw / 2, ly + 54, "JIT XDP prog  (net/bpf/test_run.c)", size=16.0, anchor="middle")

    # Tight repeat back-edge around right wall of JIT loop box
    s.rounded_path(
        [(lx + lw, ly + 22), (578, ly + 22), (578, ly + 52), (lx + lw + 2, ly + 52)],
        radius=9.0, arrow=True,
    )
    s.text(588, ly + 42, "x 100k!", size=15.5)

    s.text(340, 250,
           "100,000 runs reuse one xdp_buff in Ring 0  (zero per-run syscalls)",
           size=15.0, anchor="middle")

    s.save(ASSETS / "ch07-prog-test-run.svg")


if __name__ == "__main__":
    draw_xdp_bounds_proof()
    draw_prog_test_run()
    print("Generated ch07-xdp-bounds-proof.svg and ch07-prog-test-run.svg!")
