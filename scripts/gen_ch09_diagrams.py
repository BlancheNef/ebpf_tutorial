#!/usr/bin/env python3
"""
scripts/gen_ch09_diagrams.py
Generate Chapter 9's two Crafting Interpreters-style pen-and-ink SVG diagrams:
  1. book/assets/ch09-array-vs-hash.svg   (Array Map contiguous slots vs Hash Map buckets & chains)
  2. book/assets/ch09-pseudo-map-fd.svg   (Two-slot LD_IMM64 BPF_PSEUDO_MAP_FD relocation)
"""
from pathlib import Path
from ci_sketch import Sketch

ASSETS = Path(__file__).resolve().parent.parent / "book" / "assets"


def draw_array_vs_hash() -> None:
    s = Sketch(
        680, 250,
        "Array Map contiguous preallocated slots versus Hash Map buckets chaining to key-value nodes",
        seed=901,
    )

    # --- LEFT SCENE: ARRAY MAP (pkt_stats) ---
    ax, ay, aw, sh = 54, 48, 108, 36
    s.text(ax + aw / 2, 26, "ARRAY MAP  (pkt_stats)", size=17.5, anchor="middle", letter_spacing=0.05)

    s.box(ax, ay, aw, sh * 4)
    vals = ["0", "0", "9001", "0"]
    for i in range(4):
        if i > 0:
            s.divider_h(ax, ay + sh * i, aw, gap=3.5)
        s.text(ax - 14, ay + sh * i + 24, str(i), size=17, anchor="end")
        s.text(ax + aw - 16, ay + sh * i + 24, vals[i], size=18.5, anchor="end")

    # Expressive Nystrom burst ticks & hollow callout on updated slot [2] = 9001
    s.burst_ticks(ax, ay + sh * 2, aw, sh, sides="r")
    s.hollow_arrow(ax + aw + 52, ay + sh * 2 + 6, ax + aw + 16, ay + sh * 2 + 16, bend=6.0)
    s.text(ax + aw + 58, ay + sh * 2 + 12, "O(1) INDEX!", size=15.5)

    s.curly_brace_h(ax, ax + aw, ay + sh * 4 + 8, "PREALLOCATED & ZEROED", size=14.5)

    # --- RIGHT SCENE: HASH MAP (ip_counts) ---
    bx, by, bw, bh = 318, 48, 56, 36
    s.text(bx + bw / 2, 26, "BUCKETS", size=16.5, anchor="middle", letter_spacing=0.05)

    # Hatch empty buckets 0 and 2 lightly, draw full bucket column
    s.box(bx, by, bw, bh * 4)
    s.hatch_rect(bx, by + 0 * bh, bw, bh, spacing=6.8)
    s.hatch_rect(bx, by + 2 * bh, bw, bh, spacing=6.8)
    for i in range(4):
        if i > 0:
            s.divider_h(bx, by + bh * i, bw, gap=3.2)
        s.text(bx - 12, by + bh * i + 24, str(i), size=17, anchor="end")

    s.text(496, 26, "HASH MAP  (ip_counts)", size=17.5, anchor="middle", letter_spacing=0.05)

    # Entry Node 1 linked from Bucket 1: [ 10.0.0.1 : 6 | next ]
    nx1, ny1, nw, nh = 426, by + bh * 1 + 2, 224, 34
    s.text(nx1 + 48, ny1 - 8, "KEY", size=14.5, anchor="middle", letter_spacing=0.05)
    s.text(nx1 + 146, ny1 - 8, "VALUE", size=14.5, anchor="middle", letter_spacing=0.05)
    s.text(nx1 + 202, ny1 - 8, "NEXT", size=14.5, anchor="middle", letter_spacing=0.05)
    s.box(nx1, ny1, nw, nh)
    s.text(nx1 + 12, ny1 + 23, "10.0.0.1", size=17.5)
    s.text(nx1 + 104, ny1 + 23, ":", size=18)
    s.text(nx1 + 162, ny1 + 23, "6", size=18.5, anchor="end")
    s.divider_v(nx1 + 180, ny1, nh, gap=3.0)
    # Null slash inside empty NEXT cell
    s.line(nx1 + 190, ny1 + nh - 6, nx1 + nw - 10, ny1 + 6, width=1.4, wobble=0.2)

    s.ptr_ring(bx + 36, by + bh * 1 + 18, [(nx1 - 3, ny1 + 17)], arrow=False)

    # Entry Node 2 linked from Bucket 3: [ 10.0.0.2 : 12 | next ]
    nx2, ny2 = 426, by + bh * 3 + 2
    s.box(nx2, ny2, nw, nh)
    s.text(nx2 + 12, ny2 + 23, "10.0.0.2", size=17.5)
    s.text(nx2 + 104, ny2 + 23, ":", size=18)
    s.text(nx2 + 162, ny2 + 23, "12", size=18.5, anchor="end")
    s.divider_v(nx2 + 180, ny2, nh, gap=3.0)
    s.line(nx2 + 190, ny2 + nh - 6, nx2 + nw - 10, ny2 + 6, width=1.4, wobble=0.2)

    s.ptr_ring(bx + 36, by + bh * 3 + 18, [(nx2 - 3, ny2 + 17)], arrow=False)

    s.text(bx + bw / 2, by + bh * 4 + 28, "EMPTY = ENOENT", size=14.5, anchor="middle", letter_spacing=0.04)
    s.text(nx2 + nw / 2, ny2 + nh + 26, "SUPPORTS DELETE & GET_NEXT_KEY", size=14.5, anchor="middle", letter_spacing=0.04)

    s.save(ASSETS / "ch09-array-vs-hash.svg")


def draw_pseudo_map_fd() -> None:
    s = Sketch(
        680, 336,
        "Two-slot LD_IMM64 BPF_PSEUDO_MAP_FD relocation handshake inside resolve_pseudo_ldimm64",
        seed=902,
    )

    # --- TOP: USER SPACE 16-BYTE PSEUDO LD_IMM64 ---
    s.text(28, 23, "USER SPACE:  BPF_LD_MAP_FD(R1, 3)", size=17.5, letter_spacing=0.04)

    # Dedicated row for leader callout pointing straight down onto `src=1` cell
    s.text(142, 48, "src_reg = 1  (PSEUDO_MAP_FD!)", size=15.5, letter_spacing=0.03)
    s.rounded_path([(135, 43), (105, 43), (105, 62)], radius=8.0, arrow=True)

    # Slot 0: [ 0x18 | src=1 | dst=R1 | off=0 | imm = 3 (fd) ]
    y0, h0 = 66, 38
    s.box(28, y0, 296, h0)
    for vx in [80, 130, 184, 232]:
        s.divider_v(vx, y0, h0, gap=2.5)
    s.text(54, y0 + 25, "0x18", size=17.0, anchor="middle")
    s.text(105, y0 + 25, "1", size=18.5, anchor="middle")
    s.text(157, y0 + 25, "R1", size=17.0, anchor="middle")
    s.text(208, y0 + 25, "0", size=17.0, anchor="middle")
    s.text(278, y0 + 25, "fd = 3", size=17.5, anchor="middle")

    # Slot 1: [ zeros | imm = 0 ]
    s.box(334, y0, 170, h0)
    s.divider_v(404, y0, h0, gap=2.5)
    s.text(369, y0 + 25, "zeros", size=16.0, anchor="middle")
    s.text(454, y0 + 25, "imm = 0", size=17.0, anchor="middle")

    s.curly_brace_h(28, 324, y0 + h0 + 6, "SLOT 0  (8 BYTES)", size=14.0)
    s.curly_brace_h(334, 504, y0 + h0 + 6, "SLOT 1  (8 BYTES)", size=14.0)

    # --- MIDDLE / RIGHT: KERNEL struct bpf_map (generous vertical clearance!) ---
    mx, my, mw, mh = 468, 182, 188, 92
    s.text(mx, my - 10, "struct bpf_map", size=17.5)
    s.box(mx, my, mw, mh)
    s.text(mx + 12, my + 24, 'name   "pkt_stats"', size=16.5)
    s.text(mx + 12, my + 49, "ks / vs   4B / 8B", size=16.5)
    s.text(mx + 12, my + 75, "refcnt    1 -> 2", size=17.5)
    s.burst_ticks(mx, my + 54, mw, 30, sides="r")

    # Step 1 & Step 2 callouts in center
    s.step_badge(50, 188, "1", "LOOKUP FD 3 IN LOADER!", size=15.5)
    s.hollow_arrow(242, 186, 286, 186, bend=-3.0)
    s.step_badge(304, 188, "2", "PIN REFCNT!", size=15.5)
    s.hollow_arrow(414, 190, mx - 8, 202, bend=-5.0)

    # --- BOTTOM: IN-PLACE REWRITTEN 16-BYTE INSTRUCTION ---
    yb = 252
    s.step_badge(40, yb - 20, "3", "PATCH 64-BIT KERNEL POINTER IN PLACE!", size=15.5)

    s.box(28, yb, 206, h0)
    s.divider_v(102, yb, h0, gap=2.5)
    s.text(65, yb + 25, "0x18 · R1", size=16.5, anchor="middle")
    s.text(168, yb + 25, "low32(ptr)", size=16.5, anchor="middle")

    s.box(244, yb, 178, h0)
    s.divider_v(384, yb, h0, gap=2.5)
    s.text(314, yb + 25, "high32(ptr)", size=16.5, anchor="middle")

    # Open Nystrom pointer ring in its own compartment launching into struct bpf_map!
    s.ptr_ring(403, yb + 19, [(444, yb + 19), (444, my + 36), (mx - 2, my + 36)], arrow=True)

    s.text(28, yb + h0 + 28, "VERIFIER TAGS:  R1 = map_ptr(map=pkt_stats, ks=4, vs=8)", size=16.0, letter_spacing=0.03)

    s.save(ASSETS / "ch09-pseudo-map-fd.svg")


if __name__ == "__main__":
    draw_array_vs_hash()
    draw_pseudo_map_fd()
    print("Generated ch09-array-vs-hash.svg and ch09-pseudo-map-fd.svg!")
