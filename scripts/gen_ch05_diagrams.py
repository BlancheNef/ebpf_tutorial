#!/usr/bin/env python3
"""
scripts/gen_ch05_diagrams.py
Generate Chapter 5's two Crafting Interpreters-style pen-and-ink SVG diagrams:
  1. book/assets/ch05-bit-slice-tables.svg  (Byte 0 op >> 4 indexing alu_op_table[16])
  2. book/assets/ch05-pc-stepping.svg       (pc += 1 vs pc += 2 across 2-slot LD_IMM64)
"""
from pathlib import Path
from ci_sketch import Sketch

ASSETS = Path(__file__).resolve().parent.parent / "book" / "assets"


def draw_bit_slice_tables() -> None:
    s = Sketch(
        680, 238,
        "Bit-sliced opcode decoding: shifting bits 7..4 of Byte 0 (0x2f) right by 4 produces index 2 into alu_op_table[16], yielding '*=' in O(1) while unassigned slots hold NULL",
        seed=501,
    )

    # Top-left: Byte 0 split into [ 4-bit op | 1-bit src | 3-bit class ]
    s.text(158, 24, "BYTE 0  (code = 0x2f)", size=16.5, anchor="middle",
           letter_spacing=0.04)

    bx, by, bw, bh = 28, 36, 260, 44
    s.box(bx, by, bw, bh)
    s.divider_v(154, by, bh, gap=2.5)
    s.divider_v(202, by, bh, gap=2.5)
    s.text(91,  by + 28, "0010  (0x20)", size=16.0, anchor="middle")
    s.text(178, by + 28, "X", size=16.5, anchor="middle")
    s.text(245, by + 28, "ALU64", size=16.0, anchor="middle")

    # Top-right: resulting formatted Verifier assembly line
    s.hollow_arrow(300, 58, 348, 58, bend=-2.0)
    ox, oy, ow, oh = 354, 36, 294, 44
    s.box(ox, oy, ow, oh)
    s.text(ox + ow / 2, oy + 28, "(2f)   r0  *=  r2", size=17.5, anchor="middle")
    s.burst_ticks(ox, oy, ow, oh, sides="r")

    # Bit-shift lookup path dropping cleanly onto cell [2] of alu_op_table[16]
    s.rounded_path([(91, by + bh + 2), (91, 112), (223, 112), (223, 134)],
                   radius=9.0, arrow=True)
    s.text(238, 117, "BPF_OP(code) >> 4  ==  2", size=15.5)

    # Bottom: 8-cell view of alu_op_table[16] (78px per cell, x = 28..652)
    tx, ty, cw, th = 28, 158, 78, 44
    s.box(tx, ty, cw * 8, th)
    s.hatch_rect(tx + cw * 7, ty, cw, th, spacing=6.0)

    idx_labels = ["[0]", "[1]", "[2]", "[3]", "4..10", "[11]", "[12]", "13..15"]
    val_labels = ['"+="', '"-="', '"*="', '"/="', "...", '"="', '"s>>="', "NULL"]

    for i in range(8):
        if i > 0:
            s.divider_v(tx + cw * i, ty, th, gap=2.5)
        cx = tx + cw * i + cw / 2
        s.text(cx, ty - 8, idx_labels[i], size=14.0, anchor="middle")
        if i < 7:
            s.text(cx, ty + 28, val_labels[i], size=16.5, anchor="middle")

    # Clean white pill inside hatched unassigned slots 14..15
    cx_null = tx + cw * 7 + cw / 2
    s.box(cx_null - 24, ty + 10, 48, 24, fill="#ffffff", heavy_bottom=False)
    s.text(cx_null, ty + 28, "NULL", size=15.0, anchor="middle")

    s.text(340, 226,
           "alu_op_table[16]:  direct O(1) lookup — unassigned opcodes default to NULL",
           size=15.0, anchor="middle")

    s.save(ASSETS / "ch05-bit-slice-tables.svg")


def draw_pc_stepping() -> None:
    s = Sketch(
        680, 232,
        "Disassembler program-counter stepping across insns[3..7]: standard 8-byte slots advance pc += 1, while a two-slot 16-byte LD_IMM64 at slots 5 and 6 advances pc += 2",
        seed=502,
    )

    # Stepping arcs in open space above the instruction tape (y = 24..78)
    s.text(160, 43, "pc += 1", size=15.0, anchor="middle")
    s.rounded_path([(108, 78), (108, 52), (212, 52), (212, 77)],
                   radius=9.0, arrow=True)

    s.text(280, 43, "pc += 1", size=15.0, anchor="middle")
    s.rounded_path([(228, 78), (228, 52), (332, 52), (332, 77)],
                   radius=9.0, arrow=True)

    s.text(464, 26, "pc += 2  (joins slots 5 & 6!)", size=15.5, anchor="middle")
    s.rounded_path([(348, 78), (348, 36), (580, 36), (580, 77)],
                   radius=10.0, arrow=True)

    # 5-slot slice of struct bpf_insn prog[] (each 120px wide, x = 40..640)
    sx, sy, cw, sh = 40, 80, 120, 58
    s.box(sx, sy, cw * 5, sh)

    headers = ["slot 3  (61)", "slot 4  (16)", "slot 5  (18)", "slot 6  (00)", "slot 7  (0f)"]
    bodies  = ["r7 = *[r6+0]", "if w7==0 +4", "imm_lo (32b)", "imm_hi (32b)", "r0 += r2"]

    for i in range(5):
        cell_x = sx + cw * i
        if i > 0:
            # Dashed internal seam between slot 5 and companion slot 6!
            if i == 3:
                s.line(cell_x, sy + 3, cell_x, sy + sh - 3, width=1.4, dashed=True)
            else:
                s.divider_v(cell_x, sy, sh, gap=2.5)
        s.divider_h(cell_x, sy + 24, cw, gap=3.0)
        s.text(cell_x + cw / 2, sy + 18, headers[i], size=14.5, anchor="middle")
        s.text(cell_x + cw / 2, sy + 46, bodies[i],  size=15.5, anchor="middle")

    # Curly braces below showing 1-slot (8B) vs 2-slot (16B) instruction width
    s.curly_brace_h(sx + cw * 1, sx + cw * 2 - 3, sy + sh + 8, "1 SLOT (8 B)", size=14.0)
    s.curly_brace_h(sx + cw * 2 + 3, sx + cw * 4 - 3, sy + sh + 8,
                    "LD_IMM64:  2 SLOTS (16 B)", size=14.5)
    s.curly_brace_h(sx + cw * 4 + 3, sx + cw * 5, sy + sh + 8, "1 SLOT (8 B)", size=14.0)

    s.text(340, 218,
           "Safety check: verify  pc + 1 < count  before reading companion slot insns[pc + 1]",
           size=15.0, anchor="middle")

    s.save(ASSETS / "ch05-pc-stepping.svg")


if __name__ == "__main__":
    draw_bit_slice_tables()
    draw_pc_stepping()
    print("Generated ch05-bit-slice-tables.svg and ch05-pc-stepping.svg!")
