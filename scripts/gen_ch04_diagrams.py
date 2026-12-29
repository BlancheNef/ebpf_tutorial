#!/usr/bin/env python3
"""
scripts/gen_ch04_diagrams.py
Generate Chapter 4's three Crafting Interpreters-style pen-and-ink SVG diagrams:
  1. book/assets/ch04-insn-field-layout.svg  (8-byte struct bpf_insn strip & Byte 1 nibble zoom)
  2. book/assets/ch04-opcode-bit-splits.svg  (Byte 0 4+1+3 ALU/JMP vs 3+2+3 LD/ST bit splits)
  3. book/assets/ch04-ld-imm64-pair.svg      (Two-slot 16-byte LD_IMM64 64-bit assembly)
"""
from pathlib import Path
from ci_sketch import Sketch

ASSETS = Path(__file__).resolve().parent.parent / "book" / "assets"


def draw_insn_field_layout() -> None:
    s = Sketch(
        680, 248,
        "Eight-byte struct bpf_insn memory layout (code, dst_reg:4 and src_reg:4 in Byte 1, 16-bit off, 32-bit imm) illustrated with little-endian bytes 7b 6a f8 ff 00 00 00 00 for *(u64 *)(r10 - 8) = r6",
        seed=401,
    )

    # Column byte headers (8 bytes * 78px = 624px, x = 28..652)
    s.text(67, 22, "Byte 0", size=12.8, anchor="middle", mono=True)
    s.text(145, 22, "Byte 1", size=12.8, anchor="middle", mono=True)
    s.text(262, 22, "Bytes 2..3", size=12.8, anchor="middle", mono=True)
    s.text(496, 22, "Bytes 4..7", size=12.8, anchor="middle", mono=True)

    # Main 8-byte strip: Row 1 = struct fields (y=32..84), Row 2 = raw LE bytes (y=84..122)
    s.box(28, 32, 624, 90)
    s.divider_h(28, 84, 624, gap=3.0)
    s.divider_v(106, 32, 90, gap=2.5)
    s.divider_v(184, 32, 90, gap=2.5)
    s.divider_v(340, 32, 90, gap=2.5)
    s.line(145, 35, 145, 81, width=1.25, dashed=True)

    # Row 1: struct bpf_insn field names
    s.text(67, 54, "code", size=14.2, anchor="middle", mono=True)
    s.text(67, 74, "8 bits", size=13.5, anchor="middle")

    s.text(125.5, 54, "src", size=12.8, anchor="middle", mono=True)
    s.text(125.5, 74, ":4", size=12.4, anchor="middle", mono=True)
    s.text(164.5, 54, "dst", size=12.8, anchor="middle", mono=True)
    s.text(164.5, 74, ":4", size=12.4, anchor="middle", mono=True)

    s.text(262, 54, "off", size=14.2, anchor="middle", mono=True)
    s.text(262, 74, "signed 16-bit", size=13.8, anchor="middle")

    s.text(496, 54, "imm", size=14.2, anchor="middle", mono=True)
    s.text(496, 74, "signed 32-bit constant", size=14.0, anchor="middle")

    # Row 2: raw little-endian bytes of fragment[1] (*(u64 *)(r10 - 8) = r6)
    s.text(67, 108, "7b", size=13.8, anchor="middle", mono=True)
    s.text(145, 108, "6a", size=13.8, anchor="middle", mono=True)
    s.text(262, 108, "f8 ff", size=13.8, anchor="middle", mono=True)
    s.text(496, 108, "00 00 00 00", size=13.8, anchor="middle", mono=True)

    # Left zoom box: Byte 1 = 0x6a on little-endian ABIs
    s.rounded_path([(145, 124), (145, 150)], arrow=True)
    s.box(28, 152, 292, 54)
    s.divider_v(174, 152, 54, gap=2.5)
    s.text(101, 173, "hi nibble: 0x6", size=12.4, anchor="middle", mono=True)
    s.text(101, 196, "src_reg = R6", size=14.2, anchor="middle")
    s.text(247, 173, "lo nibble: 0xa", size=12.4, anchor="middle", mono=True)
    s.text(247, 196, "dst_reg = R10", size=14.2, anchor="middle")

    # Right decoded box: f8 ff -> off = -8
    s.rounded_path([(262, 124), (262, 138), (430, 138), (430, 150)], radius=7.0, arrow=True)
    s.box(340, 152, 312, 54, dashed=True)
    s.text(496, 174, "f8 ff (LE)  ->  off = -8", size=12.8, anchor="middle", mono=True)
    s.text(496, 196, "*(u64 *)(r10 - 8) = r6", size=13.2, anchor="middle", mono=True)

    s.text(340, 232,
           "Little-endian ABIs pack Byte 1 as [src][dst]; big-endian ABIs pack [dst][src]",
           size=14.0, anchor="middle")

    s.save(ASSETS / "ch04-insn-field-layout.svg")


def draw_opcode_bit_splits() -> None:
    s = Sketch(
        680, 248,
        "Two bit-slice rules for Byte 0 (code): Rule A (4+1+3 bits) for ALU, ALU64, JMP, and JMP32; Rule B (3+2+3 bits) for LD, LDX, ST, and STX",
        seed=402,
    )

    # --- RULE A: 4 + 1 + 3 (ALU / ALU64 / JMP / JMP32) ---
    s.step_badge(38, 22, "A", "ALU / ALU64 / JMP / JMP32   (4 + 1 + 3 bits)", size=15.2)

    s.box(28, 40, 400, 56)
    s.divider_v(228, 40, 56, gap=2.5)
    s.divider_v(292, 40, 56, gap=2.5)

    s.text(128, 62, "bits 7..4: BPF_OP", size=14.2, anchor="middle")
    s.text(128, 84, "ADD, MOV, JEQ, EXIT", size=13.5, anchor="middle")

    s.text(260, 62, "bit 3", size=13.8, anchor="middle")
    s.text(260, 84, "K / X", size=12.6, anchor="middle", mono=True)

    s.text(360, 62, "bits 2..0", size=14.0, anchor="middle")
    s.text(360, 84, "class 4..7", size=12.6, anchor="middle", mono=True)

    s.rounded_path([(432, 68), (454, 68)], arrow=True)
    s.box(458, 40, 198, 56)
    s.text(557, 62, "0xb7  (r0 = 42)", size=13.0, anchor="middle", mono=True)
    s.text(557, 84, "0xb0 | 0x00 | 0x07", size=12.4, anchor="middle", mono=True)

    # --- RULE B: 3 + 2 + 3 (LD / LDX / ST / STX) ---
    s.step_badge(38, 128, "B", "LD / LDX / ST / STX   (3 + 2 + 3 bits)", size=15.2)

    s.box(28, 146, 400, 56)
    s.divider_v(178, 146, 56, gap=2.5)
    s.divider_v(292, 146, 56, gap=2.5)

    s.text(103, 168, "bits 7..5: MODE", size=14.2, anchor="middle")
    s.text(103, 190, "IMM, MEM, ATOMIC", size=13.5, anchor="middle")

    s.text(235, 168, "bits 4..3: SIZE", size=13.8, anchor="middle")
    s.text(235, 190, "W, H, B, DW", size=12.6, anchor="middle", mono=True)

    s.text(360, 168, "bits 2..0", size=14.0, anchor="middle")
    s.text(360, 190, "class 0..3", size=12.6, anchor="middle", mono=True)

    s.rounded_path([(432, 174), (454, 174)], arrow=True)
    s.box(458, 146, 198, 56)
    s.text(557, 168, "0x7b  (STX DW)", size=13.0, anchor="middle", mono=True)
    s.text(557, 190, "0x60 | 0x18 | 0x03", size=12.4, anchor="middle", mono=True)

    s.text(340, 232,
           "Check bits 2..0 (BPF_CLASS) first — it selects whether Rule A or Rule B applies",
           size=14.0, anchor="middle")

    s.save(ASSETS / "ch04-opcode-bit-splits.svg")


def draw_ld_imm64_pair() -> None:
    s = Sketch(
        680, 236,
        "Two-slot 16-byte LD_IMM64 instruction: Slot i holds code=0x18, dst=R0, and lower 32 bits 0x89abcdef; Slot i+1 holds code=0x00 and upper 32 bits 0x01234567, combining into 64-bit R0 = 0x0123456789abcdef",
        seed=403,
    )

    # Slot i (left, x=30..330)
    s.text(180, 26, "Slot i   (fragment[2]: 8 bytes)", size=14.8, anchor="middle")
    s.box(30, 38, 300, 58)
    s.divider_v(158, 38, 58, gap=2.5)
    s.text(94, 61, "code = 0x18", size=12.6, anchor="middle", mono=True)
    s.text(94, 83, "dst=R0, src=0", size=13.8, anchor="middle")
    s.text(244, 61, "lo.imm (__s32)", size=12.6, anchor="middle", mono=True)
    s.text(244, 83, "0x89abcdef", size=13.2, anchor="middle", mono=True)

    # Slot i + 1 (right, x=350..650)
    s.text(500, 26, "Slot i + 1   (fragment[3]: 8 bytes)", size=14.8, anchor="middle")
    s.box(350, 38, 300, 58)
    s.divider_v(478, 38, 58, gap=2.5)
    s.text(414, 61, "code = 0x00", size=12.6, anchor="middle", mono=True)
    s.text(414, 83, "reserved zeros", size=13.8, anchor="middle")
    s.text(564, 61, "hi.imm (__s32)", size=12.6, anchor="middle", mono=True)
    s.text(564, 83, "0x01234567", size=13.2, anchor="middle", mono=True)

    # Routing hi.imm -> bits 63..32 and (uint32_t)lo.imm -> bits 31..0
    s.rounded_path([(564, 98), (564, 114), (242, 114), (242, 146)], radius=8.0, arrow=True)
    s.rounded_path([(244, 98), (244, 130), (486, 130), (486, 146)], radius=8.0, arrow=True)

    # Reconstructed 64-bit R0 (x=120..608)
    s.text(108, 174, "64-bit R0", size=15.5, anchor="end")
    s.box(120, 148, 488, 42)
    s.divider_v(364, 148, 42, gap=2.5)
    s.text(242, 174, "0x01234567  (high32 << 32)", size=12.4, anchor="middle", mono=True)
    s.text(486, 174, "0x89abcdef  ((uint32_t)low32)", size=12.4, anchor="middle", mono=True)
    s.burst_ticks(120, 148, 488, 42, sides="r")

    s.text(340, 218,
           "Wide 16-byte instruction occupies 2 slots: PC advances to i + 2",
           size=14.2, anchor="middle")

    s.save(ASSETS / "ch04-ld-imm64-pair.svg")


if __name__ == "__main__":
    draw_insn_field_layout()
    draw_opcode_bit_splits()
    draw_ld_imm64_pair()
    print("Generated ch04-insn-field-layout.svg, ch04-opcode-bit-splits.svg, and ch04-ld-imm64-pair.svg!")
