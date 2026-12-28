#!/usr/bin/env python3
"""
scripts/gen_ch08_diagrams.py
Generate Chapter 8's three Crafting Interpreters-style pen-and-ink SVG diagrams:
  1. book/assets/ch08-log-line-anatomy.svg  (Left of ';' disassembly vs Right of ';' changed state)
  2. book/assets/ch08-stack-byte-map.svg    (8-byte slot fp-8=mmmm???? with 45-deg hatched '?' bytes)
  3. book/assets/ch08-loop-states.svg       (Case 4 stuck state cycle vs Case 5 countdown R1=3->P2->P1->P0)
"""
from pathlib import Path
from ci_sketch import Sketch

ASSETS = Path(__file__).resolve().parent.parent / "book" / "assets"


def draw_log_line_anatomy() -> None:
    s = Sketch(
        680, 218,
        "Anatomy of a Linux 6.x log_level=2 Verifier line split at the semicolon into disassembled instruction and modified abstract state",
        seed=801,
    )

    # Top callout labels (each in its own clean horizontal zone!)
    s.text(46, 26, "SLOT & HEX OP", size=15.5, letter_spacing=0.04)
    s.rounded_path([(74, 32), (74, 58)], arrow=True)

    s.text(392, 26, "ONLY MODIFIED REGS & STACK SLOTS!", size=15.5, letter_spacing=0.04)
    s.rounded_path([(488, 32), (488, 58)], arrow=True)

    y0, h0 = 62, 42
    # Left of ';': [ 3: | (61) | r2 = *(u32 *)(r10 -4) ]
    s.box(24, y0, 276, h0)
    s.divider_v(62, y0, h0, gap=2.5)
    s.divider_v(110, y0, h0, gap=2.5)
    s.text(43, y0 + 27, "3:", size=17.5, anchor="middle")
    s.text(86, y0 + 27, "(61)", size=17.0, anchor="middle")
    s.text(205, y0 + 27, "r2 = *(u32 *)(r10 -4)", size=16.5, anchor="middle")

    # Prominent semicolon divider
    s.text(317, y0 + 28, ";", size=24.0, anchor="middle", bold=True)

    # Right of ';': [ R2 = scalar(umax=0xffffffff) | fp-8 = mmmm???? ]
    s.box(334, y0, 322, h0)
    s.divider_v(524, y0, h0, gap=2.5)
    s.text(429, y0 + 27, "R2 = scalar(umax=2^32-1)", size=16.0, anchor="middle")
    s.text(590, y0 + 27, "fp-8 = mmmm????", size=16.0, anchor="middle")

    # Bottom curly braces
    s.curly_brace_h(24, 300, y0 + h0 + 8, "LEFT: DISASSEMBLED INSTRUCTION", size=14.5)
    s.curly_brace_h(334, 656, y0 + h0 + 8, "RIGHT: NEW VERIFIER STATE", size=14.5)

    s.text(340, 198, "(Unwritten NOT_INIT registers stay hidden to reduce noise)", size=15.5, anchor="middle")

    s.save(ASSETS / "ch08-log-line-anatomy.svg")


def draw_stack_byte_map() -> None:
    s = Sketch(
        680, 242,
        "Eight individual bytes inside stack slot fp-8 after *(u32 *)(r10 - 4) = 10: bytes fp-1..fp-4 hold 'm' (STACK_MISC) while bytes fp-5..fp-8 remain hatched '?' (STACK_INVALID)",
        seed=802,
    )

    # Top action callout pointing at the left 4 bytes (fp-1 .. fp-4)
    s.text(116, 28, "*(u32 *)(r10 - 4) = 10", size=17.5, letter_spacing=0.03)
    s.hollow_arrow(278, 24, 314, 52, bend=5.0)
    s.text(418, 28, "fp-8 = mmmm????", size=18.0, letter_spacing=0.05)

    # R10 frame pointer anchor on far left
    s.box(24, 86, 86, 46)
    s.divider_v(80, 86, 46, gap=2.5)
    s.text(52, 115, "R10", size=17.5, anchor="middle")

    # 8-byte strip for slot fp-8: each byte cell is 62px wide (8 * 62 = 496px, x = 152..648)
    sx, sy, cw, ch = 152, 84, 62, 50
    s.box(sx, sy, cw * 8, ch)

    # Pointer ring from R10 pointing straight to the fp0 ceiling edge (left wall of fp-1)!
    s.ptr_ring(95, 109, [(sx - 3, 109)], arrow=True, r=4.2)

    # Hatch the right 4 unwritten bytes (fp-5 .. fp-8)
    for i in range(4, 8):
        s.hatch_rect(sx + cw * i, sy, cw, ch, spacing=6.2)

    for i in range(8):
        if i > 0:
            s.divider_v(sx + cw * i, sy, ch, gap=2.5)
        cx = sx + cw * i + cw / 2
        s.text(cx, sy - 10, f"fp-{i + 1}", size=15.0, anchor="middle")
        if i < 4:
            s.text(cx, sy + 32, "'m'", size=18.5, anchor="middle")

    # Small white pill behind '?' in hatched cells so '?' is super crisp!
    for i in range(4, 8):
        cx = sx + cw * i + cw / 2
        s.box(cx - 13, sy + 11, 26, 27, fill="#ffffff", heavy_bottom=False)
        s.text(cx, sy + 31, "'?'", size=17.0, anchor="middle")

    s.burst_ticks(sx, sy, cw * 4, ch, sides="l")

    # Two symmetric curly braces underneath!
    s.curly_brace_h(sx, sx + cw * 4 - 3, sy + ch + 8, "4 WRITTEN BYTES  (STACK_MISC)", size=14.5)
    s.curly_brace_h(sx + cw * 4 + 3, sx + cw * 8, sy + ch + 8, "4 UNTOUCHED BYTES  (INVALID READ!)", size=14.5)

    s.text(400, 224, "Left-to-right log order:  char[0] = fp-1  ...  char[7] = fp-8", size=15.0, anchor="middle")

    s.save(ASSETS / "ch08-stack-byte-map.svg")


def draw_loop_states() -> None:
    s = Sketch(
        680, 266,
        "Comparison of Case 4 infinite loop state cycle (R1=3 repeats identically) versus Case 5 bounded countdown loop (R1=3 -> P2 -> P1 -> P0 -> exit R0=30)",
        seed=803,
    )

    # --- LEFT SIDE: CASE 4 STUCK LOOP ---
    s.text(142, 26, "CASE 4:  FORGOT  r1 -= 1", size=17.5, anchor="middle", letter_spacing=0.04)

    lx, ly, lw, lh = 34, 72, 162, 56
    s.box(lx, ly, lw, lh)
    s.text(lx + lw / 2, ly + 23, "SLOT 2 CHECKPOINT", size=14.5, anchor="middle")
    s.divider_h(lx, ly + 30, lw, gap=3.0)
    s.text(lx + lw / 2, ly + 49, "R0 = 0  ·  R1 = 3", size=17.0, anchor="middle")

    # Self-loop arrow from bottom of box curving around right side back to top of box!
    s.rounded_path(
        [(lx + lw / 2, ly + lh), (lx + lw / 2, ly + lh + 22),
         (lx + lw + 36, ly + lh + 22), (lx + lw + 36, ly - 22),
         (lx + lw / 2, ly - 22), (lx + lw / 2, ly - 2)],
        radius=11.0, arrow=True,
    )
    s.text(134, ly + lh + 42, "goto pc-1  (state unchanged!)", size=14.5, anchor="middle")

    # Rejection badge below Case 4
    s.box(30, 186, 224, 54, dashed=True)
    s.text(142, 208, "cur state == old state!", size=15.5, anchor="middle")
    s.text(142, 229, "REJECTED: INFINITE LOOP", size=15.5, anchor="middle")

    # Vertical separator line in middle
    s.line(284, 20, 284, 246, width=1.3, dashed=True)

    # --- RIGHT SIDE: CASE 5 BOUNDED COUNTDOWN ---
    s.text(484, 26, "CASE 5:  BOUNDED COUNTDOWN", size=17.5, anchor="middle", letter_spacing=0.04)

    # 4 compact state boxes stepping downward/across cleanly in 2 rows!
    # Row 1: [ R1 = 3 ]  -->  [ R1 = P2 ]  -->  [ R1 = P1 ]
    bw, bh, y_r1 = 92, 42, 62
    xs = [314, 438, 562]
    vals = ["R1 = 3", "R1 = P2", "R1 = P1"]
    subs = ["entry", "pass 1", "pass 2"]
    for i in range(3):
        s.text(xs[i] + bw / 2, y_r1 - 7, subs[i], size=14.0, anchor="middle")
        s.box(xs[i], y_r1, bw, bh)
        s.text(xs[i] + bw / 2, y_r1 + 27, vals[i], size=17.0, anchor="middle")

    s.rounded_path([(xs[0] + bw + 3, y_r1 + 21), (xs[1] - 3, y_r1 + 21)], arrow=True)
    s.rounded_path([(xs[1] + bw + 3, y_r1 + 21), (xs[2] - 3, y_r1 + 21)], arrow=True)

    # Row 2: curves down from [ R1 = P1 ] to [ R1 = P0 (pass 3) ] --> [ SLOT 7: exit (R0 = 30!) ]
    y_r2 = 158
    s.rounded_path(
        [(xs[2] + bw / 2, y_r1 + bh), (xs[2] + bw / 2, 128),
         (360, 128), (360, y_r2 - 2)],
        radius=10.0, arrow=True,
    )

    s.box(314, y_r2, 96, bh)
    s.text(362, y_r2 + 27, "R1 = P0", size=17.0, anchor="middle")
    s.text(362, y_r2 + bh + 18, "fallthrough!", size=14.5, anchor="middle")

    s.hollow_arrow(418, y_r2 + 21, 462, y_r2 + 21, bend=-3.0)

    ex, ey, ew, eh = 470, y_r2 - 4, 184, 50
    s.box(ex, ey, ew, eh)
    s.text(ex + ew / 2, ey + 21, "SLOT 7:  exit", size=16.0, anchor="middle")
    s.text(ex + ew / 2, ey + 41, "APPROVED!  (R0 = 30)", size=16.0, anchor="middle")
    s.burst_ticks(ex, ey, ew, eh, sides="r")

    s.text(484, 246, "18 insns simulated  (limit: 1,000,000)", size=15.0, anchor="middle")

    s.save(ASSETS / "ch08-loop-states.svg")


if __name__ == "__main__":
    draw_log_line_anatomy()
    draw_stack_byte_map()
    draw_loop_states()
    print("Generated ch08-log-line-anatomy.svg, ch08-stack-byte-map.svg, and ch08-loop-states.svg!")
