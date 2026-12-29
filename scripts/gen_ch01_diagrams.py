#!/usr/bin/env python3
"""
scripts/gen_ch01_diagrams.py
Generate Chapter 1's two Crafting Interpreters-style pen-and-ink SVG diagrams:
  1. book/assets/ch01-ring3-vs-ring0.svg  (Unchecked .ko module vs Verifier + JIT eBPF gate)
  2. book/assets/ch01-first-knock.svg     (16-byte prog[2] round-trip via BPF_PROG_LOAD & TEST_RUN)
"""
from pathlib import Path
from ci_sketch import Sketch

ASSETS = Path(__file__).resolve().parent.parent / "book" / "assets"


def draw_ring3_vs_ring0() -> None:
    s = Sketch(
        680, 258,
        "Comparison across the Ring 3 / Ring 0 boundary: a raw kernel module (.ko) enters shared Ring 0 memory unchecked, whereas eBPF bytecode must pass the Verifier's safety model (or be rejected back to Ring 3) before JIT execution",
        seed=101,
    )

    # --- LEFT SIDE: KERNEL MODULE (.ko) ---
    s.box(46, 22, 192, 42)
    s.text(142, 49, "Kernel Module  (.ko)", size=16.5, anchor="middle")

    # Privilege boundary dashed line across full width
    s.text(22, 88, "RING 3 (USER)", size=13.5)
    s.line(20, 98, 660, 98, width=1.4, dashed=True)
    s.text(22, 117, "RING 0 (KERNEL)", size=13.5)

    # Direct unchecked plunge into Ring 0
    s.rounded_path([(148, 66), (148, 134)], arrow=True)
    s.text(158, 88, "insmod (unchecked)", size=14.0)

    s.box(36, 138, 212, 68)
    s.divider_h(36, 168, 212, gap=3.0)
    s.text(142, 159, "Shared Ring 0 RAM", size=16.0, anchor="middle")
    s.text(142, 192, "Bug -> Oops / hang / Panic", size=15.0, anchor="middle")

    # Center separator
    s.line(276, 18, 276, 214, width=1.2, dashed=True)

    # --- RIGHT SIDE: eBPF VERIFIER + JIT GATE ---
    s.box(302, 22, 174, 42)
    s.text(389, 49, "eBPF Bytecode (8B)", size=16.5, anchor="middle")

    # Rejection box in Ring 3 (top right)
    s.box(508, 22, 150, 42, dashed=True)
    s.text(583, 48, "Rejected (-EACCES)", size=15.0, anchor="middle")

    # Syscall down into Ring 0 Verifier
    s.rounded_path([(366, 66), (366, 134)], arrow=True)
    s.text(375, 88, "sys_bpf()", size=14.0)

    vx, vy, vw, vh = 302, 138, 158, 68
    s.box(vx, vy, vw, vh)
    s.divider_h(vx, vy + 30, vw, gap=3.0)
    s.text(vx + vw / 2, vy + 21, "1. Verifier", size=16.5, anchor="middle")
    s.text(vx + vw / 2, vy + 54, "bounds & termination", size=14.5, anchor="middle")

    # Rejection path climbing back out of Verifier into Ring 3 error box!
    s.rounded_path(
        [(434, vy - 2), (434, 80), (583, 80), (583, 66)],
        radius=9.0, arrow=True,
    )
    s.text(508, 74, "unsafe", size=13.5, anchor="middle")

    # Approved path -> JIT -> Native Ring 0 execution!
    s.hollow_arrow(466, 172, 502, 172, bend=-2.0)

    jx, jy, jw, jh = 506, 138, 152, 68
    s.box(jx, jy, jw, jh)
    s.divider_h(jx, jy + 30, jw, gap=3.0)
    s.text(jx + jw / 2, jy + 21, "2. JIT Compiler", size=16.5, anchor="middle")
    s.text(jx + jw / 2, jy + 54, "native CPU code", size=15.5, anchor="middle")
    s.burst_ticks(jx, jy, jw, jh, sides="r")

    s.text(340, 240,
           "Safety checked within the Verifier's model  (trusting verifier, JIT, helpers & CPU)",
           size=14.5, anchor="middle")

    s.save(ASSETS / "ch01-ring3-vs-ring0.svg")


def draw_first_knock() -> None:
    s = Sketch(
        680, 238,
        "Sixteen bytes of raw bytecode in knock_bpf.c (insn[0]: r0 = 42, insn[1]: exit) submitted via BPF_PROG_LOAD to obtain prog_fd = 3 and executed via BPF_PROG_TEST_RUN to return test.retval = 42",
        seed=102,
    )

    # --- LEFT: 16-BYTE RAW BYTECODE IN USER RAM ---
    s.text(174, 26, "16 BYTES IN USER RAM  (prog[2])", size=16.5, anchor="middle",
           letter_spacing=0.04)

    px, py, pw, ph = 22, 42, 304, 88
    s.box(px, py, pw, ph)
    s.divider_h(px, py + 44, pw, gap=3.0)
    s.divider_v(px + 68, py, ph, gap=2.5)

    s.text(px + 34, py + 28, "insn[0]", size=15.5, anchor="middle")
    s.text(px + 186, py + 27, "b7 00 00 00 2a 00 00 00", size=12.8,
           anchor="middle", mono=True)

    s.text(px + 34, py + 72, "insn[1]", size=15.5, anchor="middle")
    s.text(px + 186, py + 71, "95 00 00 00 00 00 00 00", size=12.8,
           anchor="middle", mono=True)

    s.curly_brace_h(px, px + pw, py + ph + 8,
                    "2 FIXED 8-BYTE SLOTS  (r0 = 42;  exit)", size=14.5)

    # --- RIGHT: STEP 1 (BPF_PROG_LOAD) & STEP 2 (BPF_PROG_TEST_RUN) ---
    s.step_badge(386, 24, "1", "BPF_PROG_LOAD  (Ring 0)", size=15.5)

    s.rounded_path([(px + pw + 4, 68), (374, 68)], arrow=True)

    lx, ly, lw, lh = 378, 42, 278, 54
    s.box(lx, ly, lw, lh)
    s.text(lx + lw / 2, ly + 22, "Verifier proves R0 = 42", size=15.5, anchor="middle")
    s.text(lx + lw / 2, ly + 44, "returns  prog_fd = 3  (+ log_buf)", size=15.0,
           anchor="middle")

    # Step 2 badge & vertical handoff of prog_fd = 3 on far right (clear of badge text!)
    s.step_badge(386, 120, "2", "BPF_PROG_TEST_RUN", size=15.5)
    s.rounded_path([(620, ly + lh + 2), (620, 136)], arrow=True)
    s.text(630, 122, "fd=3", size=13.5)

    rx, ry, rw, rh = 378, 138, 278, 54
    s.box(rx, ry, rw, rh)
    s.text(rx + rw / 2, ry + 22, "dummy_pkt[14]  +  prog_fd = 3", size=15.0, anchor="middle")
    s.text(rx + rw / 2, ry + 44, "test.retval = 42  (32-bit R0)", size=16.0, anchor="middle")
    s.burst_ticks(rx, ry, rw, rh, sides="r")

    s.text(340, 222,
           "SOCKET_FILTER meaning: on a live socket, R0 = 42 keeps up to 42 packet bytes",
           size=14.5, anchor="middle")

    s.save(ASSETS / "ch01-first-knock.svg")


if __name__ == "__main__":
    draw_ring3_vs_ring0()
    draw_first_knock()
    print("Generated ch01-ring3-vs-ring0.svg and ch01-first-knock.svg!")
