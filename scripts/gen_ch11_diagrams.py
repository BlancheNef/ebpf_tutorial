#!/usr/bin/env python3
"""
scripts/gen_ch11_diagrams.py
Generate Chapter 11's three Crafting Interpreters-style pen-and-ink SVG diagrams:
  1. book/assets/ch11-execution-contexts.svg  (Borrowed interrupt context & non-sleeping envelope)
  2. book/assets/ch11-atomic-vs-percpu.svg    (Contended BPF_ATOMIC vs lock-free PERCPU_ARRAY lanes)
  3. book/assets/ch11-rcu-grace-period.svg    (RCU pointer swing & grace-period delayed reclamation)
"""
from pathlib import Path
from ci_sketch import Sketch

ASSETS = Path(__file__).resolve().parent.parent / "book" / "assets"


def draw_execution_contexts() -> None:
    s = Sketch(
        680, 260,
        "Core 0 timeline showing Thread A interrupted mid-flight by an XDP run inside rcu_read_lock and migrate_disable, explaining why sleeping on Thread A's mutex would deadlock",
        seed=1101,
    )

    s.text(340, 24, "CORE 0 TIMELINE:  BORROWED INTERRUPT CONTEXT", size=17.5,
           anchor="middle", letter_spacing=0.04)

    # Left: Process context Thread A running on Core 0
    s.box(24, 68, 152, 54)
    s.text(100, 90, "Thread A", size=17.0, anchor="middle")
    s.text(100, 111, "(holds mutex M)", size=14.5, anchor="middle")

    # Hardware / softirq interrupt arrow
    s.text(196, 80, "IRQ!", size=15.0, anchor="middle")
    s.rounded_path([(178, 95), (214, 95)], arrow=True)

    # Center: Classic eBPF execution envelope
    ex, ey, ew, eh = 216, 58, 258, 72
    s.box(ex, ey, ew, eh)
    s.divider_h(ex, ey + 28, ew, gap=3.0)
    s.text(ex + ew / 2, ey + 20, "rcu_read_lock()  ·  migrate_disable()", size=14.5,
           anchor="middle")
    s.text(ex + ew / 2, ey + 55, "XDP Bytecode  (slot 0 .. exit)", size=17.0,
           anchor="middle")
    s.burst_ticks(ex, ey + 28, ew, eh - 28, sides="lr")

    # Return to interrupted Thread A
    s.text(493, 80, "exit", size=14.5, anchor="middle")
    s.rounded_path([(476, 95), (510, 95)], arrow=True)

    s.box(512, 68, 144, 54)
    s.text(584, 90, "Thread A", size=17.0, anchor="middle")
    s.text(584, 111, "resumes & unlocks", size=14.5, anchor="middle")

    # Curly brace directly beneath the eBPF envelope
    s.curly_brace_h(ex, ex + ew, ey + eh + 7,
                    "PINNED ON CORE 0  ·  CANNOT SLEEP!", size=14.5)

    # Bottom dashed deadlock explanation box
    s.box(108, 192, 464, 52, dashed=True)
    s.text(340, 213, "Why no sleeping mutex?  If XDP slept waiting for mutex M,",
           size=15.0, anchor="middle")
    s.text(340, 233, "paused Thread A could never resume on Core 0 to release M!",
           size=15.0, anchor="middle")

    s.save(ASSETS / "ch11-execution-contexts.svg")


def draw_atomic_vs_percpu() -> None:
    s = Sketch(
        680, 282,
        "Comparison of contended BPF_ATOMIC counter on a shared Array Map (147 ns/run) versus private per-core lanes in BPF_MAP_TYPE_PERCPU_ARRAY (6 ns/run)",
        seed=1102,
    )

    # --- LEFT SIDE: SHARED CACHE LINE + BPF_ATOMIC ---
    s.text(160, 26, "SHARED ARRAY + BPF_ATOMIC", size=17.0, anchor="middle",
           letter_spacing=0.04)

    core_ys = [58, 106, 154]
    core_labels = ["CORE 0", "CORE 1", "CORE 2..7"]
    for y, lab in zip(core_ys, core_labels):
        s.box(24, y, 82, 34)
        s.text(65, y + 23, lab, size=15.5, anchor="middle")

    # Shared single counter box
    sx, sy, sw, sh = 154, 94, 138, 62
    s.box(sx, sy, sw, sh)
    s.divider_h(sx, sy + 28, sw, gap=2.8)
    s.text(sx + sw / 2, sy + 20, "lock += 1  (0xdb)", size=15.0, anchor="middle")
    s.text(sx + sw / 2, sy + 49, "count = 2.0M", size=16.5, anchor="middle")
    s.burst_ticks(sx, sy, sw, sh, sides="r")

    # Converging arrows from all cores to the single shared cache line
    s.rounded_path([(108, 75), (132, 75), (132, 110), (152, 110)], radius=8.0, arrow=True)
    s.rounded_path([(108, 123), (152, 123)], arrow=True)
    s.rounded_path([(108, 171), (132, 171), (132, 138), (152, 138)], radius=8.0, arrow=True)

    s.curly_brace_h(24, 292, 200, "1 BOUNCING CACHE LINE  (147 ns/run)", size=14.5)
    s.text(160, 264, "Cores wait in line for exclusive lock", size=14.5, anchor="middle")

    # Center dashed divider
    s.line(314, 18, 314, 268, width=1.3, dashed=True)

    # --- RIGHT SIDE: PER-CPU PRIVATE L1 LANES ---
    s.text(496, 26, "BPF_MAP_TYPE_PERCPU_ARRAY", size=17.0, anchor="middle",
           letter_spacing=0.04)

    lane_labels = ["lane[0]: 250k", "lane[1]: 250k", "lane[2..7]: 1.5M"]
    for y, clab, llab in zip(core_ys, core_labels, lane_labels):
        s.box(334, y, 80, 34)
        s.text(374, y + 23, clab, size=15.5, anchor="middle")
        s.rounded_path([(416, y + 17), (442, y + 17)], arrow=True)
        # Isolated per-CPU cache-line box!
        s.box(444, y, 122, 34)
        s.text(505, y + 23, llab, size=15.0, anchor="middle")

    # User-space readout sums all lanes on demand
    s.hollow_arrow(572, 123, 594, 123, bend=-2.0)
    ux, uy, uw, uh = 598, 95, 62, 56
    s.box(ux, uy, uw, uh)
    s.divider_h(ux, uy + 26, uw, gap=2.5)
    s.text(ux + uw / 2, uy + 19, "SUM", size=14.5, anchor="middle")
    s.text(ux + uw / 2, uy + 45, "2.0M", size=16.5, anchor="middle")

    s.curly_brace_h(334, 660, 200, "PRIVATE L1 LANES  (6 ns/run — 24x FASTER!)", size=14.5)
    s.text(496, 264, "Zero lock traffic; User Space sums lanes", size=14.5, anchor="middle")

    s.save(ASSETS / "ch11-atomic-vs-percpu.svg")


def draw_rcu_grace_period() -> None:
    s = Sketch(
        680, 290,
        "Three-step RCU Hash Map update: Core 0 holds R0 to old_elem inside rcu_read_lock, Core 1 swings bucket pointer to new_elem, and old_elem is freed after one grace period",
        seed=1103,
    )

    # Step 2 badge at top: Core 1 swings bucket head pointer to freshly allocated new_elem
    s.step_badge(208, 24, "2", "ATOMIC POINTER SWING  (Core 1 updater)", size=15.5)

    # Hash bucket head with dedicated pointer-ring compartment
    bx, by, bw, bh = 28, 76, 146, 42
    s.box(bx, by, bw, bh)
    s.divider_v(bx + 114, by, bh, gap=2.5)
    s.text(bx + 57, by + 27, "bucket[k]", size=17.0, anchor="middle")

    # Newly allocated & published element
    nx, ny, nw, nh = 246, 54, 206, 44
    s.box(nx, ny, nw, nh)
    s.text(nx + nw / 2, ny + 28, "key=0 · val=99  (NEW)", size=16.5, anchor="middle")
    s.burst_ticks(nx, ny, nw, nh, sides="r")

    # Bucket pointer ring swinging cleanly into new_elem!
    s.ptr_ring(bx + 130, by + 21,
               [(202, by + 21), (202, ny + 22), (nx - 2, ny + 22)],
               arrow=True, r=4.3)

    # Step 1 & Step 3 badges on dedicated middle band (ample clearance above & below)
    s.step_badge(38, 148, "1", "ACTIVE READER  (Core 0)", size=15.0)
    s.step_badge(470, 148, "3", "AFTER GRACE PERIOD", size=15.0)

    # Core 0 register R0 still pointing at old_elem inside rcu_read_lock()
    rx, ry, rw, rh = 28, 178, 146, 42
    s.box(rx, ry, rw, rh)
    s.divider_v(rx + 114, ry, rh, gap=2.5)
    s.text(rx + 57, ry + 27, "Core 0: R0", size=16.5, anchor="middle")

    ox, oy, ow, oh = 246, 177, 206, 44
    s.box(ox, oy, ow, oh)
    s.text(ox + ow / 2, oy + 28, "key=0 · val=42  (OLD)", size=16.5, anchor="middle")

    s.ptr_ring(rx + 130, ry + 21, [(ox - 2, ry + 21)], arrow=True, r=4.3)

    # Hollow arrow to Step 3 delayed reclamation box
    s.hollow_arrow(458, 199, 500, 199, bend=-2.5)

    fx, fy, fw, fh = 504, 174, 152, 50
    s.box(fx, fy, fw, fh, dashed=True)
    s.text(fx + fw / 2, fy + 21, "all readers exited", size=15.0, anchor="middle")
    s.text(fx + fw / 2, fy + 41, "SAFE TO RECYCLE!", size=15.5, anchor="middle")

    s.text(ox + ow / 2, 242, "(unlinked from bucket, kept alive for R0)",
           size=14.5, anchor="middle")
    s.text(340, 276,
           "No sleeping inside rcu_read_lock()  =>  grace period finishes in microseconds",
           size=15.0, anchor="middle")

    s.save(ASSETS / "ch11-rcu-grace-period.svg")


if __name__ == "__main__":
    draw_execution_contexts()
    draw_atomic_vs_percpu()
    draw_rcu_grace_period()
    print("Generated ch11-execution-contexts.svg, ch11-atomic-vs-percpu.svg, and ch11-rcu-grace-period.svg!")
