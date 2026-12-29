#!/usr/bin/env python3
"""
scripts/gen_ch11_diagrams.py
Generate Chapter 11's four Crafting Interpreters-style pen-and-ink SVG diagrams:
  1. book/assets/ch11-execution-contexts.svg   (Possible interrupt scenario & mutex wait cycle)
  2. book/assets/ch11-atomic-vs-percpu.svg     (Shared cache line vs. per-CPU counter lanes)
  3. book/assets/ch11-rcu-grace-period.svg     (General RCU timeline for immutable published nodes)
  4. book/assets/ch11-htab-prealloc-reuse.svg  (Same-CPU Hash Map node reuse vs. page reclamation)
"""
from pathlib import Path
from ci_sketch import Sketch

ASSETS = Path(__file__).resolve().parent.parent / "book" / "assets"


def draw_execution_contexts() -> None:
    s = Sketch(
        680, 264,
        "One possible interrupt scenario on CPU 0: Task A holds mutex M when an interrupt runs XDP on borrowed CPU time; sleeping on M would block Task A from ever resuming to unlock M",
        seed=1101,
    )

    s.text(340, 24,
           "ONE POSSIBLE SCENARIO ON CPU 0:  INTERRUPT BORROWS TASK A'S CPU",
           size=16.5, anchor="middle", letter_spacing=0.04)

    # Left: Process context Task A running on CPU 0
    s.box(16, 64, 134, 56)
    s.text(83, 88, "Task A", size=17.0, anchor="middle")
    s.text(83, 109, "(holds mutex M)", size=14.5, anchor="middle")

    # Interrupt arrow (66px gap: 150 -> 216)
    s.text(183, 78, "interrupt", size=13.5, anchor="middle")
    s.rounded_path([(154, 92), (212, 92)], arrow=True)

    # Center: Borrowed interrupt execution window
    ex, ey, ew, eh = 216, 54, 252, 74
    s.box(ex, ey, ew, eh)
    s.divider_h(ex, ey + 28, ew, gap=3.0)
    s.text(ex + ew / 2, ey + 20, "interrupt path  (no task of its own)",
           size=14.5, anchor="middle")
    s.text(ex + ew / 2, ey + 57, "XDP run  (updates counter)",
           size=16.5, anchor="middle")
    s.burst_ticks(ex, ey + 28, ew, eh - 28, sides="lr")

    # Return to interrupted Task A (54px gap: 468 -> 522)
    s.text(495, 78, "exit", size=14.0, anchor="middle")
    s.rounded_path([(472, 92), (518, 92)], arrow=True)

    s.box(522, 64, 142, 56)
    s.text(593, 88, "Task A resumes", size=16.5, anchor="middle")
    s.text(593, 109, "(unlocks mutex M)", size=14.5, anchor="middle")

    # Curly brace directly beneath the borrowed window
    s.curly_brace_h(ex, ex + ew, ey + eh + 7,
                    "BORROWED CPU TIME  ·  CANNOT SLEEP", size=14.5)

    # Bottom dashed deadlock explanation box
    s.box(96, 190, 488, 54, dashed=True)
    s.text(340, 212, "Wait cycle:  if XDP slept waiting for mutex M,",
           size=15.0, anchor="middle")
    s.text(340, 233, "paused Task A could never resume on CPU 0 to unlock M.",
           size=15.0, anchor="middle")

    s.save(ASSETS / "ch11-execution-contexts.svg")


def draw_atomic_vs_percpu() -> None:
    s = Sketch(
        680, 284,
        "Comparison of a shared Array Map counter updated with atomic lock += against a Per-CPU Array Map where key = 0 resolves to a private counter lane per logical CPU",
        seed=1102,
    )

    # --- LEFT SIDE: SHARED CACHE LINE + BPF_ATOMIC ---
    s.text(160, 26, "SHARED ARRAY  (key = 0)", size=16.5, anchor="middle",
           letter_spacing=0.04)

    cpu_ys = [58, 106, 154]
    cpu_labels = ["CPU 0", "CPU 1", "CPU 2..7"]
    for y, lab in zip(cpu_ys, cpu_labels):
        s.box(22, y, 80, 34)
        s.text(62, y + 23, lab, size=15.5, anchor="middle")

    sx, sy, sw, sh = 148, 92, 146, 64
    s.box(sx, sy, sw, sh)
    s.divider_h(sx, sy + 28, sw, gap=2.8)
    s.text(sx + sw / 2, sy + 20, "lock += 1  (0xdb)", size=15.0, anchor="middle")
    s.text(sx + sw / 2, sy + 50, "count: 2.0M", size=16.5, anchor="middle")
    s.burst_ticks(sx, sy, sw, sh, sides="r")

    s.rounded_path([(104, 75), (128, 75), (128, 109), (146, 109)], radius=8.0, arrow=True)
    s.rounded_path([(104, 123), (146, 123)], arrow=True)
    s.rounded_path([(104, 171), (128, 171), (128, 139), (146, 139)], radius=8.0, arrow=True)

    s.curly_brace_h(22, 294, 200, "ONE CONTENDED CACHE LINE", size=14.0)
    s.text(160, 262, "Write ownership transfers core to core", size=14.0, anchor="middle")

    # Center dashed divider
    s.line(312, 18, 312, 270, width=1.3, dashed=True)

    # --- RIGHT SIDE: PER-CPU LANES ---
    s.text(496, 26, "PER-CPU ARRAY  (key = 0)", size=16.5, anchor="middle",
           letter_spacing=0.04)

    lane_labels = ["lane[0]: 250k", "lane[1]: 250k", "lane[2..7]: 1.5M"]
    for y, clab, llab in zip(cpu_ys, cpu_labels, lane_labels):
        s.box(330, y, 78, 34)
        s.text(369, y + 23, clab, size=15.5, anchor="middle")
        s.rounded_path([(410, y + 17), (438, y + 17)], arrow=True)
        s.box(440, y, 126, 34)
        s.text(503, y + 23, llab, size=15.0, anchor="middle")

    s.hollow_arrow(572, 123, 594, 123, bend=-2.0)
    ux, uy, uw, uh = 598, 94, 64, 58
    s.box(ux, uy, uw, uh)
    s.divider_h(ux, uy + 26, uw, gap=2.5)
    s.text(ux + uw / 2, uy + 19, "SUM", size=14.5, anchor="middle")
    s.text(ux + uw / 2, uy + 46, "2.0M", size=16.5, anchor="middle")

    s.curly_brace_h(330, 662, 200, "PRIVATE LANE PER CPU  (8-worker sample)", size=14.0)
    s.text(496, 262, "Plain += 1 per CPU; summed after join", size=14.0, anchor="middle")

    s.save(ASSETS / "ch11-atomic-vs-percpu.svg")


def draw_rcu_grace_period() -> None:
    s = Sketch(
        680, 288,
        "General RCU timeline: CPU 0 enters a read window and reads old node, writer publishes new node and unlinks old node, later readers see new node, and reclaimer frees old node only after pre-existing readers exit",
        seed=1103,
    )

    s.text(340, 24,
           "GENERAL RCU TIMELINE  (IMMUTABLE PUBLISHED NODES)",
           size=16.5, anchor="middle", letter_spacing=0.04)

    # Time axis left-to-right
    s.text(54, 56, "time", size=14.5, anchor="middle")
    s.rounded_path([(80, 51), (654, 51)], arrow=True)

    # Row 1: Table head pointer before and after writer swap
    s.text(54, 99, "head ptr", size=15.0, anchor="middle")
    s.box(96, 76, 168, 36)
    s.text(180, 99, "points to old node", size=15.0, anchor="middle")

    s.rounded_path([(266, 94), (282, 94)], arrow=True)
    s.box(284, 76, 370, 36)
    s.text(469, 99, "② writer publishes new node & unlinks old node",
           size=15.0, anchor="middle")
    s.burst_ticks(284, 76, 370, 36, sides="l")

    # Row 2: Pre-existing reader on CPU 0 spanning across event 2
    s.text(54, 157, "CPU 0", size=15.0, anchor="middle")
    s.box(96, 134, 360, 36)
    s.text(276, 157, "① enters read window  ...  reads old node  ...  ③ exits",
           size=15.0, anchor="middle")

    # Guide ticks in the gaps marking start (x=275) and end (x=456) of grace period
    s.line(275, 115, 275, 131, width=1.2, dashed=True)
    s.line(275, 173, 275, 230, width=1.2, dashed=True)
    s.line(456, 173, 456, 230, width=1.2, dashed=True)

    # Row 3: Later reader (sees new node) + Reclaimer (waits until after ③)
    s.text(54, 210, "later CPU", size=14.5, anchor="middle")
    s.box(292, 188, 152, 34)
    s.text(368, 210, "sees new node", size=14.5, anchor="middle")

    s.rounded_path([(458, 152), (478, 152), (478, 205), (498, 205)],
                   radius=8.0, arrow=True)
    s.box(500, 186, 154, 38, dashed=True)
    s.text(577, 210, "④ reclaim old node", size=15.0, anchor="middle")

    # Grace period brace from ② unlink (x=275) to ③ pre-existing reader exit (x=456)
    s.curly_brace_h(275, 456, 234,
                    "GRACE PERIOD  (pre-② readers only)", size=14.0)

    s.save(ASSETS / "ch11-rcu-grace-period.svg")


def draw_htab_prealloc_reuse() -> None:
    s = Sketch(
        680, 288,
        "Linux Hash Map node replacement reuse: unlinked old_elem returns to CPU 1's per-CPU spare slot or freelist where a later replacement can reuse the same address for a different key while memory stays mapped",
        seed=1104,
    )

    s.step_badge(34, 24, "1",
                 "REPLACEMENT RETURNS UNLINKED SLOT TO CPU 1 LOCAL CACHE",
                 size=14.5)

    # Bucket head swinging to new_elem
    bx, by, bw, bh = 26, 58, 146, 42
    s.box(bx, by, bw, bh)
    s.divider_v(bx + 114, by, bh, gap=2.5)
    s.text(bx + 57, by + 27, "bucket[k]", size=17.0, anchor="middle")

    nx, ny, nw, nh = 224, 52, 224, 50
    s.box(nx, ny, nw, nh)
    s.text(nx + nw / 2, ny + 32, "new_elem: key=0 · val=99",
           size=16.0, anchor="middle")
    s.burst_ticks(nx, ny, nw, nh, sides="r")

    s.ptr_ring(bx + 130, by + 21,
               [(194, by + 21), (194, ny + 25), (nx - 2, ny + 25)],
               arrow=True, r=4.3)

    # Lower row: in-flight reader R0 pointing to old_elem in CPU 1's local stash
    s.text(99, 138, "in-flight reader", size=14.0, anchor="middle")
    rx, ry, rw, rh = 26, 146, 146, 42
    s.box(rx, ry, rw, rh)
    s.divider_v(rx + 114, ry, rh, gap=2.5)
    s.text(rx + 57, ry + 27, "CPU 0: R0", size=16.5, anchor="middle")

    ox, oy, ow, oh = 224, 138, 224, 56
    s.box(ox, oy, ow, oh)
    s.divider_h(ox, oy + 26, ow, gap=2.8)
    s.text(ox + ow / 2, oy + 19, "CPU 1 extra_elems / free_llist",
           size=13.5, anchor="middle")
    s.text(ox + ow / 2, oy + 46, "old_elem  (stays mapped RAM)",
           size=15.0, anchor="middle")

    s.ptr_ring(rx + 130, ry + 21, [(ox - 2, ry + 21)], arrow=True, r=4.3)

    # Right dashed box: next replacement on CPU 1 can reuse old_elem
    s.hollow_arrow(454, 166, 484, 166, bend=-2.0)
    wx, wy, ww, wh = 488, 134, 172, 64
    s.box(wx, wy, ww, wh, dashed=True)
    s.text(wx + ww / 2, wy + 21, "② Next CPU 1 update", size=14.5, anchor="middle")
    s.text(wx + ww / 2, wy + 40, "can reuse same slot", size=14.5, anchor="middle")
    s.text(wx + ww / 2, wy + 58, "for a different key", size=14.0, anchor="middle")

    s.text(340, 236,
           "Three distinct events:  unlinked from table  !=  reused by allocator  !=  pages freed",
           size=14.0, anchor="middle")
    s.text(340, 262,
           "Delayed page reclamation prevents faults on R0, not key reuse.",
           size=14.5, anchor="middle")

    s.save(ASSETS / "ch11-htab-prealloc-reuse.svg")


if __name__ == "__main__":
    draw_execution_contexts()
    draw_atomic_vs_percpu()
    draw_rcu_grace_period()
    draw_htab_prealloc_reuse()
    print("Generated Chapter 11 diagrams (Figures 11.1 - 11.4)!")
