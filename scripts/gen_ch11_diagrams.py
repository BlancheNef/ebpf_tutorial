#!/usr/bin/env python3
"""
scripts/gen_ch11_diagrams.py
Generate Chapter 11's four Crafting Interpreters-style pen-and-ink SVG diagrams:
  1. book/assets/ch11-execution-contexts.svg   (Borrowed interrupt context & non-sleeping invariants)
  2. book/assets/ch11-atomic-vs-percpu.svg     (Contended BPF_ATOMIC vs per-logical-CPU lanes)
  3. book/assets/ch11-rcu-grace-period.svg     (Dynamic BPF_F_NO_PREALLOC RCU teaching model)
  4. book/assets/ch11-htab-prealloc-reuse.svg  (Default pre-allocated extra_elems slot reuse in hashtab.c)
"""
from pathlib import Path
from ci_sketch import Sketch

ASSETS = Path(__file__).resolve().parent.parent / "book" / "assets"


def draw_execution_contexts() -> None:
    s = Sketch(
        680, 260,
        "CPU 0 timeline showing Task A interrupted mid-flight by an XDP run inside a non-sleeping, non-migrating RCU read window, explaining why sleeping on Task A's mutex would deadlock",
        seed=1101,
    )

    s.text(340, 24, "CPU 0 TIMELINE:  BORROWED INTERRUPT / SOFTIRQ CONTEXT", size=17.0,
           anchor="middle", letter_spacing=0.04)

    # Left: Process context Task A running on CPU 0
    s.box(24, 68, 150, 54)
    s.text(99, 90, "Task A", size=17.0, anchor="middle")
    s.text(99, 111, "(holds mutex M)", size=14.5, anchor="middle")

    # Hardware / softirq interrupt arrow
    s.text(194, 80, "IRQ!", size=15.0, anchor="middle")
    s.rounded_path([(176, 95), (212, 95)], arrow=True)

    # Center: Classic eBPF execution invariants
    ex, ey, ew, eh = 214, 58, 262, 72
    s.box(ex, ey, ew, eh)
    s.divider_h(ex, ey + 28, ew, gap=3.0)
    s.text(ex + ew / 2, ey + 20, "non-sleeping  ·  non-migrating  (RCU)", size=14.5,
           anchor="middle")
    s.text(ex + ew / 2, ey + 55, "XDP Bytecode  (slot 0 .. exit)", size=17.0,
           anchor="middle")
    s.burst_ticks(ex, ey + 28, ew, eh - 28, sides="lr")

    # Return to interrupted Task A
    s.text(494, 80, "exit", size=14.5, anchor="middle")
    s.rounded_path([(478, 95), (510, 95)], arrow=True)

    s.box(512, 68, 144, 54)
    s.text(584, 90, "Task A", size=17.0, anchor="middle")
    s.text(584, 111, "resumes & unlocks", size=14.5, anchor="middle")

    # Curly brace directly beneath the eBPF run window
    s.curly_brace_h(ex, ex + ew, ey + eh + 7,
                    "PINNED ON LOGICAL CPU 0  ·  CANNOT SLEEP!", size=14.5)

    # Bottom dashed deadlock explanation box
    s.box(108, 192, 464, 52, dashed=True)
    s.text(340, 213, "Why no sleeping mutex?  If XDP slept waiting for mutex M,",
           size=15.0, anchor="middle")
    s.text(340, 233, "paused Task A could never resume on CPU 0 to release M!",
           size=15.0, anchor="middle")

    s.save(ASSETS / "ch11-execution-contexts.svg")


def draw_atomic_vs_percpu() -> None:
    s = Sketch(
        680, 282,
        "Comparison of contended BPF_ATOMIC counter on a shared Array Map versus separate per-logical-CPU lanes in BPF_MAP_TYPE_PERCPU_ARRAY summed after workers finish",
        seed=1102,
    )

    # --- LEFT SIDE: SHARED CACHE LINE + BPF_ATOMIC ---
    s.text(160, 26, "SHARED ARRAY + BPF_ATOMIC", size=17.0, anchor="middle",
           letter_spacing=0.04)

    cpu_ys = [58, 106, 154]
    cpu_labels = ["CPU 0", "CPU 1", "CPU 2..7"]
    for y, lab in zip(cpu_ys, cpu_labels):
        s.box(24, y, 82, 34)
        s.text(65, y + 23, lab, size=15.5, anchor="middle")

    sx, sy, sw, sh = 154, 94, 138, 62
    s.box(sx, sy, sw, sh)
    s.divider_h(sx, sy + 28, sw, gap=2.8)
    s.text(sx + sw / 2, sy + 20, "lock += 1  (0xdb)", size=15.0, anchor="middle")
    s.text(sx + sw / 2, sy + 49, "count = 2.0M", size=16.5, anchor="middle")
    s.burst_ticks(sx, sy, sw, sh, sides="r")

    s.rounded_path([(108, 75), (132, 75), (132, 110), (152, 110)], radius=8.0, arrow=True)
    s.rounded_path([(108, 123), (152, 123)], arrow=True)
    s.rounded_path([(108, 171), (132, 171), (132, 138), (152, 138)], radius=8.0, arrow=True)

    s.curly_brace_h(24, 292, 200, "1 CONTENDED COUNTER  (~122 ns sample)", size=14.0)
    s.text(160, 264, "CPUs serialize on exclusive cache line", size=14.5, anchor="middle")

    # Center dashed divider
    s.line(314, 18, 314, 268, width=1.3, dashed=True)

    # --- RIGHT SIDE: PER-CPU LANES ---
    s.text(496, 26, "BPF_MAP_TYPE_PERCPU_ARRAY", size=17.0, anchor="middle",
           letter_spacing=0.04)

    lane_labels = ["lane[0]: 250k", "lane[1]: 250k", "lane[2..7]: 1.5M"]
    for y, clab, llab in zip(cpu_ys, cpu_labels, lane_labels):
        s.box(334, y, 80, 34)
        s.text(374, y + 23, clab, size=15.5, anchor="middle")
        s.rounded_path([(416, y + 17), (442, y + 17)], arrow=True)
        s.box(444, y, 122, 34)
        s.text(505, y + 23, llab, size=15.0, anchor="middle")

    s.hollow_arrow(572, 123, 594, 123, bend=-2.0)
    ux, uy, uw, uh = 598, 95, 62, 56
    s.box(ux, uy, uw, uh)
    s.divider_h(ux, uy + 26, uw, gap=2.5)
    s.text(ux + uw / 2, uy + 19, "SUM", size=14.5, anchor="middle")
    s.text(ux + uw / 2, uy + 45, "2.0M", size=16.5, anchor="middle")

    s.curly_brace_h(334, 660, 200, "PER-CPU LANES  (~6 ns sample, 8-30x faster)", size=14.0)
    s.text(496, 264, "No cross-CPU lock; summed after join", size=14.5, anchor="middle")

    s.save(ASSETS / "ch11-atomic-vs-percpu.svg")


def draw_rcu_grace_period() -> None:
    s = Sketch(
        680, 294,
        "Dynamic BPF_F_NO_PREALLOC RCU model: CPU 0 holds R0 to l_old inside rcu_read_lock, CPU 1 publishes freshly allocated l_new, and l_old is freed after pre-existing RCU read sections exit",
        seed=1103,
    )

    s.step_badge(192, 24, "2", "PUBLISH NEW NODE  (BPF_F_NO_PREALLOC)", size=15.5)

    bx, by, bw, bh = 26, 76, 146, 42
    s.box(bx, by, bw, bh)
    s.divider_v(bx + 114, by, bh, gap=2.5)
    s.text(bx + 57, by + 27, "bucket[k]", size=17.0, anchor="middle")

    nx, ny, nw, nh = 236, 54, 214, 44
    s.box(nx, ny, nw, nh)
    s.text(nx + nw / 2, ny + 28, "l_new: key=0 · val=99", size=16.0, anchor="middle")
    s.burst_ticks(nx, ny, nw, nh, sides="r")

    s.ptr_ring(bx + 130, by + 21,
               [(198, by + 21), (198, ny + 22), (nx - 2, ny + 22)],
               arrow=True, r=4.3)

    s.step_badge(36, 148, "1", "PRE-EXISTING READER  (CPU 0)", size=14.5)
    s.step_badge(470, 148, "3", "AFTER GRACE PERIOD", size=14.5)

    rx, ry, rw, rh = 26, 178, 146, 42
    s.box(rx, ry, rw, rh)
    s.divider_v(rx + 114, ry, rh, gap=2.5)
    s.text(rx + 57, ry + 27, "CPU 0: R0", size=16.5, anchor="middle")

    ox, oy, ow, oh = 236, 177, 214, 44
    s.box(ox, oy, ow, oh)
    s.text(ox + ow / 2, oy + 28, "l_old: key=0 · val=42", size=16.0, anchor="middle")

    s.ptr_ring(rx + 130, ry + 21, [(ox - 2, ry + 21)], arrow=True, r=4.3)

    s.hollow_arrow(456, 199, 496, 199, bend=-2.5)

    fx, fy, fw, fh = 500, 171, 160, 56
    s.box(fx, fy, fw, fh, dashed=True)
    s.text(fx + fw / 2, fy + 23, "prior readers exited", size=14.5, anchor="middle")
    s.text(fx + fw / 2, fy + 45, "bpf_mem_cache_free", size=14.5, anchor="middle")

    s.text(ox + ow / 2, 243, "(unlinked from bucket; freed after prior readers exit)",
           size=14.0, anchor="middle")
    s.text(340, 278,
           "Teaching & NO_PREALLOC model: grace period waits only for pre-existing readers",
           size=14.5, anchor="middle")

    s.save(ASSETS / "ch11-rcu-grace-period.svg")


def draw_htab_prealloc_reuse() -> None:
    s = Sketch(
        680, 290,
        "Default pre-allocated Hash Map replacement (map_flags = 0): alloc_htab_elem swaps CPU 1's spare extra_elems slot into bucket[k] and stashes l_old in extra_elems, keeping memory mapped while allowing immediate slot reuse",
        seed=1104,
    )

    s.step_badge(36, 24, "1", "DEFAULT PRE-ALLOCATED SWAP:  alloc_htab_elem()  (flags = 0)",
                 size=15.0)

    # Bucket head swinging to CPU 1's spare node
    bx, by, bw, bh = 26, 62, 146, 42
    s.box(bx, by, bw, bh)
    s.divider_v(bx + 114, by, bh, gap=2.5)
    s.text(bx + 57, by + 27, "bucket[k]", size=17.0, anchor="middle")

    nx, ny, nw, nh = 228, 52, 222, 54
    s.box(nx, ny, nw, nh)
    s.divider_h(nx, ny + 25, nw, gap=2.8)
    s.text(nx + nw / 2, ny + 18, "spare from extra_elems[CPU1]", size=14.0, anchor="middle")
    s.text(nx + nw / 2, ny + 45, "l_new: key=0 · val=99", size=16.0, anchor="middle")
    s.burst_ticks(nx, ny, nw, nh, sides="r")

    s.ptr_ring(bx + 130, by + 21,
               [(196, by + 21), (196, ny + 27), (nx - 2, ny + 27)],
               arrow=True, r=4.3)

    # Lower row: CPU 0 R0 pointing to l_old now stashed in extra_elems[CPU 1]
    s.text(99, 144, "in-flight reader", size=14.0, anchor="middle")
    rx, ry, rw, rh = 26, 152, 146, 42
    s.box(rx, ry, rw, rh)
    s.divider_v(rx + 114, ry, rh, gap=2.5)
    s.text(rx + 57, ry + 27, "CPU 0: R0", size=16.5, anchor="middle")

    ox, oy, ow, oh = 228, 144, 222, 56
    s.box(ox, oy, ow, oh)
    s.divider_h(ox, oy + 26, ow, gap=2.8)
    s.text(ox + ow / 2, oy + 19, "stashed in extra_elems[CPU1]", size=14.0, anchor="middle")
    s.text(ox + ow / 2, oy + 46, "l_old  (still mapped pool RAM)", size=15.5, anchor="middle")

    s.ptr_ring(rx + 130, ry + 21, [(ox - 2, ry + 21)], arrow=True, r=4.3)

    # Right dashed warning: next update on CPU 1 can reuse l_old without grace period!
    s.hollow_arrow(456, 172, 486, 172, bend=-2.0)
    wx, wy, ww, wh = 490, 140, 170, 64
    s.box(wx, wy, ww, wh, dashed=True)
    s.text(wx + ww / 2, wy + 21, "Next CPU 1 update", size=14.5, anchor="middle")
    s.text(wx + ww / 2, wy + 40, "can reuse & overwrite", size=14.5, anchor="middle")
    s.text(wx + ww / 2, wy + 58, "(no grace-period wait!)", size=14.0, anchor="middle")

    s.text(340, 240,
           "Memory validity: YES (pre-allocated pool stays mapped -> R0 never faults)",
           size=14.5, anchor="middle")
    s.text(340, 266,
           "Frozen snapshot: NO (use BPF_ATOMIC or bpf_spin_lock for value consistency)",
           size=14.5, anchor="middle")

    s.save(ASSETS / "ch11-htab-prealloc-reuse.svg")


if __name__ == "__main__":
    draw_execution_contexts()
    draw_atomic_vs_percpu()
    draw_rcu_grace_period()
    draw_htab_prealloc_reuse()
    print("Generated Chapter 11 diagrams (Figures 11.1 - 11.4)!")
