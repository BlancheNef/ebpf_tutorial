#!/usr/bin/env python3
"""
scripts/ci_sketch.py
Authentic Crafting Interpreters-style pen-and-ink SVG diagram generator:
  - Pure black fountain-pen ink (#161616) on borderless white paper (#ffffff)
  - Subtle organic cubic-Bezier pen drift (single crisp stroke, weighted bottom box edge)
  - Embedded SIL-OFL 'Patrick Hand' upright hand-printed lettering (@font-face woff2)
  - Signature Nystrom idioms: open pointer rings (o-->), 45-degree diagonal hatching,
    breathing-gap array dividers, horizontal curly braces, circled step badges,
    hollow curved callout arrows, and action burst ticks.
"""
from __future__ import annotations

import base64
import math
import pathlib
import random
from html import escape

INK = "#161616"
FONT_PATH = pathlib.Path(__file__).resolve().parent / "assets" / "PatrickHand-Latin.woff2"


def _load_font_b64() -> str:
    return base64.b64encode(FONT_PATH.read_bytes()).decode("ascii")


def mono_font_face(weight: int) -> str:
    """Standalone SVG images cannot inherit the book's web fonts."""
    fonts = pathlib.Path(__file__).resolve().parents[1] / "theme" / "fonts"
    data = (fonts / f"source-code-pro-latin-{weight}-normal.woff2").read_bytes()
    encoded = base64.b64encode(data).decode("ascii")
    return (f'@font-face {{ font-family: "Source Code Pro"; font-weight: {weight}; '
            f'src: url("data:font/woff2;base64,{encoded}") format("woff2"); }}')


class Sketch:
    def __init__(self, width: int, height: int, aria_label: str, seed: int = 42):
        self.width = width
        self.height = height
        self.aria_label = aria_label
        self.rng = random.Random(seed)
        self.defs: list[str] = []
        self.elements: list[str] = []
        self.mono_weights: set[int] = set()
        self._clip_id = 0

    def _j(self, amp: float = 0.5) -> float:
        return self.rng.uniform(-amp, amp)

    def _pen_line_d(self, x1: float, y1: float, x2: float, y2: float,
                    wobble: float = 0.48) -> str:
        dist = math.hypot(x2 - x1, y2 - y1)
        steps = max(1, int(dist // 65))
        nx = -(y2 - y1) / dist if dist > 1e-6 else 0.0
        ny = (x2 - x1) / dist if dist > 1e-6 else 0.0

        pts = [(x1, y1)]
        for s in range(1, steps):
            t = s / steps
            off = self._j(wobble)
            pts.append((x1 + (x2 - x1) * t + nx * off,
                        y1 + (y2 - y1) * t + ny * off))
        pts.append((x2, y2))

        d = [f"M {pts[0][0]:.2f} {pts[0][1]:.2f}"]
        for (ax, ay), (bx, by) in zip(pts, pts[1:]):
            c1x = ax + (bx - ax) * 0.33 + nx * self._j(wobble * 0.85)
            c1y = ay + (by - ay) * 0.33 + ny * self._j(wobble * 0.85)
            c2x = ax + (bx - ax) * 0.67 + nx * self._j(wobble * 0.85)
            c2y = ay + (by - ay) * 0.67 + ny * self._j(wobble * 0.85)
            d.append(f"C {c1x:.2f} {c1y:.2f}, {c2x:.2f} {c2y:.2f}, {bx:.2f} {by:.2f}")
        return " ".join(d)

    def line(self, x1: float, y1: float, x2: float, y2: float,
             width: float = 1.85, wobble: float = 0.45, dashed: bool = False,
             color: str = INK) -> None:
        d = self._pen_line_d(x1, y1, x2, y2, wobble=wobble)
        dash = ' stroke-dasharray="5.5 4.5"' if dashed else ""
        self.elements.append(
            f'<path d="{d}" fill="none" stroke="{color}" stroke-width="{width:.2f}" '
            f'stroke-linecap="round" stroke-linejoin="round"{dash}/>'
        )

    def box(self, x: float, y: float, w: float, h: float,
            fill: str | None = "#ffffff", dashed: bool = False,
            heavy_bottom: bool = True) -> None:
        if fill:
            self.elements.append(
                f'<rect x="{x:.1f}" y="{y:.1f}" width="{w:.1f}" height="{h:.1f}" fill="{fill}"/>'
            )
        w_std = 1.45 if dashed else 1.85
        w_bot = 1.55 if dashed else (2.85 if heavy_bottom else 1.85)
        # Top, Left, Right, and slightly grounded heavier Bottom edge
        self.line(x, y, x + w, y, width=w_std, wobble=0.45, dashed=dashed)
        self.line(x, y, x, y + h, width=w_std, wobble=0.45, dashed=dashed)
        self.line(x + w, y, x + w, y + h, width=w_std, wobble=0.45, dashed=dashed)
        self.line(x - 0.3, y + h, x + w + 0.3, y + h, width=w_bot, wobble=0.48, dashed=dashed)

    def divider_h(self, x: float, y: float, w: float, gap: float = 3.2) -> None:
        self.line(x + gap, y, x + w - gap, y, width=1.6, wobble=0.38)

    def divider_v(self, x: float, y: float, h: float, gap: float = 2.2) -> None:
        self.line(x, y + gap, x, y + h - gap, width=1.6, wobble=0.38)

    def hatch_rect(self, x: float, y: float, w: float, h: float,
                   spacing: float = 6.0) -> None:
        self._clip_id += 1
        cid = f"hatch_clip_{self._clip_id}"
        self.defs.append(
            f'<clipPath id="{cid}"><rect x="{x + 1.8:.1f}" y="{y + 1.8:.1f}" '
            f'width="{max(0.0, w - 3.6):.1f}" height="{max(0.0, h - 3.6):.1f}"/></clipPath>'
        )
        lines: list[str] = [f'<g clip-path="url(#{cid})">']
        span = w + h
        offset = -h
        while offset <= w + spacing:
            x1 = x + offset
            y1 = y + h
            x2 = x + offset + h
            y2 = y
            d = self._pen_line_d(x1, y1, x2, y2, wobble=0.32)
            lines.append(
                f'<path d="{d}" fill="none" stroke="{INK}" stroke-width="1.35" '
                f'stroke-linecap="round"/>'
            )
            offset += spacing
        lines.append("</g>")
        self.elements.append("\n".join(lines))

    def text(self, x: float, y: float, content: str, size: float = 17.5,
             anchor: str = "start", mono: bool = False, bold: bool = False,
             color: str = INK, letter_spacing: float = 0.02) -> None:
        fam = "'Source Code Pro', monospace" if mono else "'Patrick Hand', sans-serif"
        weight = 700 if bold else 400
        if mono:
            self.mono_weights.add(weight)
        self.elements.append(
            f'<text x="{x:.1f}" y="{y:.1f}" text-anchor="{anchor}" '
            f'style="font-family:{fam};font-size:{size:.1f}px;font-weight:{weight};'
            f'letter-spacing:{letter_spacing:.2f}em;fill:{color};">{escape(content)}</text>'
        )

    def _arrowhead(self, tip_x: float, tip_y: float, from_x: float, from_y: float,
                   length: float = 8.2, half_w: float = 4.0) -> None:
        ang = math.atan2(tip_y - from_y, tip_x - from_x)
        bx = tip_x - length * math.cos(ang)
        by = tip_y - length * math.sin(ang)
        lx = bx + half_w * math.sin(ang)
        ly = by - half_w * math.cos(ang)
        rx = bx - half_w * math.sin(ang)
        ry = by + half_w * math.cos(ang)
        self.elements.append(
            f'<path d="M {tip_x:.2f} {tip_y:.2f} L {lx:.2f} {ly:.2f} '
            f'L {rx:.2f} {ry:.2f} Z" fill="{INK}" stroke="{INK}" '
            f'stroke-width="1.1" stroke-linejoin="round"/>'
        )

    def _hand_circle(self, cx: float, cy: float, r: float,
                     width: float = 2.0, fill: str = "#ffffff") -> None:
        k = 0.5523 * r
        j = lambda: self._j(0.32)
        d = (
            f"M {cx:.2f} {cy - r + j():.2f} "
            f"C {cx + k:.2f} {cy - r + j():.2f}, {cx + r + j():.2f} {cy - k:.2f}, {cx + r + j():.2f} {cy:.2f} "
            f"C {cx + r + j():.2f} {cy + k:.2f}, {cx + k:.2f} {cy + r + j():.2f}, {cx:.2f} {cy + r + j():.2f} "
            f"C {cx - k:.2f} {cy + r + j():.2f}, {cx - r + j():.2f} {cy + k:.2f}, {cx - r + j():.2f} {cy:.2f} "
            f"C {cx - r + j():.2f} {cy - k:.2f}, {cx - k:.2f} {cy - r + j():.2f}, {cx:.2f} {cy - r + j():.2f} Z"
        )
        self.elements.append(
            f'<path d="{d}" fill="{fill}" stroke="{INK}" stroke-width="{width:.2f}" '
            f'stroke-linecap="round"/>'
        )
        # Subtle Nystrom bottom-arc ink weight
        self.elements.append(
            f'<path d="M {cx - r * 0.72:.2f} {cy + r * 0.62:.2f} '
            f'Q {cx:.2f} {cy + r * 1.12:.2f} {cx + r * 0.72:.2f} {cy + r * 0.62:.2f}" '
            f'fill="none" stroke="{INK}" stroke-width="{width + 0.65:.2f}" stroke-linecap="round"/>'
        )

    def rounded_path(self, pts: list[tuple[float, float]], radius: float = 11.0,
                     width: float = 1.85, arrow: bool = True) -> None:
        assert len(pts) >= 2
        if len(pts) == 2:
            (x1, y1), (x2, y2) = pts
            if arrow:
                ang = math.atan2(y2 - y1, x2 - x1)
                sx2, sy2 = x2 - 4.5 * math.cos(ang), y2 - 4.5 * math.sin(ang)
                self.line(x1, y1, sx2, sy2, width=width, wobble=0.4)
                self._arrowhead(x2, y2, x1, y1)
            else:
                self.line(x1, y1, x2, y2, width=width, wobble=0.4)
            return

        # Build rounded polyline with Q bends
        end_x, end_y = pts[-1]
        prev_x, prev_y = pts[-2]
        ang_end = math.atan2(end_y - prev_y, end_x - prev_x)
        stop_x = end_x - (4.5 * math.cos(ang_end) if arrow else 0.0)
        stop_y = end_y - (4.5 * math.sin(ang_end) if arrow else 0.0)
        work = list(pts[:-1]) + [(stop_x, stop_y)]

        segs = [f"M {work[0][0]:.2f} {work[0][1]:.2f}"]
        for i in range(1, len(work) - 1):
            px, py = work[i - 1]
            cx, cy = work[i]
            nx, ny = work[i + 1]
            d1 = math.hypot(cx - px, cy - py)
            d2 = math.hypot(nx - cx, ny - cy)
            r = min(radius, d1 * 0.45, d2 * 0.45)
            in_x = cx - (cx - px) / d1 * r
            in_y = cy - (cy - py) / d1 * r
            out_x = cx + (nx - cx) / d2 * r
            out_y = cy + (ny - cy) / d2 * r
            segs.append(f"L {in_x + self._j(0.25):.2f} {in_y + self._j(0.25):.2f}")
            segs.append(f"Q {cx:.2f} {cy:.2f} {out_x + self._j(0.25):.2f} {out_y + self._j(0.25):.2f}")
        segs.append(f"L {work[-1][0]:.2f} {work[-1][1]:.2f}")
        self.elements.append(
            f'<path d="{" ".join(segs)}" fill="none" stroke="{INK}" '
            f'stroke-width="{width:.2f}" stroke-linecap="round" stroke-linejoin="round"/>'
        )
        if arrow:
            self._arrowhead(end_x, end_y, prev_x, prev_y)

    def ptr_ring(self, cx: float, cy: float, pts: list[tuple[float, float]],
                 arrow: bool = True, r: float = 4.6) -> None:
        """Open Nystrom pointer ring at (cx, cy) launching a rounded path to pts."""
        first_x, first_y = pts[0]
        ang = math.atan2(first_y - cy, first_x - cx)
        rim_x = cx + (r + 0.6) * math.cos(ang)
        rim_y = cy + (r + 0.6) * math.sin(ang)
        self._hand_circle(cx, cy, r=r, width=2.05, fill="#ffffff")
        self.rounded_path([(rim_x, rim_y)] + pts, radius=11.0, width=1.85, arrow=arrow)

    def curly_brace_h(self, x1: float, x2: float, y: float, label: str,
                      size: float = 15.5) -> None:
        xm = (x1 + x2) / 2.0
        h = 9.0
        r = min(10.0, (x2 - x1) * 0.15)
        d = (
            f"M {x1:.2f} {y:.2f} "
            f"Q {x1:.2f} {y + h:.2f} {x1 + r:.2f} {y + h:.2f} "
            f"L {xm - r:.2f} {y + h + self._j(0.3):.2f} "
            f"Q {xm:.2f} {y + h:.2f} {xm:.2f} {y + h + 7.5:.2f} "
            f"Q {xm:.2f} {y + h:.2f} {xm + r:.2f} {y + h + self._j(0.3):.2f} "
            f"L {x2 - r:.2f} {y + h:.2f} "
            f"Q {x2:.2f} {y + h:.2f} {x2:.2f} {y:.2f}"
        )
        self.elements.append(
            f'<path d="{d}" fill="none" stroke="{INK}" stroke-width="1.85" '
            f'stroke-linecap="round" stroke-linejoin="round"/>'
        )
        self.text(xm, y + h + 26.0, label, size=size, anchor="middle", letter_spacing=0.05)

    def step_badge(self, cx: float, cy: float, num: str, label: str,
                   size: float = 16.5) -> None:
        self._hand_circle(cx, cy, r=10.2, width=1.9, fill="#ffffff")
        self.text(cx, cy + 5.5, num, size=15.5, anchor="middle")
        self.text(cx + 16.0, cy + 5.5, label, size=size, anchor="start", letter_spacing=0.04)

    def hollow_arrow(self, x1: float, y1: float, x2: float, y2: float,
                     bend: float = -8.0) -> None:
        """Expressive white-filled, black-outlined curved comic arrow like ci_grow.png."""
        dx, dy = x2 - x1, y2 - y1
        dist = math.hypot(dx, dy)
        if dist < 1e-3:
            return
        ux, uy = dx / dist, dy / dist
        nx, ny = -uy, ux  # perpendicular

        head_len = min(11.5, dist * 0.42)
        bx = x2 - ux * head_len
        by = y2 - uy * head_len
        mx = (x1 + bx) * 0.5 + nx * bend
        my = (y1 + by) * 0.5 + ny * bend

        t0 = 1.9  # tail half-width
        t1 = 3.1  # neck half-width
        hw = 7.0  # head wing half-width

        p_tail_l = (x1 + nx * t0, y1 + ny * t0)
        p_tail_r = (x1 - nx * t0, y1 - ny * t0)
        c_mid_l = (mx + nx * ((t0 + t1) * 0.55), my + ny * ((t0 + t1) * 0.55))
        c_mid_r = (mx - nx * ((t0 + t1) * 0.55), my - ny * ((t0 + t1) * 0.55))
        p_neck_l = (bx + nx * t1, by + ny * t1)
        p_neck_r = (bx - nx * t1, by - ny * t1)
        p_wing_l = (bx + nx * hw, by + ny * hw)
        p_wing_r = (bx - nx * hw, by - ny * hw)

        d = (
            f"M {p_tail_l[0]:.2f} {p_tail_l[1]:.2f} "
            f"Q {c_mid_l[0]:.2f} {c_mid_l[1]:.2f} {p_neck_l[0]:.2f} {p_neck_l[1]:.2f} "
            f"L {p_wing_l[0]:.2f} {p_wing_l[1]:.2f} "
            f"L {x2:.2f} {y2:.2f} "
            f"L {p_wing_r[0]:.2f} {p_wing_r[1]:.2f} "
            f"L {p_neck_r[0]:.2f} {p_neck_r[1]:.2f} "
            f"Q {c_mid_r[0]:.2f} {c_mid_r[1]:.2f} {p_tail_r[0]:.2f} {p_tail_r[1]:.2f} Z"
        )
        self.elements.append(
            f'<path d="{d}" fill="#ffffff" stroke="{INK}" stroke-width="1.75" '
            f'stroke-linejoin="round" stroke-linecap="round"/>'
        )

    def burst_ticks(self, x: float, y: float, w: float, h: float,
                    sides: str = "lr") -> None:
        cy = y + h * 0.5
        if "l" in sides:
            for dy, dx in [(-9, -6), (0, -7), (9, -6)]:
                self.line(x - 4, cy + dy * 0.65, x - 4 + dx, cy + dy, width=1.4, wobble=0.15)
        if "r" in sides:
            for dy, dx in [(-9, 6), (0, 7), (9, 6)]:
                self.line(x + w + 4, cy + dy * 0.65, x + w + 4 + dx, cy + dy, width=1.4, wobble=0.15)

    def save(self, path: str | pathlib.Path) -> None:
        font_b64 = _load_font_b64()
        mono_faces = "".join("\n      " + mono_font_face(w) for w in sorted(self.mono_weights))
        defs_str = "\n    ".join(self.defs)
        body_str = "\n  ".join(self.elements)
        svg = f'''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {self.width} {self.height}" width="{self.width}" height="{self.height}" role="img" aria-label="{escape(self.aria_label)}">
  <defs>
    <style>
      @font-face {{
        font-family: 'Patrick Hand';
        src: url("data:font/woff2;base64,{font_b64}") format("woff2");
        font-weight: 400;
        font-style: normal;
      }}{mono_faces}
    </style>
    {defs_str}
  </defs>
  <rect x="0" y="0" width="{self.width}" height="{self.height}" fill="#ffffff"/>
  {body_str}
</svg>
'''
        pathlib.Path(path).write_text(svg, encoding="utf-8")
