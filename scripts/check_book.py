#!/usr/bin/env python3
"""Check the rendered Quarto book and its sources from the repository root."""

import re
import sys
from pathlib import Path

REQUIRED_ASSETS = (
    "theme/favicon.svg",
    "theme/fonts/LinLibertine_R.otf",
    "theme/fonts/LinLibertine_RI.otf",
    "theme/fonts/LinLibertine_RB.otf",
    "theme/fonts/LinBiolinum_R.otf",
    "theme/fonts/LinBiolinum_RB.otf",
    "theme/fonts/crimson-text-latin-400-normal.woff2",
    "theme/fonts/crimson-text-latin-400-italic.woff2",
    "theme/fonts/crimson-text-latin-700-normal.woff2",
    "theme/fonts/source-sans-pro-latin-400-normal.woff2",
    "theme/fonts/source-sans-pro-latin-400-italic.woff2",
    "theme/fonts/source-sans-pro-latin-600-normal.woff2",
    "theme/fonts/source-code-pro-latin-400-normal.woff2",
    "theme/fonts/source-code-pro-latin-500-normal.woff2",
    "theme/fonts/source-code-pro-latin-700-normal.woff2",
)

SNIPPET_MARKERS = (
    "//> snippet:", "//< snippet:",
    "#> snippet:", "#< snippet:",
    "--> snippet:", "--< snippet:",
)


def main() -> int:
    book = Path("_book")
    errors = []
    snippets = 0
    asides = 0

    if not (book / "index.html").exists():
        errors.append("_book/index.html missing after render")

    missing = [path for path in REQUIRED_ASSETS if not (book / path).exists()]
    if missing:
        errors.append(f"Missing bundled assets in _book/: {missing}")

    for html_path in sorted(book.rglob("*.html")):
        rel = html_path.relative_to(book)
        html = html_path.read_text(encoding="utf-8", errors="ignore")

        for marker in SNIPPET_MARKERS:
            if marker in html:
                errors.append(f"{rel}: leaked snippet anchor `{marker}`")

        if re.search(r'class="[^"]*(?:design-note|challenges-box)[^"]*page-columns', html):
            errors.append(
                f"{rel}: end-box promoted to .page-columns (use .inline-aside inside .design-note)"
            )

        for src in re.findall(r'<img[^>]+src="([^"]+)"', html):
            if src.startswith(("http://", "https://", "data:")):
                continue
            if not (html_path.parent / src).resolve().exists():
                errors.append(f"{rel}: broken local image/SVG src `{src}`")

        snippets += html.count("crafting-snippet-caption")
        asides += html.count("margin-aside")

    for qmd in sorted(Path(".").rglob("*.qmd")):
        if "_book" in qmd.parts:
            continue
        for lineno, line in enumerate(qmd.read_text(encoding="utf-8").splitlines(), 1):
            if line.startswith("\u3000\u3000"):
                errors.append(f"{qmd}:{lineno}: literal full-width indent \\u3000\\u3000 found")

    if errors:
        print("FAIL: Integrity checks found issues:", file=sys.stderr)
        for error in errors:
            print(f"  - {error}", file=sys.stderr)
        return 1

    print(
        f"PASS: Book rendered cleanly ({snippets} source-synced snippets, "
        f"{asides} margin asides, 0 errors)."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
