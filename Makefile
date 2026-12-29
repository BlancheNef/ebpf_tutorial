QUARTO ?= $(shell command -v quarto 2>/dev/null || echo "$$HOME/.local/bin/quarto")
PORT   ?= 4242

CHAPTER_DIRS := $(sort $(patsubst %/Makefile,%,$(wildcard code/ch*/Makefile)))

.PHONY: help build preview serve open check check-html test-code clean

define CHECK_BOOK_PY
import re
import sys
from pathlib import Path

book = Path("_book")
errors = []

if not (book / "index.html").exists():
    errors.append("_book/index.html missing after render")

required_assets = [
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
]
missing = [p for p in required_assets if not (book / p).exists()]
if missing:
    errors.append(f"Missing bundled assets in _book/: {missing}")

markers = (
    "//> snippet:", "//< snippet:",
    "#> snippet:",  "#< snippet:",
    "--> snippet:", "--< snippet:",
)
snippets = 0
asides = 0

for html_path in sorted(book.rglob("*.html")):
    rel = html_path.relative_to(book)
    txt = html_path.read_text(encoding="utf-8", errors="ignore")

    for mk in markers:
        if mk in txt:
            errors.append(f"{rel}: leaked snippet anchor `{mk}`")

    if re.search(r'class="[^"]*(?:design-note|challenges-box)[^"]*page-columns', txt):
        errors.append(f"{rel}: end-box promoted to .page-columns (use .inline-aside inside .design-note)")

    for m in re.finditer(r'<img[^>]+src="([^"]+)"', txt):
        src = m.group(1)
        if src.startswith(("http://", "https://", "data:")):
            continue
        if not (html_path.parent / src).resolve().exists():
            errors.append(f"{rel}: broken local image/SVG src `{src}`")

    snippets += txt.count("crafting-snippet-caption")
    asides += txt.count("margin-aside")

for qmd in sorted(Path(".").rglob("*.qmd")):
    if "_book" in qmd.parts:
        continue
    for lineno, line in enumerate(qmd.read_text(encoding="utf-8").splitlines(), 1):
        if line.startswith("\u3000\u3000"):
            errors.append(f"{qmd}:{lineno}: literal full-width indent \\u3000\\u3000 found")

if errors:
    print("FAIL: Integrity checks found issues:", file=sys.stderr)
    for err in errors:
        print("  - " + err, file=sys.stderr)
    sys.exit(1)

print(f"PASS: Book rendered cleanly ({snippets} source-synced snippets, {asides} margin asides, 0 errors).")
endef
export CHECK_BOOK_PY

help:
	@echo "Crafting Book commands:"
	@echo "  make build      - Render the Quarto book into _book/"
	@echo "  make preview    - Start Quarto live-reload preview on port $(PORT) (WSL-friendly)"
	@echo "  make serve      - Serve already-rendered _book/ via Python HTTP server on port $(PORT)"
	@echo "  make open       - Open http://localhost:$(PORT)/ in your browser (Windows browser on WSL)"
	@echo "  make test-code  - Compile and run all companion C programs under code/ch*/"
	@echo "  make check      - Render and run book integrity checks"
	@echo "  make clean      - Remove generated _book/, .quarto/, and compiled C binaries"

build:
	"$(QUARTO)" render

preview:
	@echo "Preview URL : http://localhost:$(PORT)/"
	@WSL_IP=$$(hostname -I 2>/dev/null | awk '{print $$1}'); \
	if [ -n "$$WSL_IP" ]; then echo "WSL IP URL  : http://$$WSL_IP:$(PORT)/"; fi
	"$(QUARTO)" preview --host 0.0.0.0 --port $(PORT) --no-browser

serve:
	@if [ ! -f _book/index.html ] || [ _quarto.yml -nt _book/index.html ]; then "$(QUARTO)" render; fi
	@echo "Serving _book/ at http://localhost:$(PORT)/"
	@WSL_IP=$$(hostname -I 2>/dev/null | awk '{print $$1}'); \
	if [ -n "$$WSL_IP" ]; then echo "WSL IP URL       : http://$$WSL_IP:$(PORT)/"; fi
	python3 -m http.server $(PORT) --bind 0.0.0.0 --directory _book

open:
	@if command -v cmd.exe >/dev/null 2>&1; then \
		cmd.exe /c start http://localhost:$(PORT)/ >/dev/null 2>&1; \
	elif command -v xdg-open >/dev/null 2>&1; then \
		xdg-open http://localhost:$(PORT)/ >/dev/null 2>&1 & \
	elif command -v open >/dev/null 2>&1; then \
		open http://localhost:$(PORT)/; \
	else \
		echo "Open http://localhost:$(PORT)/ in your browser."; \
	fi

check: build check-html

check-html:
	@python3 -c "$$CHECK_BOOK_PY"

test-code:
	@for dir in $(CHAPTER_DIRS); do \
		$(MAKE) --no-print-directory -C "$$dir" run || exit 1; \
	done

clean:
	@for dir in $(CHAPTER_DIRS); do \
		$(MAKE) --no-print-directory -C "$$dir" clean; \
	done
	rm -rf _book .quarto
