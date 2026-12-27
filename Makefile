QUARTO ?= $(shell command -v quarto 2>/dev/null || echo "$$HOME/.local/bin/quarto")
PORT   ?= 4242
CHECK  ?= $(HOME)/.gemini/config/skills/crafting-book/scripts/check_book.py

CHAPTER_DIRS := $(sort $(patsubst %/Makefile,%,$(wildcard code/ch*/Makefile)))

.PHONY: help build preview serve open check test-code clean

help:
	@echo "Crafting Book commands:"
	@echo "  make build      - Render the Quarto book into _book/"
	@echo "  make preview    - Start Quarto live-reload preview on port $(PORT) (WSL-friendly)"
	@echo "  make serve      - Serve already-rendered _book/ via Python HTTP server on port $(PORT)"
	@echo "  make open       - Open http://localhost:$(PORT)/ in your browser (Windows browser on WSL)"
	@echo "  make test-code  - Compile and run all companion C programs under code/ch*/"
	@echo "  make check      - Render and run crafting-book integrity checks"
	@echo "  make clean      - Remove generated _book/, .quarto/, and compiled C binaries"

build:
	"$(QUARTO)" render

preview:
	@echo "Preview URL : http://localhost:$(PORT)/"
	@WSL_IP=$$(hostname -I 2>/dev/null | awk '{print $$1}'); \
	if [ -n "$$WSL_IP" ]; then echo "WSL IP URL  : http://$$WSL_IP:$(PORT)/"; fi
	"$(QUARTO)" preview --host 0.0.0.0 --port $(PORT) --no-browser

serve:
	@if [ ! -f _book/index.html ]; then "$(QUARTO)" render; fi
	@echo "Serving _book/ at http://localhost:$(PORT)/ (notes saved to notes/annotations.json)"
	@WSL_IP=$$(hostname -I 2>/dev/null | awk '{print $$1}'); \
	if [ -n "$$WSL_IP" ]; then echo "WSL IP URL       : http://$$WSL_IP:$(PORT)/"; fi
	python3 scripts/serve_book.py --port $(PORT) --book-dir _book --notes-file notes/annotations.json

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

check:
	@if [ -f "$(CHECK)" ]; then \
		python3 "$(CHECK)" .; \
	else \
		"$(QUARTO)" render; \
	fi

test-code:
	@for dir in $(CHAPTER_DIRS); do \
		$(MAKE) --no-print-directory -C "$$dir" run || exit 1; \
	done

clean:
	@for dir in $(CHAPTER_DIRS); do \
		$(MAKE) --no-print-directory -C "$$dir" clean; \
	done
	rm -rf _book .quarto
