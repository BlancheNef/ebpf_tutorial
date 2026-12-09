#!/usr/bin/env python3
"""Local static book server with file-backed annotation persistence (notes/annotations.json).

Serves `_book/` on 0.0.0.0:<port> (WSL2-friendly) and exposes:
  GET  /__api/annotations  -> returns JSON stored in notes/annotations.json
  POST /__api/annotations  -> atomically persists JSON to notes/annotations.json
"""

import argparse
import functools
import json
import os
import sys
from http import HTTPStatus
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


class BookRequestHandler(SimpleHTTPRequestHandler):
    def __init__(self, *args, directory=None, notes_file: Path | None = None, **kwargs):
        self.notes_file = notes_file
        super().__init__(*args, directory=directory, **kwargs)

    def _send_json(self, status: int, payload: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self) -> None:
        if self.path.split("?", 1)[0] == "/__api/annotations":
            if self.notes_file and self.notes_file.exists():
                data = self.notes_file.read_bytes()
            else:
                data = b'{"version":1,"annotations":[]}\n'
            self._send_json(HTTPStatus.OK, data)
            return
        super().do_GET()

    def do_POST(self) -> None:
        if self.path.split("?", 1)[0] != "/__api/annotations":
            self.send_error(HTTPStatus.NOT_FOUND)
            return

        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self.send_error(HTTPStatus.BAD_REQUEST, "Invalid Content-Length")
            return

        if length > 20 * 1024 * 1024:
            self.send_error(HTTPStatus.REQUEST_ENTITY_TOO_LARGE)
            return

        raw = self.rfile.read(length)
        try:
            parsed = json.loads(raw.decode("utf-8"))
            if not isinstance(parsed, dict) or not isinstance(parsed.get("annotations"), list):
                raise ValueError("Expected object with 'annotations' list")
        except Exception as exc:
            err = json.dumps({"error": str(exc)}).encode("utf-8")
            self._send_json(HTTPStatus.BAD_REQUEST, err)
            return

        assert self.notes_file is not None
        self.notes_file.parent.mkdir(parents=True, exist_ok=True)
        pretty = (json.dumps(parsed, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
        tmp_path = self.notes_file.with_suffix(".json.tmp")
        tmp_path.write_bytes(pretty)
        os.replace(tmp_path, self.notes_file)

        self._send_json(HTTPStatus.OK, b'{"ok":true}\n')

    def log_message(self, fmt: str, *args) -> None:
        # Keep terminal output concise
        sys.stderr.write("[book] %s - %s\n" % (self.address_string(), fmt % args))


def main() -> int:
    parser = argparse.ArgumentParser(description="Serve Quarto _book/ with local annotation storage.")
    parser.add_argument("--port", type=int, default=4242)
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--book-dir", default="_book")
    parser.add_argument("--notes-file", default="notes/annotations.json")
    args = parser.parse_args()

    book_dir = Path(args.book_dir).resolve()
    notes_file = Path(args.notes_file).resolve()

    if not book_dir.exists():
        print(f"ERROR: Book directory not found: {book_dir}. Run `make build` first.", file=sys.stderr)
        return 1

    handler = functools.partial(BookRequestHandler, directory=str(book_dir), notes_file=notes_file)
    server = ThreadingHTTPServer((args.host, args.port), handler)
    print(f"Serving {book_dir} on http://localhost:{args.port}/ (notes -> {notes_file})", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
