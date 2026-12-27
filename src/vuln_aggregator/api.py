from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote, urlparse

from .db import Database
from .matching import build_resolved_view, find_vulnerabilities


def create_handler(db: Database):
    class ApiHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            parsed = urlparse(self.path)
            parts = [unquote(item) for item in parsed.path.split("/") if item]
            try:
                if parts == ["health"]:
                    self._send(200, {"status": "ok"})
                    return
                if len(parts) == 2 and parts[0] == "vulnerabilities":
                    matches = find_vulnerabilities(db, parts[1])
                    ids = dict.fromkeys(row["vulnerability_id"] for row in matches)
                    views = [build_resolved_view(db, vulnerability_id, persist=False) for vulnerability_id in ids]
                    self._send(200, views)
                    return
                if len(parts) == 4 and parts[0] == "records" and parts[3] == "revisions":
                    rows = [dict(row) for row in db.revisions(parts[1], parts[2])]
                    self._send(200, rows)
                    return
                self._send(404, {"error": "not found"})
            except Exception as exc:
                self._send(500, {"error": str(exc)})

        def log_message(self, format: str, *args: object) -> None:
            return

        def _send(self, status: int, payload: object) -> None:
            body = json.dumps(payload, ensure_ascii=False, default=str).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    return ApiHandler


def serve(db: Database, host: str = "127.0.0.1", port: int = 8000) -> None:
    db.initialize()
    server = ThreadingHTTPServer((host, port), create_handler(db))
    print(f"serving on http://{host}:{port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()

