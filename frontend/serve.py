"""Static frontend server (port 8000) with /api/* reverse proxy to Flask backend (127.0.0.1:5000)."""

import http.client
import os
import sys
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

FRONTEND_DIR = Path(__file__).resolve().parent
BACKEND_HOST = os.environ.get("NIDS_BACKEND_HOST", "127.0.0.1")
BACKEND_PORT = int(os.environ.get("NIDS_BACKEND_PORT", "5000"))
PORT = int(os.environ.get("FRONTEND_PORT", "8000"))


class ProxyHandler(SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(FRONTEND_DIR), **kwargs)

    def end_headers(self):
        self.send_header("Cache-Control", "no-store")
        super().end_headers()

    def _proxy_api(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length > 0 else None
        headers = {
            k: v
            for k, v in self.headers.items()
            if k.lower() not in ("host", "connection", "content-length")
        }
        headers["X-Forwarded-For"] = self.client_address[0]

        conn = http.client.HTTPConnection(BACKEND_HOST, BACKEND_PORT, timeout=60)
        try:
            conn.request(self.command, self.path, body=body, headers=headers)
            resp = conn.getresponse()
            self.send_response(resp.status, resp.reason)
            for k, v in resp.getheaders():
                if k.lower() in ("transfer-encoding", "connection"):
                    continue
                self.send_header(k, v)
            super().end_headers()

            ctype = (resp.getheader("Content-Type") or "").lower()
            if "text/event-stream" in ctype:
                while True:
                    chunk = resp.read1(1024)
                    if not chunk:
                        break
                    self.wfile.write(chunk)
                    self.wfile.flush()
            else:
                while True:
                    chunk = resp.read(65536)
                    if not chunk:
                        break
                    self.wfile.write(chunk)
        except Exception as exc:
            msg = f'{{"error":"Backend unreachable: {exc}"}}'.encode("utf-8")
            self.send_response(502)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(msg)))
            super().end_headers()
            self.wfile.write(msg)
        finally:
            conn.close()

    def do_GET(self):
        if self.path.startswith("/api/"):
            return self._proxy_api()
        return super().do_GET()

    def do_POST(self):
        if self.path.startswith("/api/"):
            return self._proxy_api()
        self.send_error(405)

    def do_PUT(self):
        if self.path.startswith("/api/"):
            return self._proxy_api()
        self.send_error(405)

    def do_PATCH(self):
        if self.path.startswith("/api/"):
            return self._proxy_api()
        self.send_error(405)

    def do_DELETE(self):
        if self.path.startswith("/api/"):
            return self._proxy_api()
        self.send_error(405)

    def do_OPTIONS(self):
        if self.path.startswith("/api/"):
            return self._proxy_api()
        self.send_error(405)


if __name__ == "__main__":
    os.chdir(FRONTEND_DIR)
    server = ThreadingHTTPServer(("0.0.0.0", PORT), ProxyHandler)
    print(f"Serving frontend + /api proxy on http://0.0.0.0:{PORT} -> http://{BACKEND_HOST}:{BACKEND_PORT}")
    sys.stdout.flush()
    server.serve_forever()
