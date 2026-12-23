"""Test backend: answers 200, and /reflect answers as the request body asks
(the subset of coreruleset/albedo that the CRS tests use)."""
import base64
import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def answer(self):
        size = self.headers.get("Content-Length", "0")
        body = self.rfile.read(int(size)) if size.isdigit() else b""
        status, headers, out = 200, {}, b""
        if self.path.split("?")[0] == "/reflect":
            try:
                spec = json.loads(body)
                status, headers = spec.get("status", 200), spec.get("headers", {})
                out = base64.b64decode(spec["encodedBody"]) if "encodedBody" in spec else spec.get("body", "").encode()
            except (ValueError, KeyError, AttributeError):
                status = 400
        self.send_response(status)
        if not any(k.lower() == "content-type" for k in headers):
            self.send_header("Content-Type", "text/html")
        for k, v in headers.items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(out)

    def __getattr__(self, name):
        if name.startswith("do_"):
            return self.answer
        raise AttributeError(name)

    def log_message(self, *_):
        pass


if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), Handler).serve_forever()
