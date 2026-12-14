"""Small internal adapter for the same scrubber used by Lambda."""

import json
from http.server import BaseHTTPRequestHandler, HTTPServer

from release import handler


class Scrubber(BaseHTTPRequestHandler):
    def setup(self):
        super().setup()
        self.connection.settimeout(3)

    def log_message(self, *args):
        # Never copy user-controlled paths or payloads into the access log.
        pass

    def respond(self, status, data):
        body = json.dumps(data, separators=(",", ":")).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/ready":
            self.respond(200, {"ready": True})
        else:
            self.respond(404, {})

    def do_POST(self):
        if self.path != "/scrub":
            return self.respond(404, {})
        if self.headers.get_content_type() != "application/json":
            return self.respond(415, {})
        size = self.headers.get("Content-Length", "")
        if (
            self.headers.get("Transfer-Encoding")
            or len(self.headers.get_all("Content-Length", [])) != 1
            or not size.isascii()
            or not size.isdecimal()
            or len(size) > 4
            or not 0 < int(size) <= 4096
        ):
            return self.respond(413, {})
        try:
            event = json.loads(self.rfile.read(int(size)))
            if type(event) is not dict:
                raise ValueError
        except (ValueError, RecursionError):
            return self.respond(400, {})
        self.respond(200, handler(event, None))


if __name__ == "__main__":
    HTTPServer(("0.0.0.0", 8080), Scrubber).serve_forever()
