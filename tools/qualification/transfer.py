"""Bounded one-shot HTTP transfers for the isolated, loopback ADB path."""

import argparse
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
import time


def port(value):
    candidate = int(value)
    if not 1024 <= candidate <= 65535:
        raise argparse.ArgumentTypeError("Expected a port between 1024 and 65535.")
    return candidate


def minutes(value):
    candidate = int(value)
    if not 1 <= candidate <= 30:
        raise argparse.ArgumentTypeError("Expected a duration between 1 and 30 minutes.")
    return candidate


class TransferHandler(BaseHTTPRequestHandler):
    def setup(self):
        self.request.settimeout(8)
        super().setup()

    def log_message(self, *args):
        # Request paths and upload content must never go to the console.
        pass

    def do_GET(self):
        self._transfer()

    def do_POST(self):
        self._transfer()

    def _transfer(self):
        callback = self.server.handlers.get((self.command, self.path))
        if callback is None:
            self.server.rejected += 1
            self.send_error(404)
            return
        try:
            result = callback(self)
        except (ValueError, OSError):
            self.server.rejected += 1
            self.send_error(400)
            return
        self.send_response(200)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(result)))
        self.send_header("Content-Type", "application/octet-stream")
        self.end_headers()
        self.wfile.write(result)
        self.wfile.flush()
        del self.server.handlers[self.command, self.path]

    def bounded_body(self, limit):
        lengths = self.headers.get_all("Content-Length")
        if (self.headers.get("Transfer-Encoding") or not lengths or len(lengths) != 1
                or not lengths[0].isascii() or not lengths[0].isdigit()):
            raise ValueError("A single Content-Length header is required.")
        count = int(lengths[0])
        if not 0 < count <= limit:
            raise ValueError("Content length is outside the transfer limit.")
        body = self.rfile.read(count)
        if len(body) != count:
            raise ValueError("Transfer was interrupted.")
        return body


def serve(listen_port, duration, handlers):
    with HTTPServer(("127.0.0.1", listen_port), TransferHandler) as server:
        server.handlers = handlers
        server.rejected = 0
        server.timeout = 0.5
        deadline = time.monotonic() + duration * 60
        while handlers and server.rejected < 20 and time.monotonic() < deadline:
            server.handle_request()
        if handlers:
            raise ValueError("One-shot transfer did not finish.")
