#!/usr/bin/env python3
# ui/server.py: ZTAC control room, Phase 1. Read-only, loopback only.
#   GET /                 control room page (static whitelist)
#   GET /static/app.js    static assets (whitelist; no path comes from the request)
#   GET /api/summary      totals, reasons, gateways, device status
#   GET /api/events       newest N events, N between 1 and 200
#   GET /api/stream       Server-Sent Events, one event per decision
# Every other method gets 405. Every response carries the security headers. The API is rate limited per client.
import argparse
import json
import queue
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))
import telemetry as tm  # noqa: E402

LOOPBACK = {"127.0.0.1"}
STATIC = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/static/app.js": ("app.js", "application/javascript; charset=utf-8"),
    "/static/app.css": ("app.css", "text/css; charset=utf-8"),
}
SECURITY_HEADERS = {
    "Content-Security-Policy": ("default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
                                "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}
MAX_LIMIT = 200
DEFAULT_LIMIT = 50
API_RATE = 20.0            # API requests per second per client; burst equals the rate
MAX_SSE_CLIENTS = 5
SSE_QUEUE = 256
SSE_KEEPALIVE_S = 15.0


class RateLimiter:
    """Token bucket per client address."""

    def __init__(self, rate, burst):
        self.rate, self.burst = rate, burst
        self.lock = threading.Lock()
        self.buckets = {}

    def allow(self, key, now=None):
        now = time.monotonic() if now is None else now
        with self.lock:
            if len(self.buckets) > 4096:          # bound memory against many source addresses
                self.buckets.clear()
            tokens, last = self.buckets.get(key, (self.burst, now))
            tokens = min(self.burst, tokens + (now - last) * self.rate)
            if tokens < 1.0:
                self.buckets[key] = (tokens, now)
                return False
            self.buckets[key] = (tokens - 1.0, now)
            return True


class State:
    def __init__(self, log_path, plc):
        self.agg = tm.Aggregator()
        self.log_path = log_path
        self.plc = plc
        self.limiter = RateLimiter(API_RATE, API_RATE)
        self.stop = threading.Event()
        self.dropped = 0
        self._lock = threading.Lock()
        self._subs = set()

    def subscribe(self):
        with self._lock:
            if len(self._subs) >= MAX_SSE_CLIENTS:
                return None
            q = queue.Queue(maxsize=SSE_QUEUE)
            self._subs.add(q)
            return q

    def unsubscribe(self, q):
        with self._lock:
            self._subs.discard(q)

    def publish(self, ev):
        with self._lock:
            for q in self._subs:
                try:
                    q.put_nowait(ev)
                except queue.Full:
                    self.dropped += 1


def _tail_loop(state):
    tailer = tm.Tailer(state.log_path)
    while not state.stop.is_set():
        for rec in tailer.read_new():
            ev = tm.normalize(rec)
            state.agg.add(ev)
            state.publish(ev)
        state.stop.wait(0.5)


def _probe_loop(state):
    host, port = state.plc
    while not state.stop.is_set():
        state.agg.set_device(tm.probe(host, port), time.time())
        state.stop.wait(2.0)


class Handler(BaseHTTPRequestHandler):
    def version_string(self):                     # no product name or version in the Server header (finding F-02)
        return ""

    def log_message(self, fmt, *args):            # log the path only, never the query string
        sys.stderr.write("%s %s\n" % (self.command, urlsplit(self.path).path))

    def _send(self, status, ctype, body=b"", extra=None):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for k, v in SECURITY_HEADERS.items():
            self.send_header(k, v)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, status, obj, extra=None):
        self._send(status, "application/json; charset=utf-8", json.dumps(obj).encode(), extra)

    def _refuse(self):
        self._json(405, {"error": "method not allowed"}, {"Allow": "GET"})

    do_POST = do_PUT = do_PATCH = do_DELETE = do_OPTIONS = do_HEAD = _refuse

    def do_GET(self):
        url = urlsplit(self.path)
        state = self.server.state
        if url.path in STATIC:
            name, ctype = STATIC[url.path]
            return self._send(200, ctype, (HERE / "static" / name).read_bytes())
        if not url.path.startswith("/api/"):
            return self._json(404, {"error": "not found"})
        if not state.limiter.allow(self.client_address[0]):
            return self._json(429, {"error": "rate limited"}, {"Retry-After": "1"})
        if url.path == "/api/summary":
            return self._json(200, state.agg.summary())
        if url.path == "/api/events":
            return self._events(state, url.query)
        if url.path == "/api/stream":
            return self._stream(state)
        return self._json(404, {"error": "not found"})

    def _events(self, state, query):
        params = parse_qs(query, keep_blank_values=True)
        if set(params) - {"limit"}:
            return self._json(400, {"error": "unknown parameter"})
        raw = params.get("limit", [str(DEFAULT_LIMIT)])[0]
        if not (raw.isascii() and raw.isdigit() and 1 <= int(raw) <= MAX_LIMIT):
            return self._json(400, {"error": "limit must be an integer from 1 to %d" % MAX_LIMIT})
        return self._json(200, {"events": state.agg.events(int(raw))})

    def _stream(self, state):
        q = state.subscribe()
        if q is None:
            return self._json(503, {"error": "too many live clients"}, {"Retry-After": "5"})
        try:
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            for k, v in SECURITY_HEADERS.items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(b"retry: 2000\n\n")
            self.wfile.flush()
            while not state.stop.is_set():
                try:
                    msg = "data: %s\n\n" % json.dumps(q.get(timeout=SSE_KEEPALIVE_S))
                except queue.Empty:
                    msg = ": keepalive\n\n"
                self.wfile.write(msg.encode())
                self.wfile.flush()
        except OSError:
            pass                                  # the client went away
        finally:
            state.unsubscribe(q)


def make_server(host, port, log_path, plc=("127.0.0.1", 5020)):
    if host not in LOOPBACK:
        raise ValueError("Phase 1 binds to 127.0.0.1 only")
    httpd = ThreadingHTTPServer((host, port), Handler)
    httpd.daemon_threads = True
    httpd.state = State(log_path, plc)
    threading.Thread(target=_tail_loop, args=(httpd.state,), daemon=True).start()
    threading.Thread(target=_probe_loop, args=(httpd.state,), daemon=True).start()
    return httpd


def main(argv=None):
    ap = argparse.ArgumentParser(description="ZTAC control room (read-only, loopback)")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8080)
    ap.add_argument("--log", default=str(ROOT / "runtime" / "verifier.jsonl"))
    ap.add_argument("--plc-host", default="127.0.0.1")
    ap.add_argument("--plc-port", type=int, default=5020)
    args = ap.parse_args(argv)
    if args.host not in LOOPBACK:
        sys.exit("refused: the Phase 1 control room binds to 127.0.0.1 only")
    httpd = make_server(args.host, args.port, args.log, (args.plc_host, args.plc_port))
    print("control room on http://127.0.0.1:%d (read-only)" % httpd.server_address[1], flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.state.stop.set()
        httpd.server_close()


if __name__ == "__main__":
    main()
