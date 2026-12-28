# src/verifier/server.py (v4, S1 step 5 part B: forwarding through the PLC guard)
# Gateway commands arrive as JSON lines over TCP; verifier_core.verify() decides (restart rule of step 1, start time passed
# in main). An allowed write is forwarded to the PLC guard as an HMAC-signed request under the verifier-equipment key
# (step 5), never as plain Modbus, with a fresh nonce for every forward. The limits of step 4 are unchanged. Fail closed.
import argparse, json, secrets, socket, socketserver, sys, threading, time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "equipment"))
import guard as gproto  # noqa: E402  the shared request format (make_request, sign, canonical)
import verifier_core as vc  # noqa: E402

MAX_LINE = 4096
SOCKET_TIMEOUT_S = 5.0
MAX_TOTAL = 32
MAX_PER_SOURCE = 8
RATE_PER_S = 50.0
BURST = 100.0
GLOBAL_RATE_PER_S = 200.0
GLOBAL_BURST = 400.0
BUCKET_CAP = 4096
IDLE_S = 60.0
FORWARD_TIMEOUT_S = 3.0


class Limits:
    def __init__(self):
        self.lock = threading.Lock()
        self.total = 0
        self.per_src = {}
        self.buckets = {}
        self.g_tokens, self.g_last = GLOBAL_BURST, 0.0

    def admit(self, src):
        with self.lock:
            if self.total >= MAX_TOTAL or self.per_src.get(src, 0) >= MAX_PER_SOURCE:
                return False
            self.total += 1
            self.per_src[src] = self.per_src.get(src, 0) + 1
            return True

    def release(self, src):
        with self.lock:
            self.total -= 1
            self.per_src[src] -= 1
            if self.per_src[src] == 0:
                del self.per_src[src]

    def take_token(self, src, now):
        with self.lock:
            g = min(GLOBAL_BURST, self.g_tokens + (now - self.g_last) * GLOBAL_RATE_PER_S)
            self.g_last = now
            if g < 1.0:
                self.g_tokens = g
                return False
            self.g_tokens = g - 1.0
            if len(self.buckets) > BUCKET_CAP:
                self.buckets = {s: b for s, b in self.buckets.items() if now - b[1] < IDLE_S}
                if len(self.buckets) > BUCKET_CAP:
                    self.buckets = {}
            tokens, last = self.buckets.get(src, (BURST, now))
            tokens = min(BURST, tokens + (now - last) * RATE_PER_S)
            if tokens < 1.0:
                self.buckets[src] = (tokens, now)
                return False
            self.buckets[src] = (tokens - 1.0, now)
            return True


class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        srv = self.server
        src = self.client_address[0]
        if not srv.limits.admit(src):
            self._reply("deny", "busy")
            return
        try:
            self.request.settimeout(SOCKET_TIMEOUT_S)
            while True:
                raw = self.rfile.readline(MAX_LINE + 1)
                if not raw:
                    break
                if len(raw) > MAX_LINE:
                    self._reply("deny", "too_large")
                    self._drain()
                    break
                if not srv.limits.take_token(src, time.time()):
                    self._reply("deny", "rate_limited")
                    continue
                self._reply(*srv.decide(raw))
        except (socket.timeout, OSError):
            pass
        finally:
            srv.limits.release(src)

    def _reply(self, decision, reason):
        try:
            self.wfile.write((json.dumps({"decision": decision, "reason": reason}) + "\n").encode())
            self.wfile.flush()
        except OSError:
            pass

    def _drain(self):
        try:
            self.request.settimeout(0.2)
            for _ in range(64):
                if not self.request.recv(65536):
                    break
        except OSError:
            pass


class VerifierServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 16

    def __init__(self, addr, state, guard_host, guard_port, eq_key, log_path):
        self.state = state
        self.guard_host, self.guard_port = guard_host, guard_port
        self.eq_key = eq_key
        self.log_path = log_path
        self.lock = threading.Lock()
        self.limits = Limits()
        super().__init__(addr, Handler)

    def decide(self, raw):
        try:
            msg = json.loads(raw)
        except ValueError:
            msg = None
        with self.lock:
            decision, reason = vc.verify(msg, self.state, time.time())
            if decision == "allow":
                outcome = self.forward(msg)
                if outcome != "written":
                    decision, reason = "deny", outcome
            self.log(msg, decision, reason)
        return decision, reason

    def forward(self, msg):
        req = gproto.make_request(self.eq_key, "write", msg["addr"], msg["value"], msg["unit"],
                                  "v-" + secrets.token_hex(12), time.time())
        try:
            s = socket.create_connection((self.guard_host, self.guard_port), timeout=FORWARD_TIMEOUT_S)
        except OSError:
            return "equipment_unreachable"
        try:
            s.sendall((json.dumps(req) + "\n").encode())
            reply = json.loads(s.makefile("r").readline())
        except (OSError, ValueError):
            return "unknown_outcome"          # the guard may or may not have acted
        finally:
            s.close()
        if not isinstance(reply, dict):
            return "unknown_outcome"
        if reply.get("ok") is True:
            return "written"
        mapped = {"plc_unreachable": "equipment_unreachable", "plc_error": "equipment_error",
                  "unknown_outcome": "unknown_outcome", "busy": "equipment_busy"}
        return mapped.get(reply.get("reason"), "equipment_refused:" + str(reply.get("reason")))

    def log(self, msg, decision, reason):
        if not self.log_path:
            return
        info = msg if isinstance(msg, dict) else {}
        entry = {"ts": time.time(), "decision": decision, "reason": reason,
                 "gw_id": info.get("gw_id"), "nonce": info.get("nonce"),
                 "addr": info.get("addr"), "value": info.get("value")}
        with open(self.log_path, "a") as f:
            f.write(json.dumps(entry) + "\n")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=5021)
    ap.add_argument("--eq-host", default="127.0.0.1", help="PLC guard host (equipment LAN)")
    ap.add_argument("--eq-port", type=int, default=5030, help="PLC guard port")
    ap.add_argument("--eq-key-file", required=True, help="hex verifier-equipment key (shared with the guard)")
    ap.add_argument("--log", default="verifier_decisions.jsonl")
    ap.add_argument("--keys", required=True, help='JSON file: {"gw_id": "<hex secret>"}')
    args = ap.parse_args()
    with open(args.keys) as f:
        keys = {k: bytes.fromhex(v) for k, v in json.load(f).items()}
    with open(args.eq_key_file) as f:
        eq_key = bytes.fromhex(f.read().strip())
    state = vc.VerifierState(keys, start_ts=time.time())   # step 1: restart rule, start time of this process
    with VerifierServer((args.host, args.port), state, args.eq_host, args.eq_port, eq_key, args.log) as srv:
        srv.serve_forever()


if __name__ == "__main__":
    main()
