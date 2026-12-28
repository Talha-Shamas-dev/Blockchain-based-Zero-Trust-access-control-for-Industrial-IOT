# src/equipment/guard.py (S1 step 5: authenticated equipment port, "PLC guard")
# The PLC emulator (src/equipment/server.py) is meant to listen on loopback only, so nothing on the equipment LAN can
# reach it. The guard is the only component that does, and it acts only on requests carrying a valid HMAC under the
# verifier-equipment key (separate from the gateway keys). A device that copies the verifier's IP and MAC still does not
# have the key, so its request is refused (gap L5: spoofing).
# Defense in depth: the guard enforces the register map and the value limits again, so a compromised verifier that holds
# the key still cannot write outside them. The restart rule and the replay cache work as in the verifier.
import argparse, hashlib, hmac, json, socket, socketserver, threading, time
from pymodbus.client import ModbusTcpClient

MAX_AGE_S = 60.0
MAX_FUTURE_S = 5.0
MAX_LINE = 4096
SOCKET_TIMEOUT_S = 5.0
MAX_CONCURRENT = 16
WRITABLE = {0: (0, 10), 1: (0, 1)}   # same register map as the verifier; enforced here as well


def _is_int(x):
    return isinstance(x, int) and not isinstance(x, bool)


def _is_num(x):
    return isinstance(x, (int, float)) and not isinstance(x, bool)


def canonical(m):
    value = "-" if m.get("op") == "read" else str(m.get("value"))
    return f"{m.get('op')}|{m.get('addr')}|{value}|{m.get('unit')}|{m.get('nonce')}|{m.get('ts')!r}".encode()


def sign(key, m):
    return hmac.new(key, canonical(m), hashlib.sha256).hexdigest()


def make_request(key, op, addr, value, unit, nonce, ts):
    m = {"op": op, "addr": addr, "value": None if op == "read" else value,
         "unit": unit, "nonce": nonce, "ts": ts, "mac": ""}
    m["mac"] = sign(key, m)
    return m


class Guard:
    def __init__(self, key, plc_host, plc_port, log_path, start_ts):
        self.key = key
        self.plc_host, self.plc_port = plc_host, plc_port
        self.log_path = log_path
        self.start_ts = start_ts          # restart rule: requests created before start_ts + MAX_FUTURE_S are refused
        self.seen = {}                    # nonce -> expiry time
        self.last_prune = 0.0
        self.lock = threading.Lock()

    def decide(self, raw, now):
        reply = self._decide(raw, now)
        if self.log_path:
            with open(self.log_path, "a") as f:
                f.write(json.dumps({"ts": time.time(), **reply}) + "\n")
        return reply

    def _decide(self, raw, now):
        try:
            m = json.loads(raw)
        except ValueError:
            return {"ok": False, "reason": "bad_request"}
        if not isinstance(m, dict):
            return {"ok": False, "reason": "bad_request"}
        op, addr, unit = m.get("op"), m.get("addr"), m.get("unit")
        nonce, ts, mac = m.get("nonce"), m.get("ts"), m.get("mac")
        shape_ok = (op in ("read", "write") and _is_int(addr) and _is_int(unit)
                    and isinstance(nonce, str) and 1 <= len(nonce) <= 64
                    and _is_num(ts) and isinstance(mac, str)
                    and (op == "read" or _is_int(m.get("value"))))
        if not shape_ok:
            return {"ok": False, "reason": "bad_request"}
        if not hmac.compare_digest(sign(self.key, m), mac):
            return {"ok": False, "reason": "forged"}
        if now - ts > MAX_AGE_S:
            return {"ok": False, "reason": "expired"}
        if ts - now > MAX_FUTURE_S:
            return {"ok": False, "reason": "future_ts"}
        if ts <= self.start_ts + MAX_FUTURE_S:
            return {"ok": False, "reason": "pre_start"}
        with self.lock:
            if now - self.last_prune >= 1.0:
                self.seen = {n: e for n, e in self.seen.items() if e > now}
                self.last_prune = now
            if nonce in self.seen:
                return {"ok": False, "reason": "replay"}
            self.seen[nonce] = ts + MAX_AGE_S
        if op == "write":
            if addr not in WRITABLE:
                return {"ok": False, "reason": "not_writable"}
            lo, hi = WRITABLE[addr]
            if not (lo <= m["value"] <= hi):
                return {"ok": False, "reason": "out_of_limit"}
        return self._forward(m)

    def _forward(self, m):
        op, addr, unit = m["op"], m["addr"], m["unit"]
        client = ModbusTcpClient(self.plc_host, port=self.plc_port, timeout=2)
        if not client.connect():
            return {"ok": False, "reason": "plc_unreachable"}
        try:
            if op == "write":
                rr = client.write_register(addr, m["value"], device_id=unit)
            else:
                rr = client.read_holding_registers(addr, count=1, device_id=unit)
        except Exception:
            return {"ok": False, "reason": "unknown_outcome"}   # the PLC may or may not have acted
        finally:
            client.close()
        if rr is None or rr.isError():
            return {"ok": False, "reason": "plc_error"}
        return {"ok": True, "value": m["value"] if op == "write" else rr.registers[0]}


class _Handler(socketserver.StreamRequestHandler):
    def handle(self):
        srv = self.server
        if not srv.gate.acquire(blocking=False):
            self._reply({"ok": False, "reason": "busy"})
            return
        try:
            self.request.settimeout(SOCKET_TIMEOUT_S)
            raw = self.rfile.readline(MAX_LINE + 1)
            if not raw:
                return
            if len(raw) > MAX_LINE:
                self._reply({"ok": False, "reason": "too_large"})
                self._drain()
                return
            self._reply(srv.guard.decide(raw, time.time()))
        except (socket.timeout, OSError):
            pass
        finally:
            srv.gate.release()

    def _reply(self, obj):
        try:
            self.wfile.write((json.dumps(obj) + "\n").encode())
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


class GuardServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, addr, guard):
        self.guard = guard
        self.gate = threading.BoundedSemaphore(MAX_CONCURRENT)
        super().__init__(addr, _Handler)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=5030)
    ap.add_argument("--plc-host", default="127.0.0.1")
    ap.add_argument("--plc-port", type=int, default=502)
    ap.add_argument("--key-file", required=True, help="hex key shared with the verifier (not a gateway key)")
    ap.add_argument("--log", default="guard_decisions.jsonl")
    args = ap.parse_args()
    with open(args.key_file) as f:
        key = bytes.fromhex(f.read().strip())
    guard = Guard(key, args.plc_host, args.plc_port, args.log, start_ts=time.time())
    with GuardServer((args.host, args.port), guard) as srv:
        srv.serve_forever()


if __name__ == "__main__":
    main()
