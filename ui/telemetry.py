# ui/telemetry.py: read-only telemetry for the ZTAC control room (Phase 1).
# It tails the verifier's decision log, turns each record into an event with no secret material (the MAC is dropped,
# the raw nonce is reduced to a short hash), and keeps running totals. Nothing here writes to the verifier, guard or PLC.
import hashlib
import json
import math
import socket
import threading
import time
from collections import Counter, deque

DEVICE_ID = "plc-1"                                    # the lab's single PLC (unit 1); the verifier log has no unit field yet
UNVERIFIED = {"bad_request", "unknown_gateway", "forged"}   # reasons where the gateway id is only claimed, never proven
MAX_EVENTS = 500
MAX_CLAIMED = 50          # bound on distinct claimed gateway ids kept in memory
MAX_REASONS = 100         # bound on distinct reason strings kept in memory
OTHER = "(other)"


def _text(v, maxlen=64):
    return v if isinstance(v, str) and 0 < len(v) <= maxlen else None


def _int(v, lo, hi):
    if isinstance(v, bool) or not isinstance(v, int) or not (lo <= v <= hi):
        return None
    return v


def _ts(v):
    if isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(v) or not (0 < v < 4e9):
        return 0.0
    return float(v)


def normalize(rec):
    """One verifier log record in, one event out. The MAC is dropped; the nonce survives only as an 8-character hash."""
    reason = _text(rec.get("reason"), 80) or "unknown"
    gateway = _text(rec.get("gw_id"))
    nonce = _text(rec.get("nonce"), 64)
    ts = _ts(rec.get("ts"))
    return {
        "ts": ts,
        "iso": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts)) if ts else None,
        "gateway": gateway,
        "gateway_verified": gateway is not None and reason not in UNVERIFIED,
        "device": DEVICE_ID,
        "op": "write",
        "addr": _int(rec.get("addr"), 0, 65535),
        "value": _int(rec.get("value"), 0, 65535),
        "decision": "allow" if rec.get("decision") == "allow" else "deny",
        "reason": reason,
        "nonce_ref": hashlib.sha256(nonce.encode()).hexdigest()[:8] if nonce else None,
    }


class Tailer:
    """Incremental reader for a JSON-lines file. Keeps a byte offset and holds back a partial last line.
    If the file becomes shorter (rotation or truncation) it starts again from the beginning."""

    def __init__(self, path):
        self.path = path
        self.offset = 0
        self.partial = b""
        self.bad_lines = 0

    def read_new(self, max_bytes=1 << 20):
        try:
            with open(self.path, "rb") as f:
                f.seek(0, 2)
                if f.tell() < self.offset:
                    self.offset, self.partial = 0, b""
                f.seek(self.offset)
                data = f.read(max_bytes)
        except FileNotFoundError:
            return []
        self.offset += len(data)
        *complete, self.partial = (self.partial + data).split(b"\n")
        out = []
        for raw in complete:
            if not raw.strip():
                continue
            try:
                rec = json.loads(raw)
            except ValueError:
                rec = None
            if isinstance(rec, dict):
                out.append(rec)
            else:
                self.bad_lines += 1
        return out


def probe(host, port, timeout=0.5):
    """Connect and close. No protocol bytes are sent, so the device logs nothing."""
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


class Aggregator:
    def __init__(self, window_s=30.0):
        self.lock = threading.Lock()
        self.window_s = window_s
        self.total = 0
        self.allowed = 0
        self.reasons = Counter()
        self.verified = Counter()        # verified gateway -> requests (bounded by the provisioned keys)
        self.claimed = Counter()         # claimed, unverified id -> requests (bounded by MAX_CLAIMED)
        self.last_verified = {}          # verified gateway -> time of its last request
        self.recent = deque(maxlen=MAX_EVENTS)
        self.device_up = None
        self.device_checked = None

    def add(self, ev):
        with self.lock:
            self.total += 1
            if ev["decision"] == "allow":
                self.allowed += 1
            reason = ev["reason"]
            if reason not in self.reasons and len(self.reasons) >= MAX_REASONS:
                reason = OTHER
            self.reasons[reason] += 1
            gw = ev["gateway"]
            if gw is not None and ev["gateway_verified"]:
                self.verified[gw] += 1
                self.last_verified[gw] = ev["ts"]
            elif gw is not None:
                key = gw if (gw in self.claimed or len(self.claimed) < MAX_CLAIMED) else OTHER
                self.claimed[key] += 1
            self.recent.append(ev)

    def set_device(self, up, checked_at):
        with self.lock:
            self.device_up = bool(up)
            self.device_checked = checked_at

    def summary(self, now=None):
        now = time.time() if now is None else now
        with self.lock:
            return {
                "total": self.total,
                "allowed": self.allowed,
                "denied": self.total - self.allowed,
                "reasons": dict(self.reasons),
                "gateways_active": sorted(g for g, t in self.last_verified.items() if now - t <= self.window_s),
                "gateways": {g: {"requests": n, "last_verified": self.last_verified.get(g)}
                             for g, n in self.verified.items()},
                "claimed": dict(self.claimed),
                "device": {"id": DEVICE_ID, "up": self.device_up, "checked_at": self.device_checked},
            }

    def events(self, limit):
        with self.lock:
            return list(self.recent)[-limit:]
