# src/verifier/verifier_core.py
# Equipment-side verifier decision logic. No networking here: every write that reaches the equipment passes this check.
# Order: schema -> known gateway -> MAC -> freshness -> pre_start -> replay -> hard limits. First failure wins; default deny.
# S1 step 1 (gap G1, replay after a verifier restart). The nonce cache lives in memory and is lost on restart.
# Rule: once a process starts at time S, every command with ts <= S + MAX_FUTURE_S is denied as pre_start.
# Why this bound: the previous process accepted a command only if ts - now <= MAX_FUTURE_S, and its now was before S,
# so every command it accepted has ts < S + MAX_FUTURE_S. Such a command can never be accepted again.
# Cost: a warm-up of MAX_FUTURE_S seconds after each start, during which commands are refused (fail-closed).
# Assumption: the wall clock is not stepped backwards across a restart (clock sync, see threat model A6).
import hashlib, hmac

MAX_AGE_S = 60.0          # older requests are expired
MAX_FUTURE_S = 5.0        # tolerated clock skew into the future (also the restart warm-up)
WRITABLE = {0: (0, 10), 1: (0, 1)}   # the verifier's own limits (address -> (lo, hi)); anything else is not writable
FIELDS = {"gw_id": str, "nonce": str, "ts": (int, float), "unit": int, "fc": int,
          "addr": int, "value": int, "mac": str}


class VerifierState:
    def __init__(self, gw_keys, start_ts=None):
        self.gw_keys = dict(gw_keys)   # gw_id -> bytes secret
        self.seen = {}                 # (gw_id, nonce) -> expiry time
        self.last_prune = 0.0
        self.start_ts = start_ts       # None: no restart rule (unit tests); the server passes time.time()


def canonical(m):
    return f"{m['gw_id']}|{m['nonce']}|{m['ts']!r}|{m['unit']}|{m['fc']}|{m['addr']}|{m['value']}".encode()


def sign(secret, m):
    return hmac.new(secret, canonical(m), hashlib.sha256).hexdigest()


def make_message(gw_id, secret, nonce, ts, unit, addr, value, fc=6):
    m = {"gw_id": gw_id, "nonce": nonce, "ts": ts, "unit": unit, "fc": fc,
         "addr": addr, "value": value, "mac": ""}
    m["mac"] = sign(secret, m)
    return m


def _prune(state, now):
    if now - state.last_prune >= 1.0:
        state.seen = {k: e for k, e in state.seen.items() if e > now}
        state.last_prune = now


def verify(m, state, now):
    if not isinstance(m, dict):
        return "deny", "bad_request"
    for field, typ in FIELDS.items():
        v = m.get(field)
        if isinstance(v, bool) or not isinstance(v, typ):
            return "deny", "bad_request"
    if m["fc"] != 6 or not (1 <= m["unit"] <= 247) or not (0 <= m["addr"] <= 65535) \
            or not (0 <= m["value"] <= 65535) or not (1 <= len(m["nonce"]) <= 64):
        return "deny", "bad_request"
    secret = state.gw_keys.get(m["gw_id"])
    if secret is None:
        return "deny", "unknown_gateway"
    if not hmac.compare_digest(sign(secret, m), m["mac"]):
        return "deny", "forged"
    if now - m["ts"] > MAX_AGE_S:
        return "deny", "expired"
    if m["ts"] - now > MAX_FUTURE_S:
        return "deny", "future_ts"
    if state.start_ts is not None and m["ts"] <= state.start_ts + MAX_FUTURE_S:
        return "deny", "pre_start"
    _prune(state, now)
    key = (m["gw_id"], m["nonce"])
    if key in state.seen:
        return "deny", "replay"
    state.seen[key] = m["ts"] + MAX_AGE_S
    if m["addr"] not in WRITABLE:
        return "deny", "not_writable"
    lo, hi = WRITABLE[m["addr"]]
    if not (lo <= m["value"] <= hi):
        return "deny", "out_of_limit"
    return "allow", "ok"
