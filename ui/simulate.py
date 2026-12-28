#!/usr/bin/env python3
# ui/simulate.py: lab traffic generator. Sends signed gateway requests to the verifier on loopback at a set rate.
# Mix: about 75 % valid writes, 10 % out-of-limit writes, 10 % forged requests (no valid key), 5 % replays.
# It refuses any host other than 127.0.0.1.
import argparse
import json
import random
import secrets
import socket
import signal
import sys
import time
from collections import Counter, deque
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
VC_PATH = ROOT / "src" / "verifier" / "verifier_core.py"
if not VC_PATH.exists():
    sys.exit("missing %s: run this from a full checkout of the repository (src/ is needed)" % VC_PATH)
sys.path.insert(0, str(ROOT / "src" / "verifier"))
import verifier_core as vc  # noqa: E402

LOOPBACK = {"127.0.0.1"}
if hasattr(signal, "SIGPIPE"):
    signal.signal(signal.SIGPIPE, signal.SIG_DFL)   # a closed pipe (e.g. piped into head) ends the tool quietly


def send(host, port, msg):
    with socket.create_connection((host, port), timeout=3) as s:
        s.sendall((json.dumps(msg) + "\n").encode())
        with s.makefile("r") as f:
            line = f.readline()
    return json.loads(line) if line else {"decision": "none", "reason": "no_reply"}


def main(argv=None):
    ap = argparse.ArgumentParser(description="lab traffic generator (loopback only)")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=5021)
    ap.add_argument("--keys", default=str(ROOT / "runtime" / "keys.json"))
    ap.add_argument("--rate", type=float, default=5.0, help="requests per second")
    ap.add_argument("--count", type=int, default=0, help="stop after N requests (0 = until Ctrl+C)")
    args = ap.parse_args(argv)
    if args.host not in LOOPBACK:
        sys.exit("refused: the traffic generator talks to 127.0.0.1 only")
    with open(args.keys) as f:
        keys = {k: bytes.fromhex(v) for k, v in json.load(f).items()}
    gws = sorted(keys)
    rng = random.Random()
    stats = Counter()
    history = deque(maxlen=50)                      # earlier valid messages, used for replays
    sent = 0
    period = 1.0 / args.rate
    try:
        while args.count == 0 or sent < args.count:
            t0 = time.time()
            roll = rng.random()
            gw = rng.choice(gws)
            if roll < 0.05 and history:
                msg, kind = rng.choice(history), "replay"
            elif roll < 0.15:
                msg, kind = vc.make_message(gw, keys[gw], secrets.token_hex(8), time.time(), 1, 0, 50), "out_of_limit"
            elif roll < 0.25:
                msg, kind = vc.make_message(gw, secrets.token_bytes(32), secrets.token_hex(8), time.time(), 1, 0, 3), "forged"
            else:
                msg = vc.make_message(gw, keys[gw], secrets.token_hex(8), time.time(), 1, 0, rng.randint(0, 10))
                kind = "valid"
                history.append(msg)
            try:
                reply = send(args.host, args.port, msg)
            except OSError as exc:
                sys.exit("verifier not reachable on %s:%d (%s). Start it with ui/lab_up.py." % (args.host, args.port, exc))
            stats[(kind, reply.get("decision"), reply.get("reason"))] += 1
            sent += 1
            time.sleep(max(0.0, period - (time.time() - t0)))
    except KeyboardInterrupt:
        pass
    print("sent %d" % sent)
    for (kind, decision, reason), n in sorted(stats.items()):
        print("  %-13s %-6s %-14s %d" % (kind, decision, reason, n))


if __name__ == "__main__":
    main()
