"""End-to-end checks for Phase 1. Run with lab_up.py and server.py already running (see ui/README.md)."""
import http.client, json, socket, subprocess, sys, time, urllib.request
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
LOG = ROOT / "runtime" / "verifier.jsonl"
UNVER = {"bad_request", "unknown_gateway", "forged"}
BASE = "http://127.0.0.1:8080"
fails = 0


def check(name, ok, detail=""):
    global fails
    fails += 0 if ok else 1
    print(("PASS " if ok else "FAIL ") + name + ((" -- " + detail) if detail else ""))


def fetch(path):
    with urllib.request.urlopen(BASE + path, timeout=5) as r:
        return r.status, dict(r.headers), r.read()


# 1. live stream: every new decision arrives, with its lag (raw socket, so a read timeout cannot break the reader)
sock = socket.create_connection(("127.0.0.1", 8080), timeout=0.5)
sock.sendall(b"GET /api/stream HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n")
head = b""
t_end = time.time() + 5
while b"\r\n\r\n" not in head and time.time() < t_end:
    try:
        chunk = sock.recv(4096)
    except socket.timeout:
        continue
    if not chunk:
        break
    head += chunk
status_line = head.split(b"\r\n", 1)[0].decode(errors="replace")
check("stream opens as text/event-stream", " 200 " in status_line and b"text/event-stream" in head.lower(), status_line)
buf = head.split(b"\r\n\r\n", 1)[1] if b"\r\n\r\n" in head else b""
sim = subprocess.Popen([sys.executable, str(ROOT / "ui/simulate.py"), "--count", "8", "--rate", "4"],
                       stdout=subprocess.PIPE, text=True)
lags = []
t_end = time.time() + 6
while time.time() < t_end:
    try:
        chunk = sock.recv(4096)
    except socket.timeout:
        continue
    if not chunk:
        break
    now = time.time()
    buf += chunk
    while b"\n" in buf:
        line, buf = buf.split(b"\n", 1)
        line = line.rstrip(b"\r").decode(errors="replace")
        if line.startswith("data: "):
            lags.append(now - json.loads(line[len("data: "):])["ts"])
sock.close()
sim.communicate()
check("stream delivered every new decision", len(lags) == 8, "received %d of 8" % len(lags))
check("stream lag under 1 s (NFR-01)", bool(lags) and max(lags) < 1.0,
      "lags (s): " + ", ".join("%.3f" % x for x in sorted(lags)))

# 2. totals against an independent count of the raw log
time.sleep(3)
if not LOG.exists():
    sys.exit("runtime/verifier.jsonl not found: start ui/lab_up.py first")
recs = [json.loads(l) for l in LOG.read_text().splitlines() if l.strip()]
truth = {
    "total": len(recs),
    "allowed": sum(1 for r in recs if r.get("decision") == "allow"),
    "reasons": dict(Counter(r.get("reason") for r in recs)),
    "claimed": dict(Counter(r.get("gw_id") for r in recs if r.get("reason") in UNVER and r.get("gw_id"))),
    "verified": dict(Counter(r.get("gw_id") for r in recs if r.get("reason") not in UNVER and r.get("gw_id"))),
}
s = json.loads(fetch("/api/summary")[2])
check("total requests equal the log", s["total"] == truth["total"], "api %d, log %d" % (s["total"], truth["total"]))
check("allowed equal the log", s["allowed"] == truth["allowed"], "api %d, log %d" % (s["allowed"], truth["allowed"]))
check("reasons equal the log", s["reasons"] == truth["reasons"], json.dumps(s["reasons"], sort_keys=True))
check("claimed (unverified) equal the log", s["claimed"] == truth["claimed"], json.dumps(s["claimed"], sort_keys=True))
check("verified gateways equal the log",
      {g: v["requests"] for g, v in s["gateways"].items()} == truth["verified"], json.dumps(truth["verified"], sort_keys=True))
check("device plc-1 reported online", s["device"]["up"] is True, json.dumps(s["device"]))

# 3. secrets and raw nonces never leave the server
keys = json.loads((ROOT / "runtime/keys.json").read_text())
eq = (ROOT / "runtime/eq.key").read_text().strip()
nonces = [r["nonce"] for r in recs if isinstance(r.get("nonce"), str)]
blob = fetch("/api/summary")[2].decode() + fetch("/api/events?limit=200")[2].decode()
check("no gateway key or equipment key in any API reply", not any(k in blob for k in list(keys.values()) + [eq]))
check("no raw nonce in any API reply (%d nonces checked)" % len(nonces), not any(n in blob for n in nonces))
check("no MAC field in any API reply", '"mac"' not in blob)

# 4. what the operator sees: the newest five events
print("sample of the live feed (newest first):")
for e in reversed(json.loads(fetch("/api/events?limit=5")[2])["events"]):
    ident = "verified" if e["gateway_verified"] else "CLAIMED"
    print("   %s  %-4s %-8s %s addr=%s value=%s %-5s %-14s nonce_ref=%s" % (
        e["iso"], e["gateway"], ident, e["device"], e["addr"], e["value"], e["decision"], e["reason"], e["nonce_ref"]))

# 5. page security headers
st, hd, _ = fetch("/")
check("page headers: CSP, nosniff, DENY, no-referrer, no-store",
      st == 200 and hd.get("X-Frame-Options") == "DENY" and hd.get("X-Content-Type-Options") == "nosniff"
      and hd.get("Referrer-Policy") == "no-referrer" and hd.get("Cache-Control") == "no-store"
      and "default-src 'self'" in hd.get("Content-Security-Policy", ""))

# 6. refusals of non-loopback use
r1 = subprocess.run([sys.executable, str(ROOT / "ui/server.py"), "--host", "0.0.0.0", "--port", "8099"],
                    capture_output=True, text=True, timeout=20)
check("control room refuses a non-loopback bind", r1.returncode != 0 and "refused" in r1.stderr, r1.stderr.strip())
r2 = subprocess.run([sys.executable, str(ROOT / "ui/simulate.py"), "--host", "10.0.0.1", "--count", "1"],
                    capture_output=True, text=True, timeout=20)
check("traffic generator refuses a non-loopback target", r2.returncode != 0 and "refused" in r2.stderr, r2.stderr.strip())

print("FAILURES: %d" % fails)
sys.exit(1 if fails else 0)
