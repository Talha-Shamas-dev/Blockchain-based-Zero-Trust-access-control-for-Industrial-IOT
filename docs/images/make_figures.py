#!/usr/bin/env python3
"""Generates the figures used in README.md. Standard library only.

Run from the repository root:  python3 docs/images/make_figures.py
The tank chart is computed from src/plant/tank.py, so it always matches the model in the repository.
"""
import sys
from html import escape
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
FONT = "DejaVu Sans, Arial, Helvetica, sans-serif"
MONO = "DejaVu Sans Mono, Consolas, Menlo, monospace"
INK, MUTED = "#111827", "#4b5563"
C = {"ink": "#374151", "red": "#dc2626", "blue": "#2563eb", "green": "#059669",
     "purple": "#7c3aed", "orange": "#ea580c", "gray": "#6b7280", "light": "#e5e7eb"}


class Svg:
    def __init__(self, w, h):
        self.w, self.h, self.parts = w, h, []

    def rect(self, x, y, w, h, fill="#ffffff", stroke=C["ink"], sw=1.5, rx=8, dash=None):
        d = ' stroke-dasharray="%s"' % dash if dash else ""
        self.parts.append('<rect x="%g" y="%g" width="%g" height="%g" rx="%g" fill="%s" stroke="%s" stroke-width="%g"%s/>'
                          % (x, y, w, h, rx, fill, stroke, sw, d))

    def text(self, x, y, s, size=14, weight=400, anchor="start", fill=INK, mono=False, italic=False):
        it = ' font-style="italic"' if italic else ""
        self.parts.append('<text x="%g" y="%g" font-family="%s" font-size="%g" font-weight="%d" '
                          'text-anchor="%s" fill="%s"%s>%s</text>'
                          % (x, y, MONO if mono else FONT, size, weight, anchor, fill, it, escape(s)))

    def line(self, x1, y1, x2, y2, color=C["ink"], dash=None, sw=2, arrow=True):
        d = ' stroke-dasharray="%s"' % dash if dash else ""
        m = ' marker-end="url(#a-%s)"' % color[1:] if arrow else ""
        self.parts.append('<line x1="%g" y1="%g" x2="%g" y2="%g" stroke="%s" stroke-width="%g"%s%s/>'
                          % (x1, y1, x2, y2, color, sw, d, m))

    def path(self, d, color=C["ink"], dash=None, sw=2):
        dd = ' stroke-dasharray="%s"' % dash if dash else ""
        self.parts.append('<path d="%s" fill="none" stroke="%s" stroke-width="%g"%s marker-end="url(#a-%s)"/>'
                          % (d, color, sw, dd, color[1:]))

    def polyline(self, points, color, sw=2.5):
        self.parts.append('<polyline points="%s" fill="none" stroke="%s" stroke-width="%g" stroke-linejoin="round"/>'
                          % (points, color, sw))

    def save(self, name):
        marks = "".join('<marker id="a-%s" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="8" markerHeight="8" '
                        'orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="%s"/></marker>' % (c[1:], c)
                        for c in C.values())
        head = ('<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="%d" viewBox="0 0 %d %d">'
                '<defs>%s</defs><rect width="%d" height="%d" fill="#ffffff"/>'
                % (self.w, self.h, self.w, self.h, marks, self.w, self.h))
        (HERE / name).write_text(head + "\n".join(self.parts) + "\n</svg>\n", encoding="utf-8")
        print("wrote docs/images/" + name)


def architecture():
    s = Svg(1300, 760)
    s.text(650, 38, "ZTAC: designed topology and trust boundaries", 24, 700, "middle")
    s.text(650, 62, "Addresses and ports from sim/segmentation_topo.py (v2.8). The Phase 1 lab runs the same components on 127.0.0.1.",
           13, 400, "middle", MUTED)
    for x, w, title, sub, fill, edge in [
            (30, 200, "Operators and logs", "", "#eff6ff", "#93c5fd"),
            (300, 230, "Zone 10.0.1.0/24", "untrusted network", "#fff7ed", "#fdba74"),
            (610, 230, "Control", "verifier, dual-homed", "#ecfdf5", "#6ee7b7"),
            (920, 350, "Equipment 10.0.2.0/24", "PLC side", "#f5f3ff", "#c4b5fd")]:
        s.rect(x, 90, w, 600, fill=fill, stroke=edge, sw=2, rx=14)
        s.text(x + w / 2, 118, title, 16, 700, "middle")
        if sub:
            s.text(x + w / 2, 138, sub, 12, 400, "middle", MUTED)
    # operators and logs
    s.rect(50, 160, 160, 70, stroke=C["blue"])
    s.text(130, 190, "Operator browser", 14, 700, "middle")
    s.text(130, 210, "HTTP GET only", 12, 400, "middle", MUTED)
    s.rect(50, 290, 160, 96, stroke=C["blue"])
    s.text(130, 318, "Control room", 14, 700, "middle")
    s.text(130, 338, "read-only, 127.0.0.1", 12, 400, "middle", MUTED)
    s.text(130, 356, "reads logs, probes PLC", 12, 400, "middle", MUTED)
    s.rect(50, 450, 160, 96, stroke=C["gray"])
    s.text(130, 478, "Log files", 14, 700, "middle")
    s.text(130, 498, "verifier.jsonl", 12, 400, "middle", MUTED, mono=True)
    s.text(130, 516, "guard.jsonl", 12, 400, "middle", MUTED, mono=True)
    s.text(130, 534, "plc_writes.jsonl", 12, 400, "middle", MUTED, mono=True)
    # zone
    s.rect(320, 160, 190, 96, stroke=C["orange"])
    s.text(415, 188, "Gateway gw1", 14, 700, "middle")
    s.text(415, 208, "10.0.1.10", 12, 400, "middle", MUTED, mono=True)
    s.text(415, 226, "HMAC with gateway key", 12, 400, "middle", MUTED)
    s.text(415, 244, "JSON line over TCP", 12, 400, "middle", MUTED)
    s.rect(320, 340, 190, 96, fill="#fef2f2", stroke=C["red"], dash="6 4")
    s.text(415, 368, "Attacker (atk)", 14, 700, "middle")
    s.text(415, 388, "10.0.1.66", 12, 400, "middle", MUTED, mono=True)
    s.text(415, 406, "no valid keys", 12, 400, "middle", MUTED)
    s.text(415, 424, "sends forged requests", 12, 400, "middle", MUTED)
    # control
    s.rect(630, 230, 190, 150, stroke=C["green"], sw=2.5)
    s.text(725, 262, "Verifier", 16, 700, "middle")
    s.text(725, 284, "zone 10.0.1.20:5021", 12, 400, "middle", MUTED, mono=True)
    s.text(725, 302, "equipment 10.0.2.20", 12, 400, "middle", MUTED, mono=True)
    s.text(725, 324, "decides, then forwards", 12, 400, "middle", MUTED)
    s.text(725, 342, "one log line per decision", 12, 400, "middle", MUTED)
    s.text(725, 360, "fail-closed", 12, 400, "middle", MUTED)
    # equipment
    s.rect(940, 160, 310, 96, stroke=C["purple"])
    s.text(1095, 190, "PLC guard (eq 10.0.2.2:5020)", 14, 700, "middle")
    s.text(1095, 210, "HMAC with verifier-equipment key", 12, 400, "middle", MUTED)
    s.text(1095, 228, "enforces register map and limits", 12, 400, "middle", MUTED)
    s.text(1095, 246, "writes guard.jsonl", 12, 400, "middle", MUTED)
    s.rect(940, 310, 310, 80, stroke=C["purple"])
    s.text(1095, 340, "PLC emulator (127.0.0.1:502)", 14, 700, "middle")
    s.text(1095, 360, "Modbus TCP subset: FC3 read, FC6 write", 12, 400, "middle", MUTED)
    s.text(1095, 378, "allowed sources only", 12, 400, "middle", MUTED)
    s.rect(940, 440, 310, 96, fill="#fef2f2", stroke=C["red"], dash="6 4")
    s.text(1095, 470, "Rogue device (rog)", 14, 700, "middle")
    s.text(1095, 490, "10.0.2.66", 12, 400, "middle", MUTED, mono=True)
    s.text(1095, 508, "tries direct writes to guard and PLC", 12, 400, "middle", MUTED)
    s.text(1095, 526, "expected: refused", 12, 400, "middle", MUTED)
    # flows
    s.line(130, 230, 130, 290, C["blue"])
    s.text(138, 264, "GET", 12, 600, fill=C["blue"])
    s.line(130, 386, 130, 450, C["gray"])
    s.text(138, 422, "tail (read)", 12, 600, fill=C["gray"])
    s.line(510, 205, 630, 262, C["orange"])
    s.text(536, 190, "signed JSON", 11, 600, fill=C["orange"])
    s.line(510, 386, 630, 350, C["red"], dash="6 4")
    s.text(540, 402, "refused", 11, 600, fill=C["red"])
    s.line(820, 300, 940, 208, C["purple"])
    s.text(838, 306, "HMAC eq key", 11, 600, fill=C["purple"])
    s.line(1095, 256, 1095, 310, C["purple"])
    s.text(1105, 288, "Modbus FC6", 12, 600, fill=C["purple"])
    s.line(1095, 440, 1095, 390, C["red"], dash="6 4")
    s.text(1105, 418, "refused", 12, 600, fill=C["red"])
    s.line(210, 200, 320, 200, C["blue"], dash="6 4")
    s.text(238, 178, "Phase 2", 11, 600, fill=C["blue"])
    s.text(238, 218, "(planned)", 11, 400, fill=C["blue"])
    s.text(650, 718, "Solid arrows: normal data path. Dashed red: refused or untrusted traffic. Dashed blue: planned (Phase 2).",
           12, 400, "middle", MUTED)
    s.text(650, 742, "Panel borders are trust zones. Containernet v2.8 needs Docker and Containernet (not run in this snapshot).",
           12, 400, "middle", MUTED)
    s.save("architecture.svg")


def write_path():
    s = Svg(1050, 1050)
    s.text(525, 38, "Write path: every check and its reason code", 22, 700, "middle")
    s.text(525, 62, "verifier_core.verify() runs first; the guard repeats the checks on the forwarded write",
           13, 400, "middle", MUTED)
    s.rect(120, 84, 560, 44, fill="#eff6ff", stroke=C["blue"])
    s.text(400, 111, "Gateway sends one JSON line: gw_id, nonce, ts, unit, fc, addr, value, mac", 13, 400, "middle")
    s.text(120, 152, "VERIFIER  (src/verifier/verifier_core.py)", 13, 700, fill=C["green"])
    steps = [
        ("Schema: field types, unit 1 to 247, fc 6, addr and value ranges", "deny: bad_request"),
        ("Known gateway: gw_id is provisioned", "deny: unknown_gateway"),
        ("MAC: HMAC-SHA256 with the gateway key, constant-time compare", "deny: forged"),
        ("Freshness: not older than 60 s, not more than 5 s ahead", "deny: expired, future_ts"),
        ("Restart rule: ts later than process start + 5 s", "deny: pre_start"),
        ("Replay: (gw_id, nonce) not seen before", "deny: replay"),
        ("Limits: register writable, value inside its range", "deny: not_writable, out_of_limit"),
    ]
    for i, (label, deny) in enumerate(steps):
        y = 164 + i * 58
        s.rect(120, y, 500, 46, fill="#ecfdf5", stroke=C["green"])
        s.text(370, y + 28, label, 13, 400, "middle")
        s.line(620, y + 23, 660, y + 23, C["red"], dash="5 4", sw=1.5)
        s.rect(660, y + 8, 360, 30, fill="#fef2f2", stroke=C["red"], rx=6, sw=1)
        s.text(675, y + 28, deny, 12, 700, fill=C["red"], mono=True)
        if i < len(steps) - 1:
            s.line(370, y + 46, 370, y + 58, C["green"], sw=2)
    s.line(370, 558, 370, 574, C["blue"])
    s.rect(120, 574, 500, 46, fill="#eff6ff", stroke=C["blue"])
    s.text(370, 602, "ALLOW: forward to the guard (HMAC with eq key, fresh nonce)", 13, 400, "middle")
    s.text(390, 646, "GUARD  (src/equipment/guard.py) decides again; it does not trust the verifier",
           13, 700, fill=C["purple"])
    gsteps = [
        ("HMAC with the verifier-equipment key (separate from gateway keys)", "deny: forged"),
        ("Freshness, restart rule and replay, with its own nonce cache", "deny: expired, future_ts, pre_start, replay"),
        ("Register map and limits enforced a second time", "deny: not_writable, out_of_limit"),
    ]
    s.line(370, 620, 370, 656, C["purple"])
    for i, (label, deny) in enumerate(gsteps):
        y = 656 + i * 58
        s.rect(120, y, 500, 46, fill="#f5f3ff", stroke=C["purple"])
        s.text(370, y + 28, label, 13, 400, "middle")
        s.line(620, y + 23, 660, y + 23, C["red"], dash="5 4", sw=1.5)
        s.rect(660, y + 8, 360, 30, fill="#fef2f2", stroke=C["red"], rx=6, sw=1)
        s.text(675, y + 28, deny, 12, 700, fill=C["red"], mono=True)
        if i < len(gsteps) - 1:
            s.line(370, y + 46, 370, y + 58, C["purple"])
    s.line(370, 818, 370, 834, C["purple"])
    s.rect(120, 834, 500, 46, fill="#eff6ff", stroke=C["blue"])
    s.text(370, 862, "ALLOW: Modbus FC6 write to the PLC emulator (loopback only)", 13, 400, "middle")
    s.line(370, 880, 370, 896, C["blue"])
    s.rect(120, 896, 500, 46, fill="#f9fafb", stroke=C["gray"])
    s.text(370, 924, "Reply to the gateway: {decision, reason}. Both logs record the decision.", 13, 400, "middle")
    s.text(120, 968, "Forwarding failures become denials: equipment_unreachable, unknown_outcome, equipment_busy,",
           12, 400, fill=MUTED)
    s.text(120, 988, "equipment_error, or equipment_refused:<guard reason>.", 12, 400, fill=MUTED)
    s.text(120, 1012, "Before the checks: too_large (line over 4096 bytes), rate_limited (per source 50/s, burst 100;",
           12, 400, fill=MUTED)
    s.text(120, 1030, "global 200/s, burst 400) and connection caps (32 in total, 8 per source).", 12, 400, fill=MUTED)
    s.save("write-path.svg")


def telemetry():
    s = Svg(1300, 430)
    s.text(650, 38, "Control room data path (read-only)", 24, 700, "middle")
    s.text(650, 62, "Every number on the page comes from the verifier log. The page never sends a command.",
           13, 400, "middle", MUTED)
    boxes = [
        ("verifier.jsonl", ["one line per decision", "holds raw nonce and gw_id"], C["gray"]),
        ("Tailer", ["byte offset kept", "partial last line held", "restarts if file shrinks"], C["ink"]),
        ("normalize()", ["drops the MAC", "nonce becomes 8-char hash", "types and ranges checked"], C["ink"]),
        ("Aggregator", ["totals and reasons", "verified vs claimed, bounded", "last 500 events kept"], C["ink"]),
        ("HTTP API", ["GET /api/summary", "GET /api/events?limit=N", "rate limit 20 requests/s"], C["blue"]),
        ("Browser page", ["textContent only", "summary polled every 2 s", "live feed via EventSource"], C["blue"]),
    ]
    for i, (title, lines, color) in enumerate(boxes):
        x = 30 + i * 210
        s.rect(x, 96, 180, 140, fill="#ffffff", stroke=color, sw=2, rx=10)
        s.text(x + 90, 124, title, 15, 700, "middle")
        for j, line in enumerate(lines):
            s.text(x + 90, 148 + j * 20, line, 12, 400, "middle", MUTED)
        if i < len(boxes) - 1:
            s.line(x + 180, 166, x + 210, 166, C["ink"])
    s.rect(660, 276, 180, 80, fill="#ffffff", stroke=C["blue"], rx=10)
    s.text(750, 302, "SSE /api/stream", 14, 700, "middle")
    s.text(750, 320, "max 5 clients", 12, 400, "middle", MUTED)
    s.text(750, 338, "256-slot queue each", 12, 400, "middle", MUTED)
    s.line(750, 236, 750, 276, C["ink"])
    s.text(758, 262, "new events", 11, 400, fill=MUTED)
    s.rect(450, 276, 180, 80, fill="#ffffff", stroke=C["gray"], rx=10)
    s.text(540, 302, "Device probe", 14, 700, "middle")
    s.text(540, 320, "TCP connect to PLC port", 12, 400, "middle", MUTED)
    s.text(540, 338, "every 2 s, sends no bytes", 12, 400, "middle", MUTED)
    s.path("M 540 276 L 540 256 L 690 256 L 690 236", C["gray"])
    s.path("M 840 316 L 1170 316 L 1170 236", C["blue"])
    s.text(905, 336, "live feed (text only)", 12, 400, fill=C["blue"])
    s.text(650, 392, "Read-only: nothing on this page writes to the verifier, the guard or the PLC.",
           13, 400, "middle", MUTED)
    s.text(650, 412, "MAC, keys and raw nonces never leave the server.", 13, 400, "middle", MUTED)
    s.save("telemetry.svg")


def wireframe():
    s = Svg(1200, 830)
    s.text(600, 36, "Control room: page layout (wireframe, not a screenshot)", 22, 700, "middle")
    s.text(600, 60, "Matches ui/static/index.html. Numbers are example values from one verification run (48 requests).",
           13, 400, "middle", MUTED)
    s.rect(30, 78, 1140, 56, fill="#111827", stroke="#111827", rx=10)
    s.text(52, 112, "ZTAC Control Room", 20, 700, fill="#ffffff")
    s.text(1150, 112, "Read-only  |  127.0.0.1 only  |  Phase 1  |  data current", 13, 400, "end", C["light"])
    cards = [("Total requests", "48", INK), ("Allowed", "41", C["green"]), ("Denied", "7", C["red"]),
             ("Active gateways (30 s)", "--", INK), ("Device plc-1", "online", C["green"]),
             ("Live feed", "live", C["green"])]
    for i, (label, value, color) in enumerate(cards):
        x = 30 + i * 192
        s.rect(x, 152, 180, 88, fill="#ffffff", stroke="#d1d5db", rx=10)
        s.text(x + 14, 178, label, 12, 400, fill=MUTED)
        s.text(x + 14, 220, value, 26, 700, fill=color)
    panels = [
        (30, "Decisions by reason", [("ok", "41"), ("replay", "3"), ("out_of_limit", "2"), ("forged", "2")]),
        (415, "Gateways (verified identity)", [("gw1", "21 requests"), ("gw2", "14 requests"), ("gw3", "11 requests")]),
        (800, "Claimed identities (unverified)", [("gw1", "1 request"), ("gw3", "1 request")]),
    ]
    for x, title, rows in panels:
        s.rect(x, 258, 370, 186, fill="#ffffff", stroke="#d1d5db", rx=10)
        s.text(x + 16, 284, title, 14, 700)
        for j, (k, v) in enumerate(rows):
            y = 312 + j * 28
            s.text(x + 16, y, k, 13, 400, mono=True)
            s.text(x + 354, y, v, 13, 600, "end")
    s.rect(30, 462, 1140, 330, fill="#ffffff", stroke="#d1d5db", rx=10)
    s.text(46, 490, "Live requests, newest first (example rows from a verification run)", 14, 700)
    cols = [("Time (UTC)", 46), ("Gateway", 250), ("Identity", 335), ("Device", 490), ("Op", 575),
            ("Address", 640), ("Value", 725), ("Decision", 800), ("Reason", 895), ("Nonce ref", 1020)]
    for name, x in cols:
        s.text(x, 520, name, 12, 700, fill=MUTED)
    rows = [
        ["2026-12-26T08:20:28Z", "gw1", "verified", "plc-1", "write", "0", "9", "allow", "ok", "5cd5f3ee"],
        ["2026-12-26T08:20:28Z", "gw1", "CLAIMED", "plc-1", "write", "0", "3", "deny", "forged", "8d57be79"],
        ["2026-12-26T08:20:28Z", "gw2", "verified", "plc-1", "write", "0", "1", "allow", "ok", "50f446f0"],
        ["2026-12-26T08:20:27Z", "gw1", "verified", "plc-1", "write", "0", "6", "allow", "ok", "f374aee2"],
        ["2026-12-26T08:20:27Z", "gw1", "verified", "plc-1", "write", "0", "7", "allow", "ok", "c5ee8018"],
    ]
    for r, row in enumerate(rows):
        y = 548 + r * 40
        if row[2] == "CLAIMED":
            s.rect(40, y - 18, 1120, 30, fill="#fee2e2", stroke="#fee2e2", rx=4, sw=1)
        for (name, x), cell in zip(cols, row):
            color = C["red"] if cell in ("CLAIMED", "deny", "forged") else (C["green"] if cell in ("verified", "allow") else INK)
            s.text(x, y, cell, 12, 400, fill=color, mono=True)
    s.text(600, 812, "Wireframe drawn from the page structure in ui/static/index.html. For slides, take a real screenshot.",
           13, 400, "middle", MUTED)
    s.save("control-room-wireframe.svg")


def roadmap():
    s = Svg(1200, 620)
    s.text(600, 36, "Status map: what is verified, what is recorded, what is next", 22, 700, "middle")
    s.text(600, 60, "Each card names its evidence. Nothing is marked VERIFIED unless it was re-run in this snapshot.",
           13, 400, "middle", MUTED)
    items = [
        ("P1: control room and lab", "74 tests, 15 end-to-end checks, nmap and tcpdump evidence", "VERIFIED"),
        ("S1 steps 1-5: code and tests", "replay restart, allowlist, forwarding, limits, PLC guard", "VERIFIED"),
        ("Sprint 2.1: tank model", "13 unit tests; fill to 100 % in 11.00 s, drain in 100.10 s", "VERIFIED"),
        ("S1 Containernet system run (13 checks)", "topology v2.8, needs Docker and Containernet to re-run", "RECORDED"),
        ("Gateway core", "gateway_core.py and 15 self-tests, not in this snapshot", "RECORDED"),
        ("ML intrusion detection", "WUSTL and Edge-IIoTset results, not in this snapshot", "RECORDED"),
        ("P2: users, login, requests", "RBAC, requests through the gateway, ZAP baseline", "PLANNED"),
        ("P3: TLS and hardening", "mTLS, hash-chained audit, containers, SBOM, key rotation", "PLANNED"),
        ("S1 steps 6, 8, 9, 10", "ARP poisoning, TLS decision, audit tamper, key rotation", "PLANNED"),
        ("Ledger integration", "Besu QBFT with 4 validators, 3 contracts, web3.py", "PLANNED"),
        ("Sprint 2.2: OpenPLC", "image pull blocked, cause not diagnosed", "BLOCKED"),
        ("P4: pilot and shadow-mode ML", "pilot site acceptance; detection metrics on held-out data", "PLANNED"),
    ]
    chip = {"VERIFIED": C["green"], "RECORDED": C["blue"], "PLANNED": C["gray"], "BLOCKED": C["red"]}
    for i, (title, detail, status) in enumerate(items):
        col, row = divmod(i, 6)
        x, y = 40 + col * 580, 84 + row * 76
        s.rect(x, y, 540, 60, fill="#ffffff", stroke="#d1d5db", rx=10)
        s.text(x + 16, y + 26, title, 14, 700)
        s.text(x + 16, y + 46, detail, 12, 400, fill=MUTED)
        s.rect(x + 420, y + 16, 104, 26, fill=chip[status], stroke=chip[status], rx=13)
        s.text(x + 472, y + 34, status, 11, 700, "middle", "#ffffff")
    s.text(600, 580, "VERIFIED: re-run in this snapshot.   RECORDED: from the development record, needs a re-run.   "
                     "PLANNED: not started.   BLOCKED: waiting on a fix.", 12, 400, "middle", MUTED)
    s.save("roadmap.svg")


def test_levels():
    s = Svg(1000, 560)
    s.text(500, 36, "What is tested, and what each level proves", 22, 700, "middle")
    s.text(500, 60, "Green: re-run in this snapshot. Blue: recorded in the development record.", 13, 400, "middle", MUTED)
    levels = [
        ("Unit tests: 39 pass", "tank model, telemetry, replay restart, topology helpers", C["green"], 900),
        ("Integration tests: 35 pass", "verifier, guard, PLC allowlist, hardening, control room server", C["green"], 760),
        ("End-to-end: 15 of 15 checks", "control room totals vs raw log, stream lag, no secret or nonce leaks", C["green"], 620),
        ("Containernet system run: 13 checks", "gateway, verifier, guard and PLC under attack (topology v2.8)", C["blue"], 480),
    ]
    for i, (title, detail, color, w) in enumerate(levels):
        y = 96 + i * 100
        s.rect((1000 - w) / 2, y, w, 80, fill="#ffffff", stroke=color, sw=2.5, rx=12)
        s.text(500, y + 34, title, 17, 700, "middle")
        s.text(500, y + 58, detail, 13, 400, "middle", MUTED)
    s.text(500, 510, "Security evidence (verified in the lab): nmap port scans on loopback and the non-loopback address,",
           13, 400, "middle", MUTED)
    s.text(500, 530, "and a tcpdump capture of zone traffic.", 13, 400, "middle", MUTED)
    s.save("test-levels.svg")


def plot(s, x0, y0, w, h, pts, xmax, ticks, title, t_mark, label):
    s.text(x0, y0 - 16, title, 14, 700)
    s.rect(x0, y0, w, h, fill="#ffffff", stroke="#9ca3af", sw=1, rx=2)
    X = lambda t: x0 + t / xmax * w
    Y = lambda lv: y0 + h - lv / 100.0 * h
    for lv in (0, 25, 50, 75, 100):
        s.line(x0, Y(lv), x0 + w, Y(lv), C["light"], sw=1, arrow=False)
        s.text(x0 - 8, Y(lv) + 4, "%d" % lv, 11, 400, "end", MUTED)
    for t in ticks:
        s.line(X(t), y0 + h, X(t), y0 + h + 5, "#9ca3af", sw=1, arrow=False)
        s.text(X(t), y0 + h + 19, "%d" % t, 11, 400, "middle", MUTED)
    s.text(x0 + w / 2, y0 + h + 40, "time (s)", 12, 400, "middle", MUTED)
    s.text(x0 + w / 2, y0 + h + 60, label, 13, 700, "middle", C["red"])
    s.polyline(" ".join("%.1f,%.1f" % (X(t), Y(lv)) for t, lv in pts), C["blue"])
    s.line(X(t_mark), y0, X(t_mark), y0 + h, C["red"], dash="5 4", sw=1.5, arrow=False)


def tank_chart():
    sys.path.insert(0, str(ROOT / "src" / "plant"))
    from tank import Tank
    fill = Tank(level_pct=50.0, seed=0)
    fill.set_pump(True)
    fill.set_valve(0.0)
    fill_pts = [(fill.t_s, fill.level_pct)]
    while fill.level_pct < 100.0 and fill.t_s < 60.0:
        fill.step()
        fill_pts.append((fill.t_s, fill.level_pct))
    drain = Tank(level_pct=100.0, seed=0)
    drain.set_pump(False)
    drain.set_valve(1.0)
    drain_pts = [(drain.t_s, drain.level_pct)]
    while drain.level_pct > 0.0 and drain.t_s < 150.0:
        drain.step()
        drain_pts.append((drain.t_s, drain.level_pct))
    t_fill, t_drain = fill_pts[-1][0], drain_pts[-1][0]
    s = Svg(1000, 440)
    s.text(500, 36, "Tank model (Sprint 2.1): fill and drain", 22, 700, "middle")
    s.text(500, 60, "Computed by docs/images/make_figures.py from src/plant/tank.py (default TankParams, no sensor noise). Vertical axis: level in %.",
           13, 400, "middle", MUTED)
    plot(s, 70, 118, 380, 240, fill_pts, 12.0, [0, 2, 4, 6, 8, 10, 12],
         "Fill from 50 %, pump on, valve closed", t_fill, "reaches 100%% at %.2f s" % t_fill)
    plot(s, 550, 118, 380, 240, drain_pts, 110.0, [0, 20, 40, 60, 80, 100],
         "Drain from 100 %, pump off, valve fully open", t_drain, "reaches 0%% at %.2f s" % t_drain)
    s.save("tank-response.svg")


if __name__ == "__main__":
    architecture()
    write_path()
    telemetry()
    wireframe()
    roadmap()
    test_levels()
    tank_chart()
