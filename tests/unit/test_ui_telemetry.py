import json
import socket
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "ui"))
import telemetry as tm  # noqa: E402


def rec(**kw):
    base = {"ts": 1700000000.0, "decision": "allow", "reason": "ok", "gw_id": "gw1",
            "nonce": "nonce-secret-1", "addr": 0, "value": 5}
    base.update(kw)
    return base


def test_tailer_handles_partial_lines_and_truncation(tmp_path):
    p = tmp_path / "v.jsonl"
    t = tm.Tailer(str(p))
    assert t.read_new() == []                      # file does not exist yet
    p.write_text('{"a": 1}\n{"b"')                 # second record is still being written
    assert t.read_new() == [{"a": 1}]
    with open(p, "a") as f:
        f.write(': 2}\n')
    assert t.read_new() == [{"b": 2}]
    p.write_text('{"c": 3}\n')                     # truncated, as after a rotation
    assert t.read_new() == [{"c": 3}]


def test_tailer_counts_bad_lines(tmp_path):
    p = tmp_path / "v.jsonl"
    p.write_text('not json\n[1,2]\n{"ok": 1}\n')
    t = tm.Tailer(str(p))
    assert t.read_new() == [{"ok": 1}]
    assert t.bad_lines == 2


def test_normalize_drops_mac_and_hashes_nonce():
    ev = tm.normalize(rec(mac="ab" * 32))
    text = json.dumps(ev)
    assert "mac" not in ev
    assert "nonce-secret-1" not in text            # the raw nonce never reaches the feed
    assert len(ev["nonce_ref"]) == 8
    assert ev["gateway_verified"] is True and ev["device"] == "plc-1" and ev["op"] == "write"


def test_forged_identity_is_claimed_not_verified():
    ev = tm.normalize(rec(reason="forged", decision="deny", gw_id="gw9"))
    assert ev["gateway"] == "gw9" and ev["gateway_verified"] is False


def test_policy_denial_keeps_verified_identity():
    ev = tm.normalize(rec(reason="out_of_limit", decision="deny"))
    assert ev["gateway_verified"] is True and ev["decision"] == "deny"


def test_bad_values_are_sanitised():
    ev = tm.normalize({"ts": 1e30, "decision": "maybe", "reason": "x" * 500, "gw_id": "g" * 200,
                       "nonce": "n", "addr": True, "value": 70000})
    assert ev["ts"] == 0.0 and ev["iso"] is None
    assert ev["decision"] == "deny"                # an unknown decision fails closed
    assert ev["reason"] == "unknown"               # an oversized reason is rejected
    assert ev["gateway"] is None                   # an oversized id is rejected
    assert ev["addr"] is None and ev["value"] is None


def test_aggregator_totals_reasons_and_active_gateways():
    agg = tm.Aggregator(window_s=30)
    agg.add(tm.normalize(rec(ts=100.0)))
    agg.add(tm.normalize(rec(ts=100.0, reason="out_of_limit", decision="deny", nonce="b")))
    agg.add(tm.normalize(rec(ts=100.0, reason="forged", decision="deny", gw_id="gw7", nonce="c")))
    s = agg.summary(now=101.0)
    assert (s["total"], s["allowed"], s["denied"]) == (3, 1, 2)
    assert s["reasons"] == {"ok": 1, "out_of_limit": 1, "forged": 1}
    assert s["gateways_active"] == ["gw1"]
    assert s["claimed"] == {"gw7": 1}
    assert s["gateways"]["gw1"]["requests"] == 2
    assert agg.summary(now=500.0)["gateways_active"] == []      # outside the 30 s window


def test_aggregator_bounds_claimed_identities():
    agg = tm.Aggregator()
    for i in range(tm.MAX_CLAIMED + 20):
        agg.add(tm.normalize(rec(reason="forged", decision="deny", gw_id="id%d" % i, nonce=str(i))))
    claimed = agg.summary(now=1.0)["claimed"]
    assert len(claimed) <= tm.MAX_CLAIMED + 1      # the extra ids share one bucket
    assert claimed[tm.OTHER] == 20


def test_probe_reports_closed_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    assert tm.probe("127.0.0.1", port, timeout=0.3) is False
