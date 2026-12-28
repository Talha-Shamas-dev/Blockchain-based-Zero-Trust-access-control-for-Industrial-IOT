import http.client
import importlib.util
import json
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location("ztac_ui_server", ROOT / "ui" / "server.py")
srv = importlib.util.module_from_spec(_spec)          # unique module name, so no clash with other tests
_spec.loader.exec_module(srv)


@pytest.fixture
def ui(tmp_path):
    log = tmp_path / "verifier.jsonl"
    log.write_text("")
    httpd = srv.make_server("127.0.0.1", 0, str(log), plc=("127.0.0.1", 1))   # port 1 is closed: device shows offline
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    port = httpd.server_address[1]
    yield {"base": "http://127.0.0.1:%d" % port, "port": port, "log": log}
    httpd.state.stop.set()
    httpd.shutdown()
    httpd.server_close()


def get(url):
    try:
        with urllib.request.urlopen(url, timeout=5) as r:
            return r.status, dict(r.headers), r.read()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read()


def test_index_and_security_headers(ui):
    status, headers, body = get(ui["base"] + "/")
    assert status == 200 and b"ZTAC Control Room" in body
    assert headers["X-Content-Type-Options"] == "nosniff"
    assert headers["X-Frame-Options"] == "DENY"
    assert headers["Referrer-Policy"] == "no-referrer"
    assert headers["Cache-Control"] == "no-store"
    assert "ZTAC" not in headers.get("Server", "") and "/" not in headers.get("Server", "")   # F-02
    assert "default-src 'self'" in headers["Content-Security-Policy"]
    assert "frame-ancestors 'none'" in headers["Content-Security-Policy"]


def test_summary_is_json_with_expected_keys(ui):
    status, headers, body = get(ui["base"] + "/api/summary")
    data = json.loads(body)
    assert status == 200 and headers["Content-Type"].startswith("application/json")
    for key in ("total", "allowed", "denied", "reasons", "gateways_active", "gateways", "claimed", "device"):
        assert key in data
    assert data["device"]["up"] in (None, False)


def test_events_parameter_validation(ui):
    assert get(ui["base"] + "/api/events?limit=abc")[0] == 400
    assert get(ui["base"] + "/api/events?limit=999")[0] == 400
    assert get(ui["base"] + "/api/events?limit=0")[0] == 400
    assert get(ui["base"] + "/api/events?limit=%C2%B2")[0] == 400     # superscript two is not ASCII
    assert get(ui["base"] + "/api/events?drop=1")[0] == 400
    assert get(ui["base"] + "/api/events?limit=5")[0] == 200


def test_other_methods_are_refused(ui):
    for method in ("POST", "PUT", "DELETE"):
        req = urllib.request.Request(ui["base"] + "/api/events", data=b"{}", method=method)
        with pytest.raises(urllib.error.HTTPError) as err:
            urllib.request.urlopen(req, timeout=5)
        assert err.value.code == 405
        assert err.value.headers["Allow"] == "GET"


def test_unknown_and_traversal_paths_are_404(ui):
    assert get(ui["base"] + "/nope")[0] == 404
    conn = http.client.HTTPConnection("127.0.0.1", ui["port"], timeout=5)
    conn.request("GET", "/static/../telemetry.py")
    assert conn.getresponse().status == 404
    conn.close()


def test_static_assets_are_whitelisted_and_text_only(ui):
    status, headers, body = get(ui["base"] + "/static/app.js")
    assert status == 200 and headers["Content-Type"].startswith("application/javascript")
    assert all(bad not in body for bad in (b".innerHTML", b"outerHTML", b"insertAdjacentHTML", b"document.write"))  # SR-10
    assert get(ui["base"] + "/static/server.py")[0] == 404


def test_api_rate_limit(ui):
    statuses = [get(ui["base"] + "/api/summary")[0] for _ in range(60)]
    assert 429 in statuses and 200 in statuses


def test_stream_pushes_new_decisions(ui):
    conn = http.client.HTTPConnection("127.0.0.1", ui["port"], timeout=5)
    conn.request("GET", "/api/stream")
    resp = conn.getresponse()
    assert resp.status == 200 and resp.getheader("Content-Type").startswith("text/event-stream")
    rec = {"ts": time.time(), "decision": "allow", "reason": "ok", "gw_id": "gw1",
           "nonce": "stream-test-nonce", "addr": 0, "value": 3}
    with open(ui["log"], "a") as f:
        f.write(json.dumps(rec) + "\n")
    payload = None
    deadline = time.time() + 5
    while time.time() < deadline and payload is None:
        line = resp.readline().decode()
        if line.startswith("data: "):
            payload = json.loads(line[len("data: "):])
    conn.close()
    assert payload is not None
    assert payload["gateway"] == "gw1" and payload["gateway_verified"] is True
    assert "stream-test-nonce" not in json.dumps(payload)


def test_stream_clients_are_capped(ui):
    conns = []
    try:
        for _ in range(srv.MAX_SSE_CLIENTS):
            c = http.client.HTTPConnection("127.0.0.1", ui["port"], timeout=5)
            c.request("GET", "/api/stream")
            r = c.getresponse()
            assert r.status == 200
            conns.append(c)
        extra = http.client.HTTPConnection("127.0.0.1", ui["port"], timeout=5)
        extra.request("GET", "/api/stream")
        assert extra.getresponse().status == 503
        extra.close()
    finally:
        for c in conns:
            c.close()


def test_non_loopback_bind_is_refused():
    with pytest.raises(ValueError):
        srv.make_server("0.0.0.0", 0, "unused.jsonl")
    with pytest.raises(SystemExit):
        srv.main(["--host", "0.0.0.0", "--port", "0"])
