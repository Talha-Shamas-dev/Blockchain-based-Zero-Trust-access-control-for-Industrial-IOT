# tests/integration/test_hardening.py
# S1 step 4 (gaps L7/L10): the work the verifier and the equipment do for a client is bounded.
# Pre-registered as T-HARD-01, 02, 03, 05 (verifier, loopback), T-EQ-03 (equipment rejected-log cap), and a wiring
# regression T-REP-01 through the server. Separate processes on loopback: verifier 15021, dead equipment port 15029.
import contextlib, importlib.util, json, socket, subprocess, sys, time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src/verifier"))
import verifier_core as vc  # noqa: E402

VER, DEAD = 15021, 15029
KEY = b"hardening-secret"


def wait_port(port, timeout=10.0):
    end = time.time() + timeout
    while time.time() < end:
        with socket.socket() as s:
            if s.connect_ex(("127.0.0.1", port)) == 0:
                return True
        time.sleep(0.2)
    return False


@contextlib.contextmanager
def verifier(tmp_path, eq_port=DEAD):
    keys = tmp_path / "keys.json"
    keys.write_text(json.dumps({"gw1": KEY.hex()}))
    eqk = tmp_path / "eq.key"
    eqk.write_text("77" * 32)
    proc = subprocess.Popen([sys.executable, str(ROOT / "src/verifier/server.py"), "--port", str(VER),
                             "--eq-port", str(eq_port), "--eq-key-file", str(eqk), "--log", str(tmp_path / "v.jsonl"), "--keys", str(keys)])
    try:
        assert wait_port(VER)
        yield proc
    finally:
        proc.terminate()
        proc.wait(timeout=5)


def ask(data):
    with socket.create_connection(("127.0.0.1", VER), timeout=5) as s:
        s.sendall(data)
        return json.loads(s.makefile("r").readline())


def test_T_HARD_01_oversized_line_refused_and_server_stays_up(tmp_path):
    with verifier(tmp_path):
        s = socket.create_connection(("127.0.0.1", VER), timeout=5)
        s.sendall(b"x" * 10000)
        assert json.loads(s.makefile("r").readline()) == {"decision": "deny", "reason": "too_large"}
        s.close()
        assert ask(b'{"not": "valid"}\n')["reason"] == "bad_request"


def test_T_HARD_02_slow_client_does_not_block_others(tmp_path):
    with verifier(tmp_path):
        slow = socket.create_connection(("127.0.0.1", VER), timeout=5)
        slow.sendall(b'{"gw_id": "gw1"')
        t0 = time.time()
        assert ask(b'{"not": "valid"}\n')["reason"] == "bad_request"
        assert time.time() - t0 < 2.0
        slow.close()


def test_T_HARD_03_rate_limit_per_source(tmp_path):
    with verifier(tmp_path):
        s = socket.create_connection(("127.0.0.1", VER), timeout=10)
        f = s.makefile("rw")
        for _ in range(300):
            f.write('{"not": "valid"}\n')
        f.flush()
        reasons = [json.loads(f.readline())["reason"] for _ in range(300)]
        s.close()
        assert reasons.count("rate_limited") >= 100
        assert reasons.count("bad_request") >= 90


def test_T_HARD_05_per_source_connection_cap(tmp_path):
    with verifier(tmp_path):
        held = []
        for _ in range(8):
            c = socket.create_connection(("127.0.0.1", VER), timeout=5)
            c.sendall(b'{"gw_id": "gw1"')          # holds a slot without finishing a line
            held.append(c)
            time.sleep(0.05)
        time.sleep(0.2)
        ninth = socket.create_connection(("127.0.0.1", VER), timeout=5)
        ninth.sendall(b'{"not": "valid"}\n')
        assert json.loads(ninth.makefile("r").readline())["reason"] == "busy"
        ninth.close()
        for c in held:
            c.close()
        time.sleep(0.5)
        assert ask(b'{"not": "valid"}\n')["reason"] == "bad_request"


def test_T_REP_01_wiring_pre_start_then_forward(tmp_path):
    old = vc.make_message("gw1", KEY, "wire-old", time.time(), 1, 0, 5)   # created before the server starts
    with verifier(tmp_path):
        assert ask((json.dumps(old) + "\n").encode()) == {"decision": "deny", "reason": "pre_start"}
        time.sleep(vc.MAX_FUTURE_S + 1)                                   # warm-up, from when the port is up
        new = vc.make_message("gw1", KEY, "wire-new", time.time(), 1, 0, 5)
        assert ask((json.dumps(new) + "\n").encode()) == {"decision": "deny", "reason": "equipment_unreachable"}


def test_T_EQ_03_rejected_log_is_capped(tmp_path):
    spec = importlib.util.spec_from_file_location("equipment_server", ROOT / "src/equipment/server.py")
    eqs = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(eqs)
    eqs.MAX_REJECT_LINES = 3
    srv = eqs.EquipmentServer(("127.0.0.1", 0), str(tmp_path / "eq.jsonl"), ["127.0.0.2"])
    try:
        for _ in range(5):
            srv.log_rejected("10.9.9.9")
        assert (tmp_path / "eq.jsonl.rejected.jsonl").read_text().count("rejected_src") == 3
        assert srv.rejected_suppressed == 2
    finally:
        srv.server_close()
