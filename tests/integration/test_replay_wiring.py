# tests/integration/test_replay_wiring.py (v2, S1 step 5 part B)
# S1 step 1, process-level wiring check (T-REP-01) through the verifier server: a command created before its start is
# refused with pre_start; after warm-up a fresh command passes verification and is forwarded. The guard port is dead
# here, so the forwarded command answers equipment_unreachable.
import json, socket, subprocess, sys, time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src/verifier"))
import verifier_core as vc  # noqa: E402

VER, DEAD = 15021, 15029
KEY = b"wiring-secret"
EQ_KEY = "66" * 32


def port_ready(port, timeout=10.0):
    end = time.time() + timeout
    while time.time() < end:
        with socket.socket() as s:
            if s.connect_ex(("127.0.0.1", port)) == 0:
                return True
        time.sleep(0.2)
    return False


def ask(m):
    with socket.create_connection(("127.0.0.1", VER), timeout=5) as s:
        s.sendall((json.dumps(m) + "\n").encode())
        return json.loads(s.makefile("r").readline())


def test_T_REP_01_wiring_pre_start_then_forward(tmp_path):
    keys = tmp_path / "keys.json"
    keys.write_text(json.dumps({"gw1": KEY.hex()}))
    eq_key = tmp_path / "eq.key"
    eq_key.write_text(EQ_KEY)
    old = vc.make_message("gw1", KEY, "wire-old", time.time(), 1, 0, 5)   # created BEFORE the server starts
    proc = subprocess.Popen([sys.executable, str(ROOT / "src/verifier/server.py"), "--port", str(VER),
                             "--eq-port", str(DEAD), "--eq-key-file", str(eq_key),
                             "--log", str(tmp_path / "wv.jsonl"), "--keys", str(keys)])
    try:
        assert port_ready(VER)
        assert ask(old) == {"decision": "deny", "reason": "pre_start"}
        time.sleep(vc.MAX_FUTURE_S + 1)                                   # warm-up, from when the port is up
        new = vc.make_message("gw1", KEY, "wire-new", time.time(), 1, 0, 5)
        assert ask(new) == {"decision": "deny", "reason": "equipment_unreachable"}
    finally:
        proc.terminate()
        proc.wait(timeout=5)
