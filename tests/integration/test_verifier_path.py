# tests/integration/test_verifier_path.py (v2, S1 step 5 part B)
# The verifier in front of the PLC guard, and the guard in front of the PLC emulator (separate processes, loopback).
# T-VER-01..04: as before, the path now runs through the guard. T-VER-05: guard down, equipment_unreachable.
# T-VER-06: a verifier with the wrong equipment key is refused by the guard. T-VER-07: two legitimate writes with
# different nonces are both written (every forward carries a fresh nonce).
import json, socket, subprocess, sys, time
from pathlib import Path

import pytest
from pymodbus.client import ModbusTcpClient

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src/verifier"))
import verifier_core as vc  # noqa: E402

PLC_PORT, GUARD_PORT, VER_PORT, DEAD_PORT = 5020, 5030, 5021, 5029
SECRET = b"gw1-integration-secret"
EQ_KEY = "44" * 32
WRONG_EQ_KEY = "55" * 32


def wait_port(port, timeout=10.0):
    end = time.time() + timeout
    while time.time() < end:
        with socket.socket() as s:
            if s.connect_ex(("127.0.0.1", port)) == 0:
                return True
        time.sleep(0.2)
    return False


def start(args):
    return subprocess.Popen([sys.executable] + [str(a) for a in args])


def write_gateway_keys(tmp_path):
    keys = tmp_path / "keys.json"
    keys.write_text(json.dumps({"gw1": SECRET.hex()}))
    return keys


def start_verifier(tmp_path, keys, eq_key_file, guard_port):
    return start([ROOT / "src/verifier/server.py", "--port", VER_PORT, "--eq-port", guard_port,
                  "--eq-key-file", eq_key_file, "--log", tmp_path / "verifier.jsonl", "--keys", keys])


def send(msg, port=VER_PORT):
    with socket.create_connection(("127.0.0.1", port), timeout=10) as s:
        s.sendall((json.dumps(msg) + "\n").encode())
        return json.loads(s.makefile("r").readline())


def plc_register(addr=0):
    c = ModbusTcpClient("127.0.0.1", port=PLC_PORT)
    assert c.connect()
    try:
        return c.read_holding_registers(addr, count=1, device_id=1).registers[0]
    finally:
        c.close()


@pytest.fixture
def stack(tmp_path):
    keys = write_gateway_keys(tmp_path)
    eq_key = tmp_path / "eq.key"
    eq_key.write_text(EQ_KEY)
    plc_log = tmp_path / "plc.jsonl"
    plc = start([ROOT / "src/equipment/server.py", "--port", PLC_PORT, "--log", plc_log])
    guard = start([ROOT / "src/equipment/guard.py", "--port", GUARD_PORT, "--plc-port", PLC_PORT,
                   "--key-file", eq_key, "--log", tmp_path / "guard.jsonl"])
    ver = start_verifier(tmp_path, keys, eq_key, GUARD_PORT)
    try:
        assert wait_port(PLC_PORT) and wait_port(GUARD_PORT) and wait_port(VER_PORT)
        time.sleep(vc.MAX_FUTURE_S + 1)   # restart warm-up of the verifier and the guard
        yield {"plc_log": plc_log}
    finally:
        for p in (ver, guard, plc):
            p.terminate()
            p.wait(timeout=5)


def test_T_VER_01_valid_command_reaches_plc_through_the_guard(stack):
    m = vc.make_message("gw1", SECRET, "n-valid", time.time(), 1, 0, 5)
    assert send(m) == {"decision": "allow", "reason": "ok"}
    assert plc_register(0) == 5


def test_T_VER_02_tampered_command_never_reaches_plc(stack):
    m = vc.make_message("gw1", SECRET, "n-tamper", time.time(), 1, 0, 5)
    m["value"] = 9
    assert send(m) == {"decision": "deny", "reason": "forged"}
    assert plc_register(0) == 0


def test_T_VER_03_replay_denied_and_written_once(stack):
    m = vc.make_message("gw1", SECRET, "n-replay", time.time(), 1, 0, 4)
    assert send(m)["decision"] == "allow"
    assert send(m) == {"decision": "deny", "reason": "replay"}
    assert plc_register(0) == 4
    assert len(stack["plc_log"].read_text().splitlines()) == 1


def test_T_VER_04_out_of_limit_never_reaches_plc(stack):
    m = vc.make_message("gw1", SECRET, "n-limit", time.time(), 1, 0, 50)
    assert send(m) == {"decision": "deny", "reason": "out_of_limit"}
    assert plc_register(0) == 0


def test_T_VER_05_guard_down_fails_closed(tmp_path):
    keys = write_gateway_keys(tmp_path)
    eq_key = tmp_path / "eq.key"
    eq_key.write_text(EQ_KEY)
    ver = start_verifier(tmp_path, keys, eq_key, DEAD_PORT)
    try:
        assert wait_port(VER_PORT)
        time.sleep(vc.MAX_FUTURE_S + 1)
        m = vc.make_message("gw1", SECRET, "n-down", time.time(), 1, 0, 5)
        assert send(m) == {"decision": "deny", "reason": "equipment_unreachable"}
    finally:
        ver.terminate()
        ver.wait(timeout=5)


def test_T_VER_06_verifier_with_wrong_equipment_key_is_refused_by_guard(tmp_path):
    keys = write_gateway_keys(tmp_path)
    good = tmp_path / "eq.key"
    good.write_text(EQ_KEY)
    bad = tmp_path / "eq_bad.key"
    bad.write_text(WRONG_EQ_KEY)
    plc = start([ROOT / "src/equipment/server.py", "--port", PLC_PORT, "--log", tmp_path / "plc.jsonl"])
    guard = start([ROOT / "src/equipment/guard.py", "--port", GUARD_PORT, "--plc-port", PLC_PORT,
                   "--key-file", good, "--log", tmp_path / "guard.jsonl"])
    ver = start_verifier(tmp_path, keys, bad, GUARD_PORT)
    try:
        assert wait_port(PLC_PORT) and wait_port(GUARD_PORT) and wait_port(VER_PORT)
        time.sleep(vc.MAX_FUTURE_S + 1)
        m = vc.make_message("gw1", SECRET, "n-wrongkey", time.time(), 1, 0, 5)
        assert send(m) == {"decision": "deny", "reason": "equipment_refused:forged"}
        assert plc_register(0) == 0
    finally:
        for p in (ver, guard, plc):
            p.terminate()
            p.wait(timeout=5)


def test_T_VER_07_forwarded_writes_use_fresh_nonces(stack):
    a = vc.make_message("gw1", SECRET, "n-a", time.time(), 1, 0, 2)
    b = vc.make_message("gw1", SECRET, "n-b", time.time(), 1, 0, 3)
    assert send(a) == {"decision": "allow", "reason": "ok"}
    assert send(b) == {"decision": "allow", "reason": "ok"}
    assert plc_register(0) == 3
