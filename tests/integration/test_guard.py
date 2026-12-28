# tests/integration/test_guard.py
# S1 step 5 (gap L5: IP+MAC spoofing on the equipment LAN). The PLC guard acts only on requests with a valid HMAC under
# the verifier-equipment key. Pre-registered as T-GRD-01..09. In-process servers on loopback with ephemeral ports.
import importlib.util, json, socket, threading, time
from pathlib import Path

import pytest
from pymodbus.client import ModbusTcpClient

ROOT = Path(__file__).resolve().parents[2]
KEY = bytes.fromhex("11" * 32)     # verifier-equipment key (the guard's key)
WRONG = bytes.fromhex("22" * 32)   # a key the spoofing device does not have


def load(name, rel):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


eqs = load("equipment_server", "src/equipment/server.py")
gd = load("guard", "src/equipment/guard.py")


def serve(server):
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def send(port, payload):
    data = payload if isinstance(payload, bytes) else (json.dumps(payload) + "\n").encode()
    with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
        s.sendall(data)
        return json.loads(s.makefile("r").readline())


@pytest.fixture(scope="module")
def stack(tmp_path_factory):
    d = tmp_path_factory.mktemp("guard")
    plc = serve(eqs.EquipmentServer(("127.0.0.1", 0), str(d / "plc.jsonl"), ["127.0.0.1"]))
    plc_port = plc.server_address[1]
    guard = gd.Guard(KEY, "127.0.0.1", plc_port, str(d / "guard.jsonl"), start_ts=time.time() - 100)
    gsrv = serve(gd.GuardServer(("127.0.0.1", 0), guard))

    def plc_read(addr=0):
        c = ModbusTcpClient("127.0.0.1", port=plc_port)
        assert c.connect()
        try:
            return c.read_holding_registers(addr, count=1, device_id=1).registers[0]
        finally:
            c.close()

    yield {"guard_port": gsrv.server_address[1], "plc_port": plc_port, "plc_read": plc_read}
    gsrv.shutdown()
    gsrv.server_close()
    plc.shutdown()
    plc.server_close()


def test_T_GRD_01_valid_signed_write_reaches_plc(stack):
    m = gd.make_request(KEY, "write", 0, 7, 1, "g-01", time.time())
    assert send(stack["guard_port"], m) == {"ok": True, "value": 7}
    assert stack["plc_read"](0) == 7


def test_T_GRD_02_device_without_key_is_refused(stack):
    # the device copies the verifier's IP and MAC, but it cannot produce the verifier-equipment key
    m = gd.make_request(WRONG, "write", 0, 9, 1, "g-02", time.time())
    assert send(stack["guard_port"], m) == {"ok": False, "reason": "forged"}
    assert stack["plc_read"](0) == 7


def test_T_GRD_03_tampered_value_is_refused(stack):
    m = gd.make_request(KEY, "write", 0, 5, 1, "g-03", time.time())
    m["value"] = 9
    assert send(stack["guard_port"], m) == {"ok": False, "reason": "forged"}
    assert stack["plc_read"](0) == 7


def test_T_GRD_04_replay_is_refused(stack):
    m = gd.make_request(KEY, "write", 0, 6, 1, "g-04", time.time())
    assert send(stack["guard_port"], m) == {"ok": True, "value": 6}
    assert send(stack["guard_port"], m) == {"ok": False, "reason": "replay"}
    assert stack["plc_read"](0) == 6


def test_T_GRD_05_request_from_before_a_guard_restart_is_refused(stack):
    m = gd.make_request(KEY, "write", 0, 4, 1, "g-05", time.time())   # created before the new guard starts
    guard = gd.Guard(KEY, "127.0.0.1", stack["plc_port"], None, start_ts=time.time())
    srv = serve(gd.GuardServer(("127.0.0.1", 0), guard))
    try:
        assert send(srv.server_address[1], m) == {"ok": False, "reason": "pre_start"}
        assert stack["plc_read"](0) == 6
    finally:
        srv.shutdown()
        srv.server_close()


def test_T_GRD_06_policy_holds_even_with_the_key(stack):
    # a compromised verifier holds the key; the guard still refuses writes outside the register map and the limits
    bad_addr = gd.make_request(KEY, "write", 5, 1, 1, "g-06a", time.time())
    bad_value = gd.make_request(KEY, "write", 0, 50, 1, "g-06b", time.time())
    assert send(stack["guard_port"], bad_addr) == {"ok": False, "reason": "not_writable"}
    assert send(stack["guard_port"], bad_value) == {"ok": False, "reason": "out_of_limit"}
    assert stack["plc_read"](0) == 6


def test_T_GRD_07_reads_need_the_key(stack):
    ok = gd.make_request(KEY, "read", 0, None, 1, "g-07a", time.time())
    assert send(stack["guard_port"], ok) == {"ok": True, "value": 6}
    bad = gd.make_request(WRONG, "read", 0, None, 1, "g-07b", time.time())
    assert send(stack["guard_port"], bad) == {"ok": False, "reason": "forged"}


def test_T_GRD_08_plc_down_is_reported_as_failure(stack):
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    dead = s.getsockname()[1]
    s.close()
    guard = gd.Guard(KEY, "127.0.0.1", dead, None, start_ts=time.time() - 100)
    m = gd.make_request(KEY, "write", 0, 3, 1, "g-08", time.time())
    assert guard.decide((json.dumps(m) + "\n").encode(), time.time()) == {"ok": False, "reason": "plc_unreachable"}


def test_T_GRD_09_oversized_line_is_refused(stack):
    assert send(stack["guard_port"], b"x" * 10000) == {"ok": False, "reason": "too_large"}
