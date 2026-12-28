# tests/integration/test_equipment_allowlist.py
# S1 step 2 (gaps L4/L5 at IP level): the equipment serves Modbus only to its allowed sources.
# T-EQ-01: a non-allowed source gets no reply and causes no write; an allowed source gets its write echoed.
# T-EQ-02: the Modbus subset that the verifier and the tests rely on still behaves (pymodbus client).
import socket, struct, subprocess, sys, time
from pathlib import Path

from pymodbus.client import ModbusTcpClient

ROOT = Path(__file__).resolve().parents[2]
EQ = 15020


def wait_port(port, timeout=10.0):
    end = time.time() + timeout
    while time.time() < end:
        with socket.socket() as s:
            if s.connect_ex(("127.0.0.1", port)) == 0:
                return True
        time.sleep(0.2)
    return False


def allowed_client():
    a = socket.socket()
    a.bind(("127.0.0.2", 0))                 # source 127.0.0.2: the allowlist entry used by T-EQ-01
    a.settimeout(5)
    a.connect(("127.0.0.1", EQ))
    return a


def wait_allowed(timeout=10.0):
    end = time.time() + timeout
    while time.time() < end:
        try:
            allowed_client().close()
            return True
        except OSError:
            time.sleep(0.2)
    return False


def start(args):
    return subprocess.Popen([sys.executable] + [str(a) for a in args])


def fc6_frame(addr, value, unit=1):
    return struct.pack(">HHHB", 1, 0, 6, unit) + struct.pack(">BHH", 6, addr, value)


def fc3_frame(addr, qty=1, unit=1):
    return struct.pack(">HHHB", 1, 0, 6, unit) + struct.pack(">BHH", 3, addr, qty)


def test_T_EQ_01_only_allowed_sources_are_served(tmp_path):
    log = tmp_path / "eq.jsonl"
    eq = start([ROOT / "src/equipment/server.py", "--port", EQ, "--log", log, "--allow-src", "127.0.0.2"])
    try:
        assert wait_allowed()
        # 1) source 127.0.0.1 is not allowed: no reply, and the write must not land
        s = socket.create_connection(("127.0.0.1", EQ), timeout=5)
        s.sendall(fc6_frame(4, 11))
        try:
            got = s.recv(1024)
        except ConnectionResetError:
            got = b""
        s.close()
        assert got == b""
        # 2) source 127.0.0.2 is allowed: its write is echoed, and register 4 (rejected write) is still 0
        a = allowed_client()
        a.sendall(fc6_frame(3, 42))
        assert a.recv(1024)[7:] == bytes([6, 0, 3, 0, 42])
        a.sendall(fc3_frame(4))
        assert struct.unpack(">H", a.recv(1024)[9:11])[0] == 0
        a.close()
        assert len(log.read_text().splitlines()) == 1
        assert (tmp_path / "eq.jsonl.rejected.jsonl").read_text().count("rejected_src") == 1
    finally:
        eq.terminate()
        eq.wait(timeout=5)


def test_T_EQ_02_modbus_subset_unchanged(tmp_path):
    eq = start([ROOT / "src/equipment/server.py", "--port", EQ, "--log", tmp_path / "eq.jsonl"])
    try:
        assert wait_port(EQ)
        c = ModbusTcpClient("127.0.0.1", port=EQ)
        assert c.connect()
        try:
            assert not c.write_register(0, 7, device_id=1).isError()
            assert c.read_holding_registers(0, count=1, device_id=1).registers == [7]
            assert c.write_register(500, 1, device_id=1).isError()          # address beyond N_REGISTERS
            # 101 registers: above the server's 100 but within the pymodbus client limit (125), so the
            # refusal must come from the server (illegal data address), not from the client library
            assert c.read_holding_registers(0, count=101, device_id=1).isError()
        finally:
            c.close()
    finally:
        eq.terminate()
        eq.wait(timeout=5)
