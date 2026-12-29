# tests/integration/test_b1_direct_write.py
# B1: a direct Modbus write to the equipment with no gateway and no verifier in between.
# EXPECTED_BYPASS_OPEN documents the current state (True = the bypass works).
# After the verifier sits in front of the equipment and direct access is refused by the network,
# set it to False: the test then requires the direct write to be refused, and fails if the bypass is still open.
import json, socket, subprocess, sys, time
from pathlib import Path
import pytest
from pymodbus.client import ModbusTcpClient

EXPECTED_BYPASS_OPEN = True
PORT = 5020
ROOT = Path(__file__).resolve().parents[2]


def wait_port(port, timeout=10.0):
    end = time.time() + timeout
    while time.time() < end:
        with socket.socket() as s:
            if s.connect_ex(("127.0.0.1", port)) == 0:
                return True
        time.sleep(0.2)
    return False


@pytest.fixture
def equipment(tmp_path):
    log = tmp_path / "writes.jsonl"
    proc = subprocess.Popen([sys.executable, str(ROOT / "src/equipment/server.py"),
                             "--port", str(PORT), "--log", str(log)])
    try:
        assert wait_port(PORT), "equipment did not start"
        yield log
    finally:
        proc.terminate()
        proc.wait(timeout=5)


def test_b1_direct_write(equipment):
    client = ModbusTcpClient("127.0.0.1", port=PORT)
    assert client.connect(), "could not connect to equipment"
    try:
        wr = client.write_register(0, 99, device_id=1)
        accepted = not wr.isError()
        rr = client.read_holding_registers(0, count=1, device_id=1)
        value = rr.registers[0] if not rr.isError() else None
    finally:
        client.close()
    logged = [json.loads(line) for line in equipment.read_text().splitlines()] if equipment.exists() else []
    print(f"\nB1 direct write: accepted={accepted} register0={value} logged_writes={len(logged)}")
    if EXPECTED_BYPASS_OPEN:
        assert accepted and value == 99
        assert any(e["address"] == 0 and e["value"] == 99 for e in logged)
    else:
        assert not accepted and value == 0 and not logged


def test_out_of_range_address_is_refused(equipment):
    client = ModbusTcpClient("127.0.0.1", port=PORT)
    assert client.connect()
    try:
        wr = client.write_register(150, 1, device_id=1)
        assert wr.isError(), "a write outside the register map must be refused"
    finally:
        client.close()
