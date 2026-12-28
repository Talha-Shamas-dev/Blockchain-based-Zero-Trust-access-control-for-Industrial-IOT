# tests/unit/test_topo_helpers.py
# Host-side tests for sim/topo_helpers.py: argument quoting, detached logging, key-file writing, JSON parsing.
import json
import shlex
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "sim"))
import topo_helpers as th


def test_parse_last_json_ignores_noise():
    out = 'warning: something\nTraceback (fake)\n{"decision": "allow", "reason": "ok"}\n'
    assert th.parse_last_json(out) == {"decision": "allow", "reason": "ok"}


def test_parse_last_json_reports_missing_json():
    assert th.parse_last_json("no json here\n")["error"] == "no_json"


def test_count_json_lines_counts_only_json_records():
    text = 'noise\n{"a": 1}\n{"b": 2}\nplain line\n'
    assert th.count_json_lines(text) == 2


def test_client_cmd_round_trips_arguments_with_spaces_and_quotes():
    args = ["signed", "10.0.1.20", "5021", "gw 1", "it's"]
    cmd = th.client_cmd("/app/src/verifier/client.py", args)
    tokens = shlex.split(cmd)
    assert tokens[:2] == ["python3", "/app/src/verifier/client.py"]
    assert tokens[2:] == args


def test_server_cmd_runs_detached_and_logs_output(tmp_path):
    log = tmp_path / "srv.log"
    argv = ["python3", "-c", "import sys, time; print('HELLO', sys.argv[1], flush=True); time.sleep(3)", "a b'c"]
    subprocess.run(["sh", "-c", th.server_cmd(argv, str(log))], check=True, timeout=10)
    deadline = time.time() + 5
    while time.time() < deadline:
        if log.exists() and "HELLO a b'c" in log.read_text():
            break
        time.sleep(0.1)
    assert "HELLO a b'c" in log.read_text()


def test_keys_write_cmd_round_trips_json(tmp_path):
    keys = {"gw1": "ab" * 32, "weird": "x'y\"z"}
    target = tmp_path / "keys.json"
    subprocess.run(["sh", "-c", th.keys_write_cmd(str(target), json.dumps(keys))], check=True, timeout=10)
    assert json.loads(target.read_text()) == keys
