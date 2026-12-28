#!/usr/bin/env python3
# ui/lab_up.py: starts the lab on loopback as three processes: PLC emulator, PLC guard, verifier.
# Fresh keys go to runtime/ (git-ignored, mode 0600). The logs the control room reads are in runtime/.
# Ctrl+C or SIGTERM stops all three.
import json
import os
import secrets
import signal
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RUN = ROOT / "runtime"
PLC_PORT, GUARD_PORT, VER_PORT = 5020, 5030, 5021
GATEWAYS = ("gw1", "gw2", "gw3")
VC_PATH = ROOT / "src" / "verifier" / "verifier_core.py"
if not VC_PATH.exists():
    sys.exit("missing %s: run this from a full checkout of the repository (src/ is needed)" % VC_PATH)
sys.path.insert(0, str(ROOT / "src" / "verifier"))
import verifier_core as vc  # noqa: E402


def _stop(signum, frame):
    raise KeyboardInterrupt


def start(name, script, *args):
    err = open(RUN / (name + ".err"), "w")
    return subprocess.Popen([sys.executable, str(ROOT / script)] + [str(a) for a in args],
                            stdout=subprocess.DEVNULL, stderr=err)


def check_alive(procs):
    for name, p in procs:
        if p.poll() is not None:
            raise RuntimeError("%s exited with code %s (see runtime/%s.err)" % (name, p.returncode, name))


def main():
    signal.signal(signal.SIGTERM, _stop)
    RUN.mkdir(exist_ok=True)
    for name in ("verifier.jsonl", "guard.jsonl", "plc_writes.jsonl"):
        (RUN / name).unlink(missing_ok=True)
    keys = {gw: secrets.token_hex(32) for gw in GATEWAYS}
    for path, text in ((RUN / "keys.json", json.dumps(keys)), (RUN / "eq.key", secrets.token_hex(32))):
        path.write_text(text)
        os.chmod(path, 0o600)
    procs = []
    try:
        procs.append(("plc", start("plc", "src/equipment/server.py", "--port", PLC_PORT,
                                   "--log", RUN / "plc_writes.jsonl")))
        time.sleep(1.0)
        check_alive(procs)
        procs.append(("guard", start("guard", "src/equipment/guard.py", "--port", GUARD_PORT,
                                     "--plc-port", PLC_PORT, "--key-file", RUN / "eq.key",
                                     "--log", RUN / "guard.jsonl")))
        time.sleep(1.0)
        check_alive(procs)
        procs.append(("verifier", start("verifier", "src/verifier/server.py", "--port", VER_PORT,
                                        "--eq-port", GUARD_PORT, "--eq-key-file", RUN / "eq.key",
                                        "--log", RUN / "verifier.jsonl", "--keys", RUN / "keys.json")))
        time.sleep(1.0)
        check_alive(procs)
        time.sleep(vc.MAX_FUTURE_S + 1.0)            # restart rule: requests older than start + MAX_FUTURE_S are refused
        check_alive(procs)
        print("lab ready: verifier 127.0.0.1:%d, guard 127.0.0.1:%d, plc 127.0.0.1:%d"
              % (VER_PORT, GUARD_PORT, PLC_PORT), flush=True)
        print("gateways: %s. keys: runtime/keys.json. logs: runtime/*.jsonl" % ", ".join(GATEWAYS), flush=True)
        while True:
            check_alive(procs)
            time.sleep(1.0)
    except KeyboardInterrupt:
        pass
    except RuntimeError as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 1
    finally:
        for _, p in reversed(procs):
            p.terminate()
        for _, p in procs:
            try:
                p.wait(timeout=3)
            except subprocess.TimeoutExpired:
                p.kill()
    return 0


if __name__ == "__main__":
    sys.exit(main())
