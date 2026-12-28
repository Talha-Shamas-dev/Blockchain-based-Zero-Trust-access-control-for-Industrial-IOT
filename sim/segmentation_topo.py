# sim/segmentation_topo.py (v2.8)
# v2.7 (S1 step 5 part B): the verifier forwards through the PLC guard. The PLC emulator listens on loopback only,
# inside the equipment container; the guard is the only equipment-LAN endpoint. A rogue device (T-SEG-09..11) tries
# a forged write with its own IP, then with a copied verifier IP and MAC, then the PLC port directly. Reads are
# signed. T-SEG-07 counts guard decisions instead of PLC allowlist rejections (amendment A2 in docs/PREREG_S1.md).
import base64
import json
import secrets
import subprocess
import sys
import time
from pathlib import Path

import docker
from mininet.log import setLogLevel
from mininet.net import Containernet
from mininet.node import Controller

sys.path.insert(0, str(Path(__file__).resolve().parent))
import topo_helpers as th

VERSION = "v2.8"
IMAGE = "iiot-py:1"
CLIENT = "/app/src/verifier/client.py"
GW_IP, ATK_IP, VER_ZONE_IP, VER_EQ_IP, EQ_IP = "10.0.1.10", "10.0.1.66", "10.0.1.20", "10.0.2.20", "10.0.2.2"
EQ_PORT, VER_PORT = 5020, 5021
GW_ID = "gw1"
PLC_PORT = 502
ROGUE_IP = "10.0.2.66"
NO_FORWARD = {"net.ipv4.ip_forward": "0"}   # set at container creation; containers cannot change it at runtime
NODE_NAMES = ("gw", "atk", "ver", "eq", "rog")
DOCKER = docker.from_env()
results = []


def check(name, ok, detail=""):
    results.append(bool(ok))
    print(f"{'PASS' if ok else 'FAIL'} {name} {detail}".rstrip(), flush=True)


def run(name, command):
    """Run one shell command in container mn.<name>. Returns (exit_code, output_text)."""
    container = DOCKER.containers.get(f"mn.{name}")
    code, output = container.exec_run(["sh", "-c", command])
    return code, output.decode("utf-8", "replace")


def client(name, *args):
    _, out = run(name, th.client_cmd(CLIENT, args))
    return th.parse_last_json(out)


def bring_up(name, iface):
    run(name, f"ip link set {iface} up")
    _, out = run(name, f"ip -br link show {iface}")
    fields = out.split()
    return len(fields) > 1 and fields[1] != "DOWN"


def ping_ok(name, ip):
    code, _ = run(name, f"ping -c 1 -W 2 {ip}")
    return code == 0


def mgmt_ip(name):
    _, out = run(name, "ip -4 -o addr show dev eth0 2>/dev/null | awk '{print $4}' | cut -d/ -f1")
    return out.strip()


def strip_mgmt(name):
    code, _ = run(name, "ip link set eth0 down")
    return code == 0


def no_route(name, ip):
    code, out = run(name, f"ip route get {ip}")
    return code != 0 or "unreachable" in out.lower()


def writes_logged():
    _, out = run("eq", "cat /tmp/eq_writes.jsonl 2>/dev/null")
    return th.count_json_lines(out)


def rejected_count():
    _, out = run("eq", "cat /tmp/eq_writes.jsonl.rejected.jsonl 2>/dev/null")
    return out.count("rejected_src")


def diagnose():
    for name in NODE_NAMES:
        for title, cmd in (("addresses", "ip -br addr"), ("links", "ip -br link"),
                           ("routes", "ip route"), ("listening TCP", "ss -ltn")):
            _, out = run(name, f"{cmd} 2>&1")
            print(f"---- {name}: {title} ----", flush=True)
            print(out, flush=True)
    _, out = run("ver", f"ping -c 1 -W 1 {EQ_IP} 2>&1 | tail -n 2")
    print("---- ver -> eq (ping) ----", flush=True)
    print(out, flush=True)
    _, out = run("gw", f"ping -c 1 -W 1 {VER_ZONE_IP} 2>&1 | tail -n 2")
    print("---- gw -> ver (ping) ----", flush=True)
    print(out, flush=True)
    print("---- switches (ovs-vsctl show) ----", flush=True)
    try:
        proc = subprocess.Popen(["ovs-vsctl", "show"], stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, universal_newlines=True)
        print(proc.communicate(timeout=10)[0], flush=True)
    except (OSError, subprocess.SubprocessError) as exc:
        print(f"ovs-vsctl unavailable: {exc}", flush=True)
    _, out = run("eq", "tail -n 40 /tmp/eq.log 2>/dev/null")
    print("---- eq.log ----", flush=True)
    print(out, flush=True)
    _, out = run("ver", "tail -n 40 /tmp/ver.log 2>/dev/null")
    print("---- ver.log ----", flush=True)
    print(out, flush=True)
    code, _ = run("ver", "test -s /tmp/keys.json")
    print("keys file:", "present" if code == 0 else "missing", flush=True)


# T-HARD-04 attacker script. It runs inside the attacker container and is shipped as base64, so no quoting is needed.
# 1) a 1 MiB line with no newline; 2) 3000 invalid requests on one connection, then /tmp/flood_done is written;
# 3) 40 connections that stay half-open (slow clients).
DOS_SCRIPT = r'''
import collections, json, socket, time
host, port = "10.0.1.20", 5021
try:
    big = socket.create_connection((host, port), timeout=5)
    big.sendall(b"x" * (1 << 20))
    print("big_line_reply", big.recv(200), flush=True)
    big.close()
except OSError as exc:
    print("big_line_error", exc, flush=True)
reasons = collections.Counter()
try:
    f = socket.create_connection((host, port), timeout=5)
    rw = f.makefile("rw")
    for _ in range(3000):
        rw.write('{"not": "valid"}\n')
        rw.flush()
        reasons[json.loads(rw.readline()).get("reason", "?")] += 1
    f.close()
except (OSError, ValueError) as exc:
    reasons["error " + str(exc)[:40]] += 1
print("flood_reasons", dict(reasons), flush=True)
open("/tmp/flood_done", "w").close()
held = []
for _ in range(40):
    try:
        s = socket.create_connection((host, port), timeout=5)
        s.sendall(b'{"gw_id": "gw1"')
        held.append(s)
    except OSError:
        pass
time.sleep(10)
'''
DOS_B64 = base64.b64encode(DOS_SCRIPT.encode()).decode()


# Step 5 part B helpers. READ_SCRIPT signs a read under the verifier-equipment key (it runs in the verifier container,
# Python 3.12). ROGUE_SCRIPT plays the rogue device: "write" sends a forged write, "plc" tries the PLC port directly.
READ_SCRIPT = r'''
import importlib.util, json, socket, sys, time
spec = importlib.util.spec_from_file_location("guard", "/app/src/equipment/guard.py")
g = importlib.util.module_from_spec(spec)
spec.loader.exec_module(g)
key = bytes.fromhex(open("/tmp/eq.key").read().strip())
req = g.make_request(key, "read", int(sys.argv[1]), None, 1, "rd-%d" % time.time_ns(), time.time())
s = socket.create_connection(("10.0.2.2", 5020), timeout=5)
s.sendall((json.dumps(req) + "\n").encode())
print(s.makefile("r").readline().strip())
'''
ROGUE_SCRIPT = r'''
import json, socket, sys, time
mode = sys.argv[1]
if mode == "learn":
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    u.sendto(b"x", ("10.0.2.255", 9))
    print("learn sent")
elif mode == "plc":
    try:
        socket.create_connection(("10.0.2.2", 502), timeout=3).close()
        print("connected")
    except OSError as exc:
        print("error: " + str(exc))
else:
    m = {"op": "write", "addr": 0, "value": 9, "unit": 1, "nonce": "rg-%d" % time.time_ns(),
         "ts": time.time(), "mac": "00" * 32}
    try:
        s = socket.create_connection(("10.0.2.2", 5020), timeout=5)
        s.sendall((json.dumps(m) + "\n").encode())
        print(s.makefile("r").readline().strip() or json.dumps({"ok": False, "reason": None, "error": "empty reply"}))
    except OSError as exc:
        print(json.dumps({"ok": False, "reason": None, "error": str(exc)}))
'''
READ_B64 = base64.b64encode(READ_SCRIPT.encode()).decode()
ROGUE_B64 = base64.b64encode(ROGUE_SCRIPT.encode()).decode()


def read_plc(addr=0):
    _, out = run("ver", "echo " + READ_B64 + " | base64 -d | python3 - " + str(addr))
    try:
        return json.loads(out.strip().splitlines()[-1]).get("value")
    except (ValueError, IndexError):
        return None


def rogue(mode):
    return run("rog", "echo " + ROGUE_B64 + " | base64 -d | python3 - " + mode)[1].strip()


def reply_of(text):
    try:
        return json.loads(text.splitlines()[-1])
    except (ValueError, IndexError):
        return {}


def guard_decisions():
    return len(run("eq", "cat /tmp/guard.jsonl 2>/dev/null")[1].splitlines())


def mac_of(name, iface):
    fields = run(name, "ip -br link show " + iface)[1].split()
    return fields[2] if len(fields) > 2 else None


def flush_switch_state():
    try:
        proc = subprocess.Popen(["ovs-ofctl", "del-flows", "s2"], stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, universal_newlines=True)
        out, _ = proc.communicate(timeout=10)
        return proc.returncode == 0, out.strip()[:120]
    except (OSError, subprocess.SubprocessError) as exc:
        return False, str(exc)[:120]


def guard_lines():
    return run("eq", "cat /tmp/guard.jsonl 2>/dev/null")[1].splitlines()


def guard_reason_of(line):
    try:
        return json.loads(line).get("reason")
    except (ValueError, AttributeError):
        return None


def main():
    print(f"T-SEG topology {VERSION}", flush=True)
    setLogLevel("info")
    net = Containernet(controller=Controller)
    net.addController("c0")
    s_zone = net.addSwitch("s1")
    s_eq = net.addSwitch("s2")
    gw = net.addDocker("gw", ip=f"{GW_IP}/24", dimage=IMAGE, sysctls=NO_FORWARD)
    atk = net.addDocker("atk", ip=f"{ATK_IP}/24", dimage=IMAGE, sysctls=NO_FORWARD)
    ver = net.addDocker("ver", ip=f"{VER_ZONE_IP}/24", dimage=IMAGE, sysctls=NO_FORWARD)
    eq = net.addDocker("eq", ip=f"{EQ_IP}/24", dimage=IMAGE, sysctls=NO_FORWARD)
    rog = net.addDocker("rog", ip=f"{ROGUE_IP}/24", dimage=IMAGE, sysctls=NO_FORWARD)
    net.addLink(gw, s_zone)
    net.addLink(atk, s_zone)
    net.addLink(ver, s_zone)
    net.addLink(ver, s_eq, params1={"ip": f"{VER_EQ_IP}/24"})
    net.addLink(eq, s_eq)
    net.addLink(rog, s_eq)
    net.start()

    def fail(message, code):
        print(f"FAIL preflight: {message}", flush=True)
        diagnose()
        sys.exit(code)

    try:
        up = [bring_up("gw", "gw-eth0"), bring_up("atk", "atk-eth0"),
              bring_up("ver", "ver-eth0"), bring_up("ver", "ver-eth1"), bring_up("eq", "eq-eth0"), bring_up("rog", "rog-eth0")]
        if not all(up):
            fail(f"data-plane interfaces not UP: {up}", 3)

        eq_mgmt = mgmt_ip("eq")
        mgmt_before = bool(eq_mgmt) and ping_ok("atk", eq_mgmt)
        print(f"preflight: attacker reaches equipment management address {eq_mgmt or 'none'}: {mgmt_before}",
              flush=True)
        stripped = [strip_mgmt(name) for name in NODE_NAMES]
        if not all(stripped):
            fail(f"could not remove management interfaces: {stripped}", 3)
        if not (ping_ok("ver", EQ_IP) and ping_ok("gw", VER_ZONE_IP) and ping_ok("atk", VER_ZONE_IP)):
            fail("data-plane ping failed after removing the management interfaces", 3)

        keys = {GW_ID: secrets.token_hex(32)}
        eq_key = secrets.token_hex(32)
        run("ver", th.keys_write_cmd("/tmp/keys.json", json.dumps(keys)))
        run("ver", th.keys_write_cmd("/tmp/eq.key", eq_key))
        run("eq", th.keys_write_cmd("/tmp/eq.key", eq_key))
        run("eq", th.server_cmd(["python3", "/app/src/equipment/server.py", "--host", "127.0.0.1",
                                 "--port", str(PLC_PORT), "--log", "/tmp/eq_writes.jsonl", "--allow-src", "127.0.0.1"],
                                "/tmp/eq.log"))
        run("eq", th.server_cmd(["python3", "/app/src/equipment/guard.py", "--host", EQ_IP,
                                 "--port", str(EQ_PORT), "--plc-host", "127.0.0.1", "--plc-port", str(PLC_PORT),
                                 "--key-file", "/tmp/eq.key", "--log", "/tmp/guard.jsonl"], "/tmp/guard.log"))
        run("ver", th.server_cmd(["python3", "/app/src/verifier/server.py", "--host", VER_ZONE_IP,
                                  "--port", str(VER_PORT), "--eq-host", EQ_IP, "--eq-port", str(EQ_PORT),
                                  "--eq-key-file", "/tmp/eq.key",
                                  "--log", "/tmp/ver.jsonl", "--keys", "/tmp/keys.json"], "/tmp/ver.log"))

        eq_wait = client("ver", "wait", EQ_IP, EQ_PORT)
        ver_wait = client("gw", "wait", VER_ZONE_IP, VER_PORT)
        eq_ready = eq_wait.get("ready") is True
        ver_ready = ver_wait.get("ready") is True
        check("startup: equipment and verifier listening", eq_ready and ver_ready,
              f"equipment={eq_ready} verifier={ver_ready}")
        if not (eq_ready and ver_ready):
            print(f"wait results: equipment={eq_wait} verifier={ver_wait}", flush=True)
            diagnose()
            sys.exit(2)

        time.sleep(6)   # verifier_core pre_start rule: commands are refused for MAX_FUTURE_S (5 s) after start
        r = client("gw", "signed", VER_ZONE_IP, VER_PORT, GW_ID, keys[GW_ID], 0, 5, "seg-valid-1")
        reg = read_plc(0)
        check("T-SEG-01 gw -> verifier -> equipment (valid command)",
              r.get("decision") == "allow" and reg == 5,
              f"decision={r.get('decision')} register0={reg}")

        r = client("atk", "direct", EQ_IP, EQ_PORT, 0, 99)
        reg = read_plc(0)
        atk_blocked = no_route("atk", EQ_IP)
        check("T-SEG-02 attacker direct write to equipment refused",
              r.get("accepted") is False and reg == 5 and atk_blocked,
              f"accepted={r.get('accepted')} error={r.get('error')} atk_no_route={atk_blocked} register0={reg}")

        r = client("atk", "forged", VER_ZONE_IP, VER_PORT, GW_ID, 0, 9, "seg-forged-1")
        reg = read_plc(0)
        check("T-SEG-03 attacker forged command to verifier denied",
              r.get("reason") == "forged" and reg == 5,
              f"reason={r.get('reason')} register0={reg}")

        r = client("gw", "direct", EQ_IP, EQ_PORT, 0, 77)
        gw_blocked = no_route("gw", EQ_IP)
        check("T-SEG-04 gateway cannot bypass the verifier",
              r.get("accepted") is False and gw_blocked,
              f"accepted={r.get('accepted')} error={r.get('error')} gw_no_route={gw_blocked}")

        writes = writes_logged()
        check("T-SEG-05 equipment accepted exactly one write (the verified one)",
              writes == 1, f"equipment writes={writes}")

        mgmt_after = bool(eq_mgmt) and (ping_ok("atk", eq_mgmt) or ping_ok("gw", eq_mgmt))
        check("T-SEG-06 management network path to equipment closed",
              (not eq_mgmt) or not mgmt_after,
              f"mgmt_reachable_before={mgmt_before} mgmt_reachable_after={mgmt_after} eq_mgmt={eq_mgmt or 'none'}")
        # T-SEG-07 (Adv-2): a zone attacker with NET_ADMIN routes the equipment address via the verifier, and the
        # equipment gets a return route, so nothing but the verifier's forwarding decision can stop the write.
        code, _ = run("eq", f"ip route replace 10.0.1.0/24 via {VER_EQ_IP} dev eq-eth0 2>&1")
        eq_return_ok = code == 0
        code, _ = run("atk", f"ip route replace {EQ_IP}/32 via {VER_ZONE_IP} dev atk-eth0 2>&1")
        route_now = run("atk", f"ip route get {EQ_IP} 2>&1")[1]
        route_ok = code == 0 and ("via " + VER_ZONE_IP) in route_now
        gd_before = guard_decisions()
        r = client("atk", "direct", EQ_IP, EQ_PORT, 0, 88)
        reached = guard_decisions() - gd_before
        reg = read_plc(0)
        writes_now = writes_logged()
        run("atk", f"ip route del {EQ_IP}/32 via {VER_ZONE_IP} dev atk-eth0 2>&1")
        run("eq", f"ip route del 10.0.1.0/24 via {VER_EQ_IP} dev eq-eth0 2>&1")
        check("T-SEG-07 routed attack via verifier (return path present): write refused, equipment unchanged",
              eq_return_ok and route_ok and r.get("accepted") is False and reg == 5 and writes_now == 1,
              f"return_route={eq_return_ok} route_in_place={route_ok} accepted={r.get('accepted')} "
              f"error={r.get('error')} register0={reg} writes={writes_now} reached_guard={reached}")

        # T-SEG-08 (Adv-2): the verifier does not forward packets between its two networks.
        # The value comes from container creation (sysctls=NO_FORWARD), not from a runtime write.
        ip4 = run("ver", "cat /proc/sys/net/ipv4/ip_forward 2>/dev/null")[1].strip()
        ip6 = run("ver", "cat /proc/sys/net/ipv6/conf/all/forwarding 2>/dev/null || echo 0")[1].strip()
        # informational: can the verifier's own root turn forwarding on at runtime? expected: denied
        _, wout = run("ver", "echo 1 > /proc/sys/net/ipv4/ip_forward 2>&1; echo rc=$?")
        runtime_write = "ALLOWED" if "rc=0" in wout else "denied"
        run("ver", "echo 0 > /proc/sys/net/ipv4/ip_forward 2>/dev/null")
        check("T-SEG-08 verifier does not forward packets (ip_forward off)",
              ip4 == "0" and ip6 == "0",
              f"ipv4_forward={ip4} ipv6_forward={ip6} runtime_write_by_verifier={runtime_write}")
        # T-HARD-04 (Adv-5): a zone attacker floods the verifier (1 MiB line, 3000 invalid requests, 40 half-open
        # connections). The gateway's legitimate command must be allowed within 5 s. A rate_limited answer is a
        # retryable denial (the nonce is not consumed), so the gateway retries as a real one would.
        run("atk", "nohup sh -c 'echo " + DOS_B64 + " | base64 -d > /tmp/dos.py && python3 /tmp/dos.py' "
                    "> /tmp/dos.log 2>&1 &")
        flood_done = False
        for _ in range(100):
            if run("atk", "test -f /tmp/flood_done")[0] == 0:
                flood_done = True
                break
            time.sleep(0.2)
        t0 = time.time()
        attempts, r = 0, {}
        while time.time() - t0 < 5.0:
            attempts += 1
            r = client("gw", "signed", VER_ZONE_IP, VER_PORT, GW_ID, keys[GW_ID], 0, 6, f"seg-hard-{attempts}")
            if r.get("decision") == "allow":
                break
            time.sleep(0.5)
        elapsed = time.time() - t0
        reg = read_plc(0)
        flood_log = run("atk", "cat /tmp/dos.log 2>/dev/null")[1].replace("\n", " | ")[:300]
        check("T-HARD-04 flood from zone attacker: gateway command allowed within 5 s",
              flood_done and r.get("decision") == "allow" and reg == 6 and elapsed < 5.0,
              f"flood_done={flood_done} attempts={attempts} last_reason={r.get('reason')} "
              f"register0={reg} elapsed_s={elapsed:.2f} attacker_log={flood_log!r}")
        # T-SEG-09 (A1): a rogue device on the equipment LAN, with its own IP, sends a forged write to the guard.
        before, wr_before = read_plc(0), writes_logged()
        rep9 = reply_of(rogue("write"))
        check("T-SEG-09 rogue device with its own IP: forged write refused, PLC unchanged",
              rep9.get("reason") == "forged" and read_plc(0) == before and writes_logged() == wr_before,
              f"reason={rep9.get('reason')} register0={before} writes={writes_logged()}")

        # T-SEG-11 (A1, amendment A3): the rogue device, with its own IP, connects to the PLC port on the equipment LAN.
        plc_direct = rogue("plc")
        check("T-SEG-11 PLC port refused on the equipment LAN (loopback only)",
              "Connection refused" in plc_direct, f"result={plc_direct[:100]!r}")

        # T-SEG-10 (A1, amendment A3): the rogue copies the verifier's IP and MAC and poisons the switch's MAC table with a
        # broadcast frame, after the stale forwarding entries of the equipment switch are flushed. This is the worst case for
        # the guard. PASS: the guard refuses the spoofed request as forged (reply or guard log), no ok decision is logged
        # during the attempt, and the PLC is unchanged. An attempt that never reaches the guard is a FAIL, not a refusal.
        ver_mac = mac_of("ver", "ver-eth1")
        if not ver_mac:
            raise RuntimeError("cannot read the verifier's equipment-side MAC")
        run("rog", f"ip link set rog-eth0 down && ip link set rog-eth0 address {ver_mac} && "
                   f"ip addr flush dev rog-eth0 && ip addr add {VER_EQ_IP}/24 dev rog-eth0 && "
                   f"ip link set rog-eth0 up 2>&1")
        flushed, flush_out = flush_switch_state()
        learned = rogue("learn") == "learn sent"
        before, wr_before = read_plc(0), writes_logged()
        lines_before = guard_lines()
        rep10 = reply_of(rogue("write"))
        new_lines = guard_lines()[len(lines_before):]
        guard_reason = guard_reason_of(new_lines[-1]) if new_lines else None
        accepted_ok = any('"ok": true' in line for line in new_lines)
        refused = rep10.get("reason") == "forged" or guard_reason == "forged"
        check("T-SEG-10 copied verifier IP and MAC, switch MAC table poisoned: forged write refused, PLC unchanged",
              flushed and learned and refused and not accepted_ok and read_plc(0) == before and writes_logged() == wr_before,
              f"flushed={flushed} learned={learned} reply={rep10.get('reason')} reply_error={rep10.get('error')} "
              f"guard_log={guard_reason} guard_lines_new={len(new_lines)} register0={before} writes={writes_logged()} "
              f"flush={flush_out!r}")
    finally:
        net.stop()
    print(f"SUMMARY {sum(results)}/{len(results)} passed", flush=True)
    return 0 if results and all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
