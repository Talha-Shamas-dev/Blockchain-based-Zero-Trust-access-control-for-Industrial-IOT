<h1 align="center">ZTAC: Zero-Trust Access Control for Industrial IoT</h1>

<p align="center"><strong>A gateway-verified, replay-resistant write path to PLC registers, with a read-only control room, a reproducible attack lab and a pre-registered security evaluation.</strong></p>

<p align="center">
  <img src="docs/images/architecture.svg" width="100%" alt="Designed topology with trust zones: operators, gateway zone, verifier, PLC guard and PLC emulator">
</p>

> [!IMPORTANT]
> **Status: research prototype.** The Phase 1 control room, the lab and the test suite are verified in this repository. The ledger, user login and TLS are planned, not built. Read [section 2](#2-status-at-a-glance) before quoting any result.

---

## Contents

1. [Overview](#1-overview)
2. [Status at a glance](#2-status-at-a-glance)
3. [Architecture](#3-architecture)
4. [Security model](#4-security-model)
5. [The write path, check by check](#5-the-write-path-check-by-check)
6. [Components](#6-components)
7. [Data formats](#7-data-formats)
8. [Installation](#8-installation)
9. [Quick start: lab and control room](#9-quick-start-lab-and-control-room)
10. [Tests](#10-tests)
11. [Pre-registration and experiments](#11-pre-registration-and-experiments)
12. [Results and evidence](#12-results-and-evidence)
13. [Security testing with nmap and tcpdump](#13-security-testing-with-nmap-and-tcpdump)
14. [Known limitations](#14-known-limitations)
15. [Troubleshooting](#15-troubleshooting)
16. [Roadmap](#16-roadmap)
17. [Innovation proposals](#17-innovation-proposals)
18. [Repository layout](#18-repository-layout)
19. [Configuration reference](#19-configuration-reference)
20. [Glossary](#20-glossary)
21. [References](#21-references)
22. [Author, license and citation](#22-author-license-and-citation)

---

## 1. Overview

### 1.1 The problem

Industrial controllers (PLCs) act on the register writes they receive. On many plant networks a write is trusted because of where it comes from: a workstation, a gateway, or a device that has copied an allowed address. A compromised host, a rogue device or a spoofed address can then change a set-point without any cryptographic check.

Zero-trust architecture ([NIST SP 800-207](#21-references)) replaces network location with per-request verification: each request is authenticated, checked for freshness, and authorised against policy, with least privilege. ZTAC applies that idea to one concrete path, the write path into a PLC register map.

### 1.2 What the system does

- Accepts signed write requests from gateways as JSON lines over TCP.
- Decides allow or deny for each request, gives a reason, and logs every decision.
- Forwards allowed writes to a PLC guard. The guard checks its own HMAC with a separate key, repeats the policy checks, and only then writes the register on the PLC emulator.
- Shows the decisions live in a read-only control room: totals, reasons, gateways, claimed identities and a live feed.
- Ships a reproducible lab (three loopback processes and a signed traffic generator) and a Containernet scenario (topology v2.8) with 13 security checks.

### 1.3 What it does not do yet

- No user accounts, no login, no requests from the UI (Phase 2).
- No encryption on the zone network. Traffic is cleartext today ([finding F-03](#135-findings)).
- No ledger integration. The blockchain layer is planned, not built.
- No real PLC and no physical process. The PLC is an emulator of a Modbus subset.

### 1.4 Who it is for

Students and researchers who want a small, honest and reproducible example of zero trust for OT write paths; instructors who need a lab; reviewers who want to see what was tested and what was not. It is not production software.

---

## 2. Status at a glance

| Area | What it contains | Status | Evidence |
|---|---|---|---|
| Decision logic | `verifier_core.py`: schema, HMAC, freshness, restart rule, replay, limits | ✅ Verified | `test_replay_restart.py`, `test_verifier_path.py` |
| Verifier server | TCP JSON lines, limits, forwarding, decision log | ✅ Verified | `test_hardening.py`, `test_verifier_path.py` |
| PLC guard | verifier-equipment HMAC, register map, its own replay cache | ✅ Verified | `test_guard.py` (9 tests) |
| PLC emulator | Modbus TCP subset (FC3, FC6), source allowlist | ✅ Verified | `test_equipment_allowlist.py`, `test_hardening.py` |
| Tank model | pump, valve and level sensor (Sprint 2.1) | ✅ Verified | `test_tank.py` (13 tests) |
| Control room | read-only page, API and live stream | ✅ Verified | `test_ui_server.py`, `test_ui_telemetry.py`, `check_phase1_e2e.py` |
| Lab and traffic | three loopback processes, signed traffic | ✅ Verified | `check_phase1_e2e.py` |
| Port and capture checks | nmap and tcpdump on the lab host | ✅ Verified (lab host) | `docs/evidence/` |
| Containernet scenario | 5 nodes, 13 checks (start-up, T-SEG-01 to 11, T-HARD-04) | 🟦 Recorded | needs Docker, Containernet and the `iiot-py:1` image; not run here |
| Gateway core | HMAC gateway logic and its self-tests | 🟦 Recorded | `gateway_core.py` is not in this repository |
| ML intrusion detection | WUSTL and Edge-IIoTset experiments | 🟦 Recorded, numbers withheld | re-run before quoting |
| Ledger | Hyperledger Besu with QBFT, anchors, contracts | ⏳ Planned | stub only, in the development record |
| Users, login, requests from the UI | Phase 2 | ⏳ Planned | none yet |
| TLS, mTLS, audit chain, hardening | Phase 3 | ⏳ Planned | none yet |

**Legend.** ✅ *Verified* means re-run in this repository on Ubuntu 24.04, Python 3.12.3, pymodbus 3.16.3 and pytest 9.2.0. 🟦 *Recorded* means the result comes from earlier development runs whose logs are not part of this repository; do not quote recorded numbers until they are re-run. ⏳ *Planned* means not built.

---

## 3. Architecture

### 3.1 Components

| Component | Source | Role | Address in topology v2.8 | Address in the lab |
|---|---|---|---|---|
| Gateway client | `src/verifier/client.py` (not in this repository) | builds and signs requests | `gw` node, `10.0.1.10` | not used; `ui/simulate.py` sends signed requests |
| Verifier | `src/verifier/server.py`, `verifier_core.py` | decides, forwards, logs | zone `10.0.1.20:5021`, equipment side `10.0.2.20` | `127.0.0.1:5021` |
| PLC guard | `src/equipment/guard.py` | second HMAC check, policy, Modbus write | `10.0.2.2:5020` | `127.0.0.1:5030` |
| PLC emulator | `src/equipment/server.py` | Modbus TCP subset, source allowlist | `127.0.0.1:502` inside `eq` | `127.0.0.1:5020` |
| Control room | `ui/server.py`, `ui/telemetry.py`, `ui/static/` | read-only view | management plane (not in the topology) | `127.0.0.1:8080` |
| Lab launcher | `ui/lab_up.py` | starts verifier, guard and PLC emulator | not applicable | not applicable |
| Traffic generator | `ui/simulate.py` | signed test traffic | not applicable | sends to `127.0.0.1:5021` |
| Plant model | `src/plant/tank.py` | tank physics (Sprint 2.1) | not applicable | not applicable |
| Scenario | `sim/segmentation_topo.py`, `sim/topo_helpers.py` | Containernet scenario v2.8 | nodes `gw`, `atk`, `ver`, `eq`, `rog` | not applicable |

> [!NOTE]
> The lab and the topology use different ports. Use the lab ports when you follow [section 9](#9-quick-start-lab-and-control-room), and the topology ports when you read `sim/segmentation_topo.py`.

### 3.2 Trust zones and nodes

| Node | Address | Zone | Keys held | Expected behaviour |
|---|---|---|---|---|
| `gw` (gateway `gw1`) | `10.0.1.10` | zone `10.0.1.0/24` | gateway key of `gw1` | sends valid writes |
| `atk` (attacker) | `10.0.1.66` | zone `10.0.1.0/24` | none | sends forged, replayed and oversized requests |
| `ver` (verifier) | `10.0.1.20` and `10.0.2.20` | both zones (dual-homed) | gateway keys and the verifier-equipment key | decides and forwards |
| `eq` (guard and PLC emulator) | `10.0.2.2` | equipment `10.0.2.0/24` | verifier-equipment key (guard side) | writes only verified requests |
| `rog` (rogue device) | `10.0.2.66` | equipment `10.0.2.0/24` | none | tries direct writes; must be refused |

The trust boundaries are the panel borders in the diagram at the top of this page. Every write that crosses into the equipment network must carry a valid MAC. Direct access to the PLC from another host is refused, because the emulator listens on loopback only.

### 3.3 Data flows

1. **Write path.** A gateway sends one signed JSON line to the verifier. The verifier decides, and an allowed write is forwarded to the guard, which decides again. See [section 5](#5-the-write-path-check-by-check).
2. **Telemetry path.** The verifier appends one JSON line per decision to its log. The control room reads that log incrementally, normalises each record, and pushes events to the browser over Server-Sent Events. A connect-only probe of the PLC port every 2 seconds sets the device status.
3. **Management path (Phase 2, not built).** Operators sign in to the control room and submit requests. Those requests go through the gateway, never directly to the PLC.

![Telemetry path](docs/images/telemetry.svg)

---

## 4. Security model

### 4.1 Assets

- **Register values** on the PLC. In a real plant they drive a physical process.
- **Keys**: the gateway keys and the verifier-equipment key.
- **Decision logs**, which are the evidence of what was allowed and what was denied.
- **Availability** of the write path. A denial of service must never turn into a silent accept.

### 4.2 Adversaries and assumptions

| ID | Adversary | Assumed capability | Current status |
|---|---|---|---|
| A1 | outsider on the zone network | sends arbitrary requests and can read zone traffic | requests are refused; traffic is readable today (F-03) |
| A2 | rogue device on the equipment LAN | sends direct Modbus or guard requests; may copy the verifier's IP and MAC | refused by the allowlist and the guard HMAC (automated tests verified; system checks recorded) |
| A3 | replay attacker | re-sends captured requests | refused by the nonce cache and the restart rule |
| A4 | insider with a valid gateway key | sends writes that look authorised | limited to the register map and value ranges; the guard repeats the checks |
| A5 | resource attacker | floods the verifier or holds connections open | line cap, timeouts, rate limits and connection caps |

These are assumptions for this evaluation. They are not a complete threat model.

### 4.3 Threat-to-control map

| Threat | Control | Where | Test | Status |
|---|---|---|---|---|
| Forged write | HMAC-SHA256 with the gateway key, constant-time comparison | `verifier_core.verify` | T-VER-02 | ✅ Verified |
| Tampered value | the MAC covers `gw_id`, `nonce`, `ts`, `unit`, `fc`, `addr`, `value` | `verifier_core.canonical` | T-GRD-03, T-VER-02 | ✅ Verified |
| Replay of a captured write | nonce cache keyed by `(gw_id, nonce)` | `verifier_core.verify` | T-VER-03 | ✅ Verified |
| Replay after a verifier restart | restart rule: deny `ts` at or before start + 5 s (gap G1) | `verifier_core.verify` | `test_T_REP_01_restart_replay_is_denied` | ✅ Verified |
| Write outside the register map | writable map and value ranges, checked by verifier and guard | both | T-VER-04, T-GRD-06 | ✅ Verified |
| Device copies the verifier's IP and MAC | guard requires the verifier-equipment HMAC | `equipment/guard.py` | T-GRD-02 (tests); T-SEG-09 to 11 (system) | ✅ tests · 🟦 system |
| Direct access to the PLC from the equipment LAN | emulator on loopback; source allowlist | `equipment/server.py` | T-EQ-01 | ✅ Verified |
| Flood, oversized or slow requests | 4 KB line cap, 5 s socket timeout, token buckets, connection caps | `verifier/server.py` | T-HARD-01, 02, 03, 05 (tests); T-HARD-04 (system) | ✅ tests · 🟦 system |
| Verifier or guard down | fail closed: forwarding errors become denials | `verifier/server.py` | T-VER-05 | ✅ Verified |
| Reuse of a forwarded write | a fresh nonce for every forward | `verifier/server.py` | T-VER-07 | ✅ Verified |
| Information leak through the control room | no MAC, keys or raw nonce in any reply | `ui/telemetry.py`, `ui/server.py` | `check_phase1_e2e.py`, `test_normalize_drops_mac_and_hashes_nonce` | ✅ Verified |
| Cleartext zone traffic | none yet; TLS is planned | not applicable | tcpdump capture | ⚠️ Open (F-03) |
| Decision reasons revealed to any client | none yet; generic replies planned (amendment A4) | `verifier/server.py` | nmap probe fingerprint | ⚠️ Open (F-01) |

### 4.4 Design principles

- **Default deny.** Unknown outcomes are denials. The verifier's header states it: first failure wins, default deny.
- **State changes come last.** The nonce is stored only after the MAC and freshness checks have passed. A request refused by the restart rule does not consume its nonce (test `test_pre_start_denial_does_not_store_nonce`).
- **Defence in depth.** The guard repeats the policy checks and needs its own key, so a compromised verifier still cannot write outside the register map.
- **Fail closed.** Missing or stale information leads to a denial. The restart rule costs a 5-second warm-up after each start.
- **Least exposure.** The PLC emulator listens on loopback. The control room is read-only and binds to loopback. Secrets never leave the server.
- **Evidence first.** Every decision is logged. The control room is a view of that log, not a second source of truth.

---

## 5. The write path, check by check

![Write path](docs/images/write-path.svg)

The verifier runs the checks in the order below and stops at the first failure. The guard repeats the checks on the forwarded write.

| # | Check | Deny reason | Where | Tests |
|---|---|---|---|---|
| 1 | Schema: fields present and typed; unit 1 to 247; fc 6; addr and value 0 to 65535; nonce 1 to 64 characters | `bad_request` | `verifier_core.verify` | `test_old_bad_request` |
| 2 | Gateway id is provisioned in the keys file | `unknown_gateway` | `verifier_core.verify` | `test_old_forged_unknown_gateway_and_tamper` |
| 3 | HMAC-SHA256 over the canonical string matches (constant-time comparison) | `forged` | `verifier_core.verify` | `test_old_forged_unknown_gateway_and_tamper`, T-VER-02 |
| 4 | Not older than 60 s, and not more than 5 s ahead of the verifier's clock | `expired`, `future_ts` | `verifier_core.verify` | `test_old_freshness_bounds`, `test_gateway_ahead_by_skew_is_denied_after_restart` |
| 5 | Created after process start + 5 s (restart rule, gap G1) | `pre_start` | `verifier_core.verify` | `test_T_REP_01_restart_replay_is_denied`, `test_barrier_is_start_plus_future_skew` |
| 6 | `(gw_id, nonce)` not seen before | `replay` | `verifier_core.verify` | T-VER-03, `test_same_process_replay_still_denied` |
| 7 | Register is writable; value inside its range (address 0: 0 to 10; address 1: 0 to 1) | `not_writable`, `out_of_limit` | `verifier_core.verify` | `test_old_limits_and_writability`, T-VER-04 |
| 8 | Guard: HMAC with the verifier-equipment key | `forged` | `equipment/guard.py` | T-GRD-02, T-GRD-03 |
| 9 | Guard: freshness, restart rule, replay (its own nonce cache) | `expired`, `future_ts`, `pre_start`, `replay` | `equipment/guard.py` | T-GRD-04, T-GRD-05 |
| 10 | Guard: register map and value limits, enforced again | `not_writable`, `out_of_limit` | `equipment/guard.py` | T-GRD-06 |

**Before the checks.** A line longer than 4096 bytes gets `too_large`. Requests above the per-source limit (50 per second, burst 100) or the global limit (200 per second, burst 400) get `rate_limited`. Connections above the caps (32 in total, 8 per source) are not served.

**After the checks.** If forwarding fails, the verifier denies the write with one of: `equipment_unreachable`, `unknown_outcome` (the guard may or may not have acted), `equipment_busy`, `equipment_error`, or `equipment_refused:<guard reason>`.

**Worked example.** A request from `gw2` signed with a wrong key passes the schema check and the gateway lookup, then fails the MAC check. The verifier writes `decision: deny, reason: forged` to its log and replies with the same. The control room shows the row with the identity *claimed (unverified)*, because the MAC did not verify, so the identity is not trusted.

---

## 6. Components

### 6.1 Gateway client (not in this repository)

The topology runs a gateway client at `/app/src/verifier/client.py`, but that file is not part of this repository. The protocol it must implement is fixed by the verifier:

- One JSON object per line, terminated by `\n`, with `gw_id`, `nonce`, `ts`, `unit`, `fc`, `addr`, `value` and `mac`.
- `mac` is HMAC-SHA256 over the canonical string `gw_id|nonce|ts|unit|fc|addr|value`, where `ts` is written in Python `repr` form, keyed with the gateway's key.
- The reply is one JSON line: `{"decision": ..., "reason": ...}`.

`ui/simulate.py` implements this protocol with `verifier_core.make_message`, so it is the working reference until the gateway client is added.

### 6.2 Verifier

`src/verifier/verifier_core.py` (79 lines) holds the decision logic, with no networking. `src/verifier/server.py` (193 lines) is the TCP server: it applies the limits, decides, forwards allowed writes to the guard, and writes the decision log.

**Constants in `verifier_core.py`**

| Name | Value | Meaning |
|---|---|---|
| `MAX_AGE_S` | 60.0 | requests older than this are expired |
| `MAX_FUTURE_S` | 5.0 | tolerated clock skew into the future; also the restart warm-up |
| `WRITABLE` | `{0: (0, 10), 1: (0, 1)}` | the register map: address to allowed value range |
| `FIELDS` | `gw_id`, `nonce`, `ts`, `unit`, `fc`, `addr`, `value` | the fields and types a request must carry |

**Constants in `verifier/server.py`**

| Name | Value | Meaning |
|---|---|---|
| `MAX_LINE` | 4096 | longest accepted line, in bytes |
| `SOCKET_TIMEOUT_S` | 5.0 | socket timeout |
| `MAX_TOTAL` | 32 | connections served at the same time |
| `MAX_PER_SOURCE` | 8 | connections per source address |
| `RATE_PER_S`, `BURST` | 50.0, 100.0 | per-source token bucket |
| `GLOBAL_RATE_PER_S`, `GLOBAL_BURST` | 200.0, 400.0 | global token bucket |
| `FORWARD_TIMEOUT_S` | 3.0 | timeout for the forward to the guard |

**Reasons the verifier can return** (in replies and in the log): `ok`, `bad_request`, `unknown_gateway`, `forged`, `expired`, `future_ts`, `pre_start`, `replay`, `not_writable`, `out_of_limit`, `too_large`, `rate_limited`, `equipment_unreachable`, `unknown_outcome`, `equipment_busy`, `equipment_error`, and `equipment_refused:<guard reason>`.

### 6.3 PLC guard

`src/equipment/guard.py` (182 lines) is the only endpoint on the equipment network that can write to the PLC emulator.

- It accepts JSON lines with `op` (`read` or `write`), `addr`, `value`, `unit`, `nonce`, `ts` and `mac`. The canonical string is `op|addr|value|unit|nonce|ts`, with `-` in place of the value of a read.
- It is keyed with the **verifier-equipment key**, which is separate from the gateway keys (`--key-file`, hex). A device that copies the verifier's IP and MAC does not have this key.
- It repeats the freshness, restart and replay checks with its own nonce cache, and enforces the same register map and value limits.
- It writes a holding register through pymodbus (`ModbusTcpClient`) to `--plc-host` and `--plc-port`.
- It replies `{"ok": true}` or `{"ok": false, "reason": ...}`. Reasons: `bad_request`, `forged`, `expired`, `future_ts`, `pre_start`, `replay`, `not_writable`, `out_of_limit`, `plc_unreachable`, `unknown_outcome`, `plc_error`, `busy` (more than 16 concurrent requests), and `too_large`.
- Reads also need the key (test `T-GRD-07`).

### 6.4 PLC emulator

`src/equipment/server.py` (118 lines) is a small Modbus TCP server.

- It supports function code 3 (read holding registers) and function code 6 (write single register), with 100 holding registers and a maximum protocol data unit of 253 bytes. Unsupported requests are answered with the protocol's exception codes (1 for illegal function, 2 for illegal address).
- It serves a connection only if the source address is in `--allow-src` (default `127.0.0.1`). Any other source is closed before a single Modbus byte is read, and recorded in `<log>.rejected.jsonl`, which is capped at 1000 lines.
- It logs accepted writes only, one JSON line each: `{"ts", "unit", "address", "value"}`.
- It is an emulator for tests. It is not a certified device, and no physical process is behind it.

### 6.5 Plant model

`src/plant/tank.py` (83 lines) is a lab-scale water tank with a pump (inflow), a valve (outflow) and a level sensor with seeded noise. It supports the physics tests of Sprint 2.1, and it is the process model for the planned Sprint 2.2 to 2.4 work. It is not yet connected to the PLC emulator.

The model, per step of `dt = 0.1 s`, from the file header:

```text
pump_state  <- u_pump  + (pump_state  - u_pump)  * exp(-dt / tau_pump)     exact first-order lag
valve_state <- u_valve + (valve_state - u_valve) * exp(-dt / tau_valve)
inflow  = a_in  * pump_state * dt
outflow = min(a_out * valve_state * sqrt(level / 100) * dt, level + inflow)
```

Parameters (`TankParams`): `dt_s` 0.1, `a_in_pct_per_s` 5.0, `a_out_pct_per_s` 2.0, `tau_pump_s` 1.0, `tau_valve_s` 0.5 and `sensor_sigma_pct` 0.3. These are the values locked in `docs/PREREG.md`.

Two results, computed by `docs/images/make_figures.py` from this model:

- The pump fully on, from 50 % with the valve closed, reaches 100 % at **11.00 s**, where the overflow clamp starts.
- The valve fully open, from 100 % with the pump off, reaches 0 % at **100.10 s**.

![Tank model](docs/images/tank-response.svg)

Thirteen unit tests (`T-TANK-01` to `T-TANK-13`) cover the initial state, command clamping, the hold when idle, the pump ramp, the first overflow time against the analytic ramp, the overflow clamp and mass balance, actuator lag and overshoot, the drain time against the analytic 100 s, no outflow from an empty tank, mass balance on random trajectories, rate bounds, and sensor noise (seeded, unbiased and clipped).

### 6.6 Containernet scenario (topology v2.8)

`sim/segmentation_topo.py` (450 lines) builds five Docker containers with Containernet and runs the security scenario. `sim/topo_helpers.py` (37 lines) holds the pure helper functions, which are unit tested on the host.

- Node image: `iiot-py:1`. Its Dockerfile is not in this repository.
- Nodes and addresses: `gw` 10.0.1.10, `atk` 10.0.1.66, `ver` 10.0.1.20 and 10.0.2.20, `eq` 10.0.2.2, and `rog` 10.0.2.66.
- Forwarding is disabled when each container is created (`net.ipv4.ip_forward=0`), so a container cannot switch it on at run time.
- The verifier serves on `10.0.1.20:5021` and forwards to the guard at `10.0.2.2:5020`. The guard forwards to the PLC emulator on `127.0.0.1:502`, which only accepts `127.0.0.1`.
- The scenario reports each check and a summary line, `SUMMARY n/m passed`. It exits with status 0 only if every check passes.
- The checks are the start-up check, `T-SEG-01` to `T-SEG-11`, and `T-HARD-04`: 13 in total. `T-SEG-09` to `T-SEG-11` are the guard checks: a forged write from the rogue device's own address, a forged write with a copied verifier address and MAC, and direct access to the PLC port.

Run it on a Linux host with Docker and Containernet (see [section 8.5](#85-containernet-scenario-optional)): `sudo python3 sim/segmentation_topo.py`. Containernet normally needs root.

### 6.7 Control room

`ui/` contains the Phase 1 control room, the lab launcher and the traffic generator.

| File | Role |
|---|---|
| `ui/telemetry.py` | tailing, normalisation, aggregation and the device probe |
| `ui/server.py` | HTTP server, API, Server-Sent Events, rate limit and security headers |
| `ui/static/index.html` | page structure |
| `ui/static/app.js` | rendering (text only), polling and the live feed |
| `ui/static/app.css` | styles for light and dark themes |
| `ui/lab_up.py` | starts the lab |
| `ui/simulate.py` | signed traffic generator |
| `ui/README.md` | component notes |

**How the data moves.** `telemetry.py` reads the verifier log from a byte offset, so it never re-reads old data. It keeps a partial last line until its newline arrives, and starts again from the beginning if the file becomes shorter. `normalize()` drops the MAC, reduces the nonce to an 8-character hash, and checks each field's type and range; a bad value becomes `null` rather than an error. `Aggregator` keeps the totals, the reasons, the verified and claimed counts (bounded), and the last 500 events. Browsers receive new events on `/api/stream`.

**Endpoints**

| Method and path | Returns |
|---|---|
| `GET /` | the page, with the security headers |
| `GET /static/app.js`, `GET /static/app.css` | assets from a fixed whitelist |
| `GET /api/summary` | totals, reasons, active and verified gateways, claimed identities, device status |
| `GET /api/events?limit=N` | the newest N events; N from 1 to 200, default 50 |
| `GET /api/stream` | Server-Sent Events, one `data:` line per decision; at most 5 clients, and 503 above that |
| any other method | `405` with `Allow: GET` |

Unknown paths return 404. Unknown query parameters return 400. More than 20 API requests per second from one client return 429.

**Security headers**, sent on every response:

```text
Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:;
                         connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'
X-Content-Type-Options: nosniff
X-Frame-Options: DENY
Referrer-Policy: no-referrer
Cache-Control: no-store
```

The `Server` header is empty, so the product name and version are not disclosed (finding F-02, fixed).

**The page.** Six key figures (total requests, allowed, denied, active gateways in the last 30 seconds, device status and live-feed status), a table of decisions by reason, a table of verified gateways, a table of claimed identities, and a live feed of the newest 100 decisions. The page renders text only (`textContent`) and never uses `innerHTML`.

![Control room layout: a wireframe drawn from the page structure, with example values from one verification run](docs/images/control-room-wireframe.svg)

### 6.8 Lab launcher and traffic generator

**`ui/lab_up.py`** starts three processes on loopback: the PLC emulator on 5020, the guard on 5030 and the verifier on 5021. It writes fresh keys to `runtime/keys.json` (three gateways, `gw1` to `gw3`, each with a random 32-byte key) and `runtime/eq.key`, both with mode 0600. It deletes the old logs, waits 6 seconds for the restart warm-up, prints `lab ready`, and stops all three processes on Ctrl+C or SIGTERM.

**`ui/simulate.py`** sends signed requests to the verifier at a set rate. The mix is about 75 % valid writes, 10 % out-of-limit writes, 10 % forged requests (signed with a random key) and 5 % replays of earlier valid requests. It refuses any host other than `127.0.0.1`.

---

## 7. Data formats

### 7.1 Gateway request (one JSON line)

```json
{"gw_id": "gw1", "nonce": "b071c98f9c1a0b11", "ts": 1798273331.0972464, "unit": 1, "fc": 6,
 "addr": 0, "value": 3, "mac": "<64 hexadecimal characters>"}
```

The canonical string that is signed is `gw1|b071c98f9c1a0b11|1798273331.0972464|1|6|0|3`.

### 7.2 Verifier reply (one JSON line)

```json
{"decision": "allow", "reason": "ok"}
```

### 7.3 Verifier decision log (`runtime/verifier.jsonl`)

```json
{"ts": 1798273331.1, "decision": "allow", "reason": "ok", "gw_id": "gw1", "nonce": "b071c98f9c1a0b11", "addr": 0, "value": 3}
```

This file keeps the raw nonce and the gateway id. Treat it as sensitive evidence.

### 7.4 Verifier to guard (forwarded write)

```json
{"op": "write", "addr": 0, "value": 3, "unit": 1, "nonce": "v-3f9a1c2e4b5d6a7b8c9d0e1f", "ts": 1798273331.1, "mac": "<64 hexadecimal characters>"}
```

Each forward gets a fresh nonce: `v-` followed by 24 hexadecimal characters. The guard verifies the MAC with the verifier-equipment key.

### 7.5 Guard reply and guard log

```json
{"ok": false, "reason": "forged"}
```

The guard log (`runtime/guard.jsonl`) holds the same reply with a timestamp added: `{"ts": ..., "ok": false, "reason": "forged"}`.

### 7.6 PLC write log (`runtime/plc_writes.jsonl`)

```json
{"ts": 1798273331.2, "unit": 1, "address": 0, "value": 3}
```

Only accepted writes are logged.

### 7.7 Control room event (normalised)

```json
{"ts": 1798436446.1363227, "iso": "2026-12-28T05:40:46Z", "gateway": "gw3", "gateway_verified": true,
 "device": "plc-1", "op": "write", "addr": 0, "value": 50, "decision": "deny",
 "reason": "out_of_limit", "nonce_ref": "0d0ff520"}
```

| Field | Meaning |
|---|---|
| `ts`, `iso` | verifier time of the decision, as a number and as UTC text |
| `gateway` | gateway id as claimed in the request (`null` if absent) |
| `gateway_verified` | `true` only if the MAC verified; `bad_request`, `unknown_gateway` and `forged` are never verified |
| `device` | always `plc-1` in Phase 1, because the log has no unit field yet |
| `op` | always `write` in Phase 1 (the verifier handles writes only) |
| `addr`, `value` | the requested address and value; `null` when missing or outside 0 to 65535 |
| `decision`, `reason` | `allow` or `deny`, and the reason |
| `nonce_ref` | first 8 hexadecimal characters of the SHA-256 of the nonce; the raw nonce is never sent |

### 7.8 Control room summary (`GET /api/summary`)

Real output from a small test log, abridged:

```json
{
  "total": 3,
  "allowed": 1,
  "denied": 2,
  "reasons": {"ok": 1, "forged": 1, "out_of_limit": 1},
  "gateways_active": ["gw1", "gw3"],
  "gateways": {
    "gw1": {"requests": 1, "last_verified": 1798436446.1363227},
    "gw3": {"requests": 1, "last_verified": 1798436446.1363227}
  },
  "claimed": {"gw2": 1},
  "device": {"id": "plc-1", "up": false, "checked_at": 1798436446.138865}
}
```

`device.up` is `false` in this example because the test pointed the probe at a closed port. The probe reports `false` whenever the PLC port does not accept connections.

---

## 8. Installation

### 8.1 Requirements

| Item | Version used for verification | Needed for |
|---|---|---|
| Linux (Ubuntu) | 24.04 | everything; on Windows, use WSL2 |
| Python | 3.12.3 | everything |
| pymodbus | 3.16.3 | the guard and the verifier's import chain, and the Modbus tests |
| pytest | 9.2.0 | the test suite |
| Docker and Containernet | not available in the verification sandbox | the Containernet scenario only |
| nmap | 7.94 | port checks ([section 13](#13-security-testing-with-nmap-and-tcpdump)) |
| tcpdump | 4.99.4 | capture ([section 13](#13-security-testing-with-nmap-and-tcpdump)) |
| librsvg (`rsvg-convert`) | 2.58.0 | optional: PNG previews of the SVG figures |

### 8.2 Install

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

`requirements.txt` pins `pymodbus==3.16.3` and `pytest==9.2.0`. The control room uses only the Python standard library. The verifier and the lab need pymodbus, because the verifier imports the guard module, and the guard imports pymodbus.

### 8.3 Check the install

```bash
python3 -m pytest -q tests
```

Expected: `74 passed`, in about one minute.

### 8.4 Windows

The commands are written for a Linux shell. On Windows, install WSL2 with Ubuntu and run everything inside it. The lab uses TCP on `127.0.0.1` inside that Linux environment.

### 8.5 Containernet scenario (optional)

The scenario needs Docker, Containernet, the image `iiot-py:1` and the gateway client at `/app/src/verifier/client.py`. The image's Dockerfile and the client are not in this repository, so the scenario cannot run from this repository alone. See [limitation 11](#14-known-limitations).

---

## 9. Quick start: lab and control room

Open three terminals in the repository root, with the virtual environment active.

**Terminal 1: the lab**

```bash
python3 ui/lab_up.py
```

Expected output:

```text
lab ready: verifier 127.0.0.1:5021, guard 127.0.0.1:5030, plc 127.0.0.1:5020
gateways: gw1, gw2, gw3. keys: runtime/keys.json. logs: runtime/*.jsonl
```

The verifier denies every request for the first 5 seconds after it starts (the restart warm-up). `lab_up.py` waits for that period, so the lab is ready only once the `lab ready` line appears.

**Terminal 2: the control room**

```bash
python3 ui/server.py
```

Expected output: `control room on http://127.0.0.1:8080 (read-only)`. Open <http://127.0.0.1:8080> in a browser.

**Terminal 3: traffic**

```bash
python3 ui/simulate.py --rate 5
```

Press Ctrl+C to stop. The generator prints how many requests it sent, and how each kind was decided. An example from one run:

```text
sent 60
  forged        deny   forged         7
  out_of_limit  deny   out_of_limit   3
  replay        deny   replay         6
  valid         allow  ok             44
```

**What you should see.** The totals grow, the live feed shows new rows with the newest first, forged requests appear as *claimed (unverified)*, and the device shows *online*.

**Check everything at once** (the lab and the control room must be running):

```bash
python3 tests/system/check_phase1_e2e.py
```

Expected last line: `FAILURES: 0`. The 15 checks compare the control room with an independent count of the raw log, measure the stream lag, and search every API reply for keys, MACs and raw nonces.

Stop the lab and the control room with Ctrl+C in their terminals.

---

## 10. Tests

### 10.1 Suites

| Suite | File | Tests | Needs | Covers |
|---|---|---|---|---|
| unit | `tests/unit/test_tank.py` | 13 | Python | plant model physics (`T-TANK-01` to `13`) |
| unit | `tests/unit/test_replay_restart.py` | 11 | Python | restart rule, nonce cache, limits, freshness |
| unit | `tests/unit/test_topo_helpers.py` | 6 | Python | scenario helpers: quoting, JSON parsing, detached servers |
| unit | `tests/unit/test_ui_telemetry.py` | 9 | Python | tailing, normalisation, aggregation bounds, device probe |
| integration | `tests/integration/test_guard.py` | 9 | pymodbus, loopback | `T-GRD-01` to `09` |
| integration | `tests/integration/test_verifier_path.py` | 7 | pymodbus, loopback | `T-VER-01` to `07` |
| integration | `tests/integration/test_hardening.py` | 6 | loopback | `T-HARD-01`, `02`, `03`, `05`; `T-REP-01`; `T-EQ-03` |
| integration | `tests/integration/test_equipment_allowlist.py` | 2 | pymodbus, loopback | `T-EQ-01`, `T-EQ-02` |
| integration | `tests/integration/test_replay_wiring.py` | 1 | loopback | `T-REP-01` (wiring) |
| integration | `tests/integration/test_ui_server.py` | 10 | loopback | headers, validation, methods, stream, limits, bind refusal |
| system | `tests/system/check_phase1_e2e.py` | 15 checks | lab and control room running | control room against the raw log, secrets, stream lag, refusals |
| scenario | `sim/segmentation_topo.py` | 13 checks | Docker, Containernet, image | start-up, `T-SEG-01` to `11`, `T-HARD-04` |

**Totals:** 74 pytest tests (39 unit and 35 integration), 15 end-to-end checks, and 13 scenario checks.

### 10.2 Commands

```bash
python3 -m pytest -q tests                  # 74 passed
python3 -m pytest -q tests/unit             # 39 passed
python3 -m pytest -q tests/integration      # 35 passed
python3 -m pytest -q tests/unit/test_tank.py
```

### 10.3 Test IDs

The IDs below come from the test names and the comments in the test files and the scenario.

| ID | What it checks |
|---|---|
| `T-TANK-01` to `13` | plant model (see [section 6.5](#65-plant-model)) |
| `T-VER-01` | a valid command reaches the PLC through the guard |
| `T-VER-02` | a tampered command never reaches the PLC |
| `T-VER-03` | a replayed command is denied, and written once |
| `T-VER-04` | an out-of-limit command never reaches the PLC |
| `T-VER-05` | guard down: fail closed |
| `T-VER-06` | a verifier with the wrong equipment key is refused by the guard |
| `T-VER-07` | forwarded writes use fresh nonces |
| `T-GRD-01` | a valid signed write reaches the PLC |
| `T-GRD-02` | a device without the key is refused |
| `T-GRD-03` | a tampered value is refused |
| `T-GRD-04` | a replay is refused |
| `T-GRD-05` | a request from before a guard restart is refused |
| `T-GRD-06` | the register map holds even when the key is valid |
| `T-GRD-07` | reads need the key |
| `T-GRD-08` | PLC down is reported as a failure |
| `T-GRD-09` | an oversized line is refused |
| `T-HARD-01` | an oversized line is refused and the server stays up |
| `T-HARD-02` | a slow client does not block the others |
| `T-HARD-03` | the rate limit applies per source |
| `T-HARD-04` | flood (scenario) |
| `T-HARD-05` | the per-source connection cap holds |
| `T-EQ-01` | only allowed sources are served |
| `T-EQ-02` | the Modbus subset is unchanged |
| `T-EQ-03` | the rejected-source log is capped |
| `T-REP-01` | a restart replay is denied; in the wiring test, the start rule runs before the forward (this ID appears in two files, see [limitation 13](#14-known-limitations)) |
| `T-SEG-01` to `11` | scenario checks: segmentation and forwarding; `T-SEG-09` to `11` cover the guard |

---

## 11. Pre-registration and experiments

> [!NOTE]
> **Naming.** The control room has phases P1 to P4 ([section 16](#16-roadmap)). `docs/PREREG.md` also uses the word "Phase 2" for the process-aware testbed. The two are unrelated.

### 11.1 Why pre-register

A pre-registration fixes the questions, the tests, the pass criteria and the amendment rules before the data are collected. Changes made after a run are recorded as amendments, and failed runs stay on record. This is how the project avoids moving the goalposts quietly.

### 11.2 The S1 security sequence

S1 is a sequence of security steps. Each step adds one control, has its own tests, and is recorded in the development record (`docs/PREREG_S1.md`, which is not in this repository). The gap IDs below are the ones cited in code comments; the full gap register is in the development record.

| Step | Control | Gap (code comment) | Status |
|---|---|---|---|
| 1 | restart replay: deny requests created before process start + 5 s | G1 (`verifier_core.py`) | ✅ implemented; unit tests verified |
| 2 | equipment source allowlist: the PLC serves only allowed sources | L4 and L5 at IP level (`equipment/server.py`) | ✅ implemented; `T-EQ-01` and `T-EQ-02` verified |
| 3 | forwarding control: containers cannot forward, set at creation | not cited in code | ✅ implemented in topology v2.8; system checks recorded |
| 4 | resource limits: line cap, timeouts, token buckets, connection caps | not cited in code | ✅ implemented; `T-HARD-01`, `02`, `03`, `05` verified; `T-HARD-04` recorded |
| 5 | PLC guard: second HMAC check and register map on the equipment side | L5 (`guard.py`) | ✅ implemented; `T-GRD-*` and `T-VER-*` verified; `T-SEG-09` to `11` recorded |
| 6 | ARP poisoning test | not applicable | ⏳ planned |
| 8 | TLS and a decision on zone confidentiality | not applicable | ⏳ planned (finding F-03) |
| 9 | audit tamper test | not applicable | ⏳ planned |
| 10 | key rotation and revocation | not applicable | ⏳ planned |

Steps 6, 8, 9 and 10 are open in the development record. Step 7 is not described in this repository, so it is not listed here.

### 11.3 Amendments and run records

- **A1** adds `T-SEG-09` to `11` for the guard.
- **A2** makes `T-SEG-07` measure guard decisions instead of PLC allowlist rejections, and adds `T-VER-06` and `T-VER-07`.
- **A3** was written after the first valid run of topology v2.7 (12 of 13, with `T-SEG-10` failing). It tightens `T-SEG-11` to the exact text "Connection refused", fixes the flush and learn steps of `T-SEG-10`, takes the evidence from the reply or the guard log, and treats an attempt that was not delivered as a FAIL. That run stays on record as FAIL.
- **A4** is proposed but not yet pre-registered: generic deny replies, to close finding F-01.

### 11.4 Sprint 2.1 pre-registration (`docs/PREREG.md`)

- Locks the plant parameters ([section 6.5](#65-plant-model)).
- Lists the tests `T-TANK-01` to `13`. All of them are in this repository.
- Sets the controller and operator parameters for Sprints 2.2 and 2.3: pump on below 30 % and off above 80 %, an alarm at 90 %, a hard maximum of 85 % for the pump-off set-point, an interlock that blocks pump-on at 85 % or more, and a slew limit of 10 % per minute.
- Sets the success criteria for Sprint 2.4 (planned, not yet evaluated): the two baselines (B0 and B1) must overflow in at least 19 of 20 runs as a sanity check; the protected configuration (B2, ours) must show zero overflows in 20 of 20 runs; zero accepted replays (S3); zero accepted zone direct writes (S4); zero unsafe gateway steps accepted (S5); at most 1 % false denials on nominal operator commands; all runs reported, with bootstrap confidence intervals.

### 11.5 Recorded runs of the scenario

These results come from the development record. They are not re-run here.

- **v2.3**: the first valid pass, 7 of 7.
- **v2.4**: 8 of 9. The check on the verifier's forwarding failed, because the verifier container had forwarding enabled. v2.5 disabled it at creation, and passed 9 of 9.
- **v2.6**: the first run used an old verifier image, so it was invalid. The valid run passed 10 of 10.
- **v2.7**: the first attempt failed at start-up, because the image held verifier v3 instead of v4, so it was invalid. The first valid run passed 12 of 13, with `T-SEG-10` failing; that run is kept as FAIL and led to amendment A3.
- **v2.8**: 13 of 13. `T-SEG-11` now requires the exact text and runs before the spoof, and `T-SEG-10` uses the flush and learn steps of A3.

Two checks were added after failures were found: `T-SEG-06` (the management path) and a strict version of `T-SEG-07`. A loose prefix match in `T-SEG-11` was found and tightened to the exact text.

---

## 12. Results and evidence

### 12.1 Verified in this repository

| Result | Value | How to reproduce |
|---|---|---|
| Test suite | 74 passed | `python3 -m pytest -q tests` |
| Tank fill to 100 % | 11.00 s | `python3 docs/images/make_figures.py` |
| Tank drain to 0 % | 100.10 s | as above |
| Control room totals | equal to an independent recount of the raw log in every run | `python3 tests/system/check_phase1_e2e.py` (expect `FAILURES: 0`) |
| Stream lag | under 0.5 s in every recorded run (maximum 0.47 s); target 1 s | the `stream lag` line of the end-to-end check |
| Ingestion load | 1000 records at 200 per second, all visible within 0.02 s of the last write | a synthetic writer into a temporary log, read by the control room |
| Secrets in replies | none: no key, no MAC, no raw nonce (68 nonces checked in one run) | the end-to-end checks |
| Port exposure on loopback | 5020, 5021, 5030 and 8080 open | `nmap -Pn -sT -sV -p 5020,5021,5030,8080 127.0.0.1` |
| Port exposure on the non-loopback address | the same four ports closed | nmap against the host's own non-loopback address |
| Cleartext zone traffic | 5 of 5 signed requests readable on the wire | `sudo tcpdump -i lo -A -s0 'tcp port 5021'` |

### 12.2 Recorded, not re-run here

These come from the development record. Do not quote them until they are re-run and their logs are added to the repository.

| Result | Reported value | What is needed to verify it |
|---|---|---|
| Containernet scenario v2.8 | 13 of 13 checks | Docker, Containernet, the image `iiot-py:1` and the gateway client |
| Gateway core | 15 self-tests; a mutation test caught all 7 injected faults; decision latency in microseconds | `gateway_core.py` and its test notebook |
| ML intrusion detection | reported in the development record | WUSTL and Edge-IIoTset data, the pipeline, and a re-run with frozen thresholds |

### 12.3 Figure

![Test levels](docs/images/test-levels.svg)

---

## 13. Security testing with nmap and tcpdump

### 13.1 Setup

The checks in this section ran in the verification sandbox: Ubuntu 24.04, nmap 7.94 and tcpdump 4.99.4. The lab was running on `127.0.0.1` during the scans, with `ui/lab_up.py` and `ui/server.py`. The second scan used the host's non-loopback address. They have not yet been run on a WSL2 host; [section 13.6](#136-repeat-on-your-machine) describes how to run them there.

### 13.2 Port exposure

```bash
nmap -Pn -sT -sV -p 5020,5021,5030,8080 127.0.0.1
nmap -Pn -sT -p 5020,5021,5030,8080 <non-loopback address of the host>
```

Result, with the lab running: on `127.0.0.1` the four ports are open. From the non-loopback address all four are closed. The evidence is in `docs/evidence/nmap_loopback.txt` and `docs/evidence/nmap_non_loopback.txt`.

The Phase 1 processes listen on loopback only, so nothing on the network can reach them. That is the intended exposure for Phase 1. The `-sV` probes also show how the verifier answers unknown input (finding F-01 below): the fingerprint includes `{"decision": "deny", "reason": "bad_request"}`.

### 13.3 Cleartext capture

Terminal A runs the capture, and terminal B sends five signed requests:

```bash
sudo tcpdump -i lo -A -s0 'tcp port 5021'        # terminal A
python3 ui/simulate.py --count 5 --rate 5         # terminal B
```

The capture shows each JSON request in plain text, including the gateway id, the nonce, the address, the value and the MAC. The excerpt in `docs/evidence/tcpdump_loopback_excerpt.txt` has the MAC values redacted, and the TCP header bytes removed. One line in the same form:

```text
{"gw_id": "gw3", "nonce": "b071c98f9c1a0b11", "ts": 1798273331.0972464, "unit": 1, "fc": 6, "addr": 0, "value": 0, "mac": "<redacted>"}
```

An attacker on the path can read commands and identities. A captured request cannot be replayed through the verifier while its nonce is remembered, but confidentiality is not protected (finding F-03). TLS is the planned fix (step 8).

### 13.4 Scan visibility

One `nmap -sV` run against the verifier port produced 47 `bad_request` records in the verifier log, and the control room showed them. That helps detection, but there is no rate alert yet (finding F-04).

### 13.5 Findings

| ID | Finding | Evidence | Severity | Status |
|---|---|---|---|---|
| F-01 | The verifier answers every connection with its decision and a specific reason. A client can tell `unknown_gateway` from `forged`, which reveals whether a gateway id exists. No key and no bypass is exposed. | `docs/evidence/nmap_loopback.txt` (probe fingerprint) | Medium | Open. Planned: generic `deny` replies, with the reasons kept in the log. Needs amendment A4 first, because the S1 evidence was produced with the current replies. |
| F-02 | The control room sent its product name and version in the `Server` header. | nmap banner `ZTACControlRoom/1.0` before the fix | Low | ✅ Fixed. A regression assertion is in `test_ui_server.py`. |
| F-03 | Zone traffic is cleartext. Gateway id, nonce, address, value and MAC can be read on the wire. | `docs/evidence/tcpdump_loopback_excerpt.txt` | High for confidentiality | Open until TLS or mTLS (step 8). |
| F-04 | One `nmap -sV` run produced 47 `bad_request` records, with no alert. | the verifier log of that run | Info (useful for detection) | Open. A scan-rate alert is planned for Phase 2. |
| F-05 | The traffic generator printed a `BrokenPipeError` traceback when its output was piped into `head`. | observed during testing | Low | ✅ Fixed (default SIGPIPE handling). |

### 13.6 Repeat on your machine

On a WSL2 Ubuntu host, the checks take about a minute. Install the tools once:

```bash
sudo apt install -y nmap tcpdump
```

Then, with the lab (`ui/lab_up.py`) and the control room (`ui/server.py`) running in their own terminals:

```bash
nmap -Pn -sT -sV -p 5020,5021,5030,8080 127.0.0.1                 # port exposure on loopback
sudo tcpdump -i lo -A -s0 'tcp port 5021'                         # terminal C: capture
python3 ui/simulate.py --count 5 --rate 5                         # terminal D: five signed requests
```

Stop the capture with Ctrl+C. Wireshark was not run in the verification, so the results above are the tcpdump results. To read the same capture in Wireshark, open the saved file and use *Follow > TCP Stream*. Save the capture with `-w zone.pcap` if you want a file to open.

---

## 14. Known limitations

1. **No login.** The control room has no user accounts, because Phase 1 binds to loopback only. Anyone who can read the runtime files on the host can read the evidence.
2. **The page is not browser-tested.** Its JavaScript passed a syntax check (`node --check`), and its data source is tested through the API. Open it in a browser and check it before a demonstration.
3. **Cleartext zone traffic** (finding F-03).
4. **Decision reasons are visible to any client** (finding F-01; amendment A4 is planned).
5. **No alerts for scans** (finding F-04).
6. **The PLC is an emulator** of a Modbus subset (FC3 and FC6). It is not a certified device, and no physical process is attached in the lab. The tank model is tested as software, but it is not yet wired to the PLC.
7. **One device name for all traffic.** The verifier log has no unit field, so the control room labels every request `plc-1`.
8. **One host, one kernel.** The lab runs on one host with loopback networking, and the Containernet containers share the host kernel. There is no hardware in the loop.
9. **Plain key files.** `lab_up.py` writes the keys as files with mode 0600. There is no secret manager, rotation or revocation yet (step 10).
10. **Logs are not tamper-evident.** The decision log keeps raw nonces and gateway ids, and it is not hash-chained yet (Phase 3).
11. **The scenario cannot run from this repository alone.** It needs the image `iiot-py:1` (its Dockerfile is not included) and the gateway client `src/verifier/client.py` (not included).
12. **`docs/PREREG_S1.md` is not in this repository.** The scenario and the design document refer to it; it is kept in the development record.
13. **One test ID runs twice.** `T-REP-01` appears in `test_replay_wiring.py` and in `test_hardening.py`.
14. **The verifier needs pymodbus.** The verifier imports the guard module, which imports pymodbus, even though the verifier talks to the guard only over TCP. Moving the shared request format into its own module would remove that dependency.
15. **Gateway core, ML and ledger code are not in this repository.** Their results are recorded in the development record only.
16. **No CI and no license file.** There is no continuous-integration configuration and no license yet ([section 22](#22-author-license-and-citation)).
17. **"Phase" has two meanings.** The control-room phases P1 to P4 are unrelated to the process-aware testbed "Phase 2" in `docs/PREREG.md`.

---

## 15. Troubleshooting

| Symptom | Likely cause | What to do |
|---|---|---|
| `ModuleNotFoundError: No module named 'verifier_core'` | you are not in the repository root, or `src/` is missing | run from the repository root. `ui/lab_up.py` now prints a clear message when `src/` is missing |
| `lab ready` never appears | a port is already in use, or a process exited | read `runtime/*.err`, and stop old processes that use ports 5020, 5021 or 5030 |
| every request is denied with `pre_start` for a few seconds | the restart warm-up (5 s), by design | wait for `lab ready`; the verifier fails closed while it warms up |
| nmap shows every port closed | the lab or the control room is not running | start them first (this happened during testing) |
| `BrokenPipeError` when `simulate.py` output goes into `head` | fixed in `simulate.py` (default SIGPIPE handling) | update the file; the error no longer appears |
| `cannot read from timed out object` in your own client | the client reads an `http.client` response again after a timeout | read the stream with a raw socket or in a thread; the end-to-end check does this |
| `Bad substitution` when running a shell script | `${PIPESTATUS[0]}` is bash syntax, and `/bin/sh` on Ubuntu is dash | run the script with `bash`, not `sh` |
| background jobs stop when the command that started them returns | observed in the verification sandbox | run the lab and the control room in separate terminals |
| the UI test fails to import `server` | two modules are named `server` | the UI test loads `ui/server.py` under a unique name; keep it that way |
| the scenario cannot start the image | `iiot-py:1` is not built (its Dockerfile is not in this repository) | build it from the Dockerfile in the development record |
| Wireshark does not show the loopback traffic | not verified in this repository | use `tcpdump` in WSL2, as in [section 13](#13-security-testing-with-nmap-and-tcpdump) |
| the `docs/PREREG_S1.md` link is broken | the file is in the development record | see [limitation 12](#14-known-limitations) |

## 16. Roadmap

![Status map: verified, recorded and planned work](docs/images/roadmap.svg)

| Phase | Scope | Exit criteria |
|---|---|---|
| **P1, done** | read-only control room, lab launcher, traffic generator, tests | all tests pass; the demo runs end to end; nmap and tcpdump results recorded |
| **P2** | user accounts; password hashing with argon2id; multi-factor authentication for operators; roles (viewer, operator, engineer, auditor, admin); requests from the UI through the gateway; a request explorer; scan-rate alerts; a ZAP baseline | no high findings in the ZAP baseline; CSRF and role tests pass; a user request appears in the feed with the user's identity |
| **P3** | TLS for the UI and the zone; mTLS between services; a hash-chained audit log with periodic anchoring; hardened containers (non-root, read-only file system, dropped capabilities); an SBOM and a dependency-scan gate; key rotation | `tcpdump` shows only encrypted records; the chain check detects a modified record; the scan gate is green |
| **P4** | ledger anchoring of decisions (Hyperledger Besu with QBFT); ML intrusion detection in shadow mode; a pilot with an industry partner | pilot acceptance; detection metrics reported on held-out data |

**Research track** (from the development record):

- S1 steps 6, 8, 9 and 10 (planned).
- Sprint 2.2: OpenPLC on the testbed. Blocked: the container image pull failed, and the cause is not diagnosed.
- Sprint 2.4: evaluation against the pre-registered criteria (planned).

---

## 17. Innovation proposals

These are proposals to evaluate. None of them is implemented or validated. Each needs its own test plan before anyone relies on it.

| # | Idea | Gap it addresses | How to validate | Cost and risk |
|---|---|---|---|---|
| 1 | **Physics-aware guard.** Refuse an authentic write when the tank model predicts an overflow within a safety horizon, from the measured level and the actuator lag. | authenticated but unsafe commands, from an insider or a compromised gateway | the planned S5 scenario in `docs/PREREG.md`: zero unsafe steps accepted | a model mismatch can cause false denials; the guard must be conservative; it adds a latency budget |
| 2 | **Independent decision auditor.** Re-run `verify()` over the logged records and flag any decision that does not reproduce. | trust in the logs; detects a tampered log or a logic bug | modify logs in a test copy and measure the detection rate | needs the state at each point, so log the process start times and the nonces |
| 3 | **Revocation epochs anchored on a ledger.** Publish a hash for each revocation epoch. The verifier accepts a gateway only in a current epoch, and fails closed when the epoch is stale. | slow or unreliable revocation | measure the revocation delay against the stale window | depends on ledger availability; the stale window is a trade-off |
| 4 | **Decoy registers.** Map unused holding registers to honeypots. Any write to them is a high-confidence intrusion signal. | reconnaissance and blind writes | scan and write attempts; precision is 1 by construction; measure coverage | covers only the decoy addresses |
| 5 | **Two-person rule for high-impact writes.** A write above a threshold needs valid HMACs from two different gateways. | a single compromised gateway key | tests with one key and with two keys; measure the latency cost | operational friction |
| 6 | **Property-based tests for the decision logic.** Generate random requests and check the invariants: no `allow` without a valid MAC, no `allow` outside the register map, no accepted replay inside the window. | cases chosen by hand | a property-test suite that reports shrunk counterexamples when an invariant fails | effort; the properties must be stated precisely |
| 7 | **Scan-aware adaptive trust.** Turn the `bad_request` rate per source into a throttle and a visible risk score. | scan noise (finding F-04) | replay captured scan traffic; measure time to detection and false positives | honest clients with bugs can look like scanners |
| 8 | **Zero-touch gateway enrolment.** Gateways obtain short-lived tokens after a challenge, so long-term keys never sit in a gateway's configuration. | key handling (step 10) | a rotation drill with zero dropped valid writes | needs an enrolment authority, which the control room could become in P2 |

---

## 18. Repository layout

```text
ztac/
├── docs/
│   ├── evidence/
│   │   ├── nmap_loopback.txt
│   │   ├── nmap_non_loopback.txt
│   │   └── tcpdump_loopback_excerpt.txt
│   ├── images/
│   │   ├── architecture.svg
│   │   ├── control-room-wireframe.svg
│   │   ├── make_figures.py
│   │   ├── roadmap.svg
│   │   ├── tank-response.svg
│   │   ├── telemetry.svg
│   │   ├── test-levels.svg
│   │   └── write-path.svg
│   ├── PREREG.md
│   └── PRODUCT_DESIGN.md
├── sim/
│   ├── segmentation_topo.py
│   └── topo_helpers.py
├── src/
│   ├── equipment/
│   │   ├── guard.py
│   │   └── server.py
│   ├── plant/
│   │   └── tank.py
│   └── verifier/
│       ├── server.py
│       └── verifier_core.py
├── tests/
│   ├── integration/
│   │   ├── test_equipment_allowlist.py
│   │   ├── test_guard.py
│   │   ├── test_hardening.py
│   │   ├── test_replay_wiring.py
│   │   ├── test_ui_server.py
│   │   └── test_verifier_path.py
│   ├── system/
│   │   └── check_phase1_e2e.py
│   └── unit/
│       ├── test_replay_restart.py
│       ├── test_tank.py
│       ├── test_topo_helpers.py
│       └── test_ui_telemetry.py
├── ui/
│   ├── static/
│   │   ├── app.css
│   │   ├── app.js
│   │   └── index.html
│   ├── lab_up.py
│   ├── README.md
│   ├── server.py
│   ├── simulate.py
│   └── telemetry.py
├── .gitignore
├── README.md
└── requirements.txt
```

| Path | Purpose |
|---|---|
| `src/verifier/` | decision logic (`verifier_core.py`) and the TCP verifier (`server.py`) |
| `src/equipment/` | the PLC guard (`guard.py`) and the PLC emulator (`server.py`) |
| `src/plant/tank.py` | the tank model (Sprint 2.1) |
| `sim/` | the Containernet scenario v2.8 and its helpers |
| `ui/` | the control room, the lab launcher and the traffic generator |
| `tests/unit/`, `tests/integration/` | the pytest suites (74 tests) |
| `tests/system/check_phase1_e2e.py` | end-to-end checks for the control room |
| `docs/PRODUCT_DESIGN.md` | the product design: requirements, threat model, UI and API specification, roadmap |
| `docs/PREREG.md` | the pre-registration for the process-aware testbed (Sprint 2.1 onwards) |
| `docs/evidence/` | the nmap and tcpdump evidence |
| `docs/images/` | the SVG figures and the script that generates them |
| `requirements.txt` | pinned Python dependencies |
| `.gitignore` | ignores runtime files, keys, caches and virtual environments |
| `README.md` | this file |

---

## 19. Configuration reference

Each program takes command-line options. The blocks below are the `--help` output of each program, generated from the code when this README was built.

<details>
<summary><code>python3 ui/server.py --help</code></summary>

```text
usage: server.py [-h] [--host HOST] [--port PORT] [--log LOG]
                 [--plc-host PLC_HOST] [--plc-port PLC_PORT]

ZTAC control room (read-only, loopback)

options:
  -h, --help           show this help message and exit
  --host HOST
  --port PORT
  --log LOG
  --plc-host PLC_HOST
  --plc-port PLC_PORT
```

</details>

<details>
<summary><code>python3 ui/simulate.py --help</code></summary>

```text
usage: simulate.py [-h] [--host HOST] [--port PORT] [--keys KEYS]
                   [--rate RATE] [--count COUNT]

lab traffic generator (loopback only)

options:
  -h, --help     show this help message and exit
  --host HOST
  --port PORT
  --keys KEYS
  --rate RATE    requests per second
  --count COUNT  stop after N requests (0 = until Ctrl+C)
```

</details>

<details>
<summary><code>python3 src/verifier/server.py --help</code></summary>

```text
usage: server.py [-h] [--host HOST] [--port PORT] [--eq-host EQ_HOST]
                 [--eq-port EQ_PORT] --eq-key-file EQ_KEY_FILE [--log LOG]
                 --keys KEYS

options:
  -h, --help            show this help message and exit
  --host HOST
  --port PORT
  --eq-host EQ_HOST     PLC guard host (equipment LAN)
  --eq-port EQ_PORT     PLC guard port
  --eq-key-file EQ_KEY_FILE
                        hex verifier-equipment key (shared with the guard)
  --log LOG
  --keys KEYS           JSON file: {"gw_id": "<hex secret>"}
```

</details>

<details>
<summary><code>python3 src/equipment/guard.py --help</code></summary>

```text
usage: guard.py [-h] [--host HOST] [--port PORT] [--plc-host PLC_HOST]
                [--plc-port PLC_PORT] --key-file KEY_FILE [--log LOG]

options:
  -h, --help           show this help message and exit
  --host HOST
  --port PORT
  --plc-host PLC_HOST
  --plc-port PLC_PORT
  --key-file KEY_FILE  hex key shared with the verifier (not a gateway key)
  --log LOG
```

</details>

<details>
<summary><code>python3 src/equipment/server.py --help</code></summary>

```text
usage: server.py [-h] [--host HOST] [--port PORT] [--log LOG]
                 [--allow-src ALLOW_SRC]

options:
  -h, --help            show this help message and exit
  --host HOST
  --port PORT
  --log LOG
  --allow-src ALLOW_SRC
                        comma-separated source IPs allowed to connect
                        (default: loopback only)
```

</details>

**Ports**

| Process | Lab (`ui/lab_up.py`) | Topology v2.8 |
|---|---|---|
| PLC emulator | `127.0.0.1:5020` | `127.0.0.1:502`, inside the `eq` node |
| PLC guard | `127.0.0.1:5030` | `10.0.2.2:5020` |
| Verifier | `127.0.0.1:5021` | `10.0.1.20:5021` |
| Control room | `127.0.0.1:8080` | not part of the topology |

`ui/lab_up.py` takes no options; its ports are fixed as in the table.

---

## 20. Glossary

| Term | Meaning in this project |
|---|---|
| OT, IIoT | operational technology (plant control systems); industrial Internet of Things |
| PLC | programmable logic controller: holds registers that drive a process |
| Modbus TCP | a request-response protocol for reading and writing registers over TCP |
| HMAC-SHA256 | a keyed hash that shows a message came from someone holding the key |
| nonce | a number used once; the verifier remembers nonces to refuse replays |
| replay | sending a captured valid message again |
| restart rule | after a process starts, refuse requests created before start + 5 s, because the nonce memory was lost |
| fail closed | when information is missing or stale, deny |
| zone, equipment LAN | network segments: the zone holds gateways and attackers; the equipment LAN holds the PLCs |
| dual-homed | a host with an address in two networks; the verifier is one |
| guard | the PLC-side component that checks the verifier's HMAC and the register map again |
| claimed identity | a gateway id whose MAC did not verify; shown, but not trusted |
| SSE | Server-Sent Events: a one-way stream from the server to the browser over HTTP |
| CSP | Content Security Policy: a response header that limits what a page may load and run |
| STRIDE | threat categories: spoofing, tampering, repudiation, information disclosure, denial of service, elevation of privilege |
| RBAC, ABAC | role-based and attribute-based access control (RBAC is planned for Phase 2) |
| QBFT | a Byzantine fault tolerant consensus protocol used by Hyperledger Besu |
| mTLS | mutual TLS: both ends present certificates (planned) |
| SBOM | software bill of materials: the list of components in a build |
| Containernet | Mininet extended so that Docker containers can be network nodes |
| ARP poisoning | sending forged ARP replies so that traffic is redirected through an attacker |
| ZAP | OWASP Zed Attack Proxy, a web security scanner (planned for Phase 2) |

---

## 21. References

- NIST, *Zero Trust Architecture*, Special Publication 800-207 (2020).
- IEC 62443, *Industrial communication networks: IT security for networks and systems* (series).
- NIST, *The Keyed-Hash Message Authentication Code (HMAC)*, FIPS PUB 198-1 (2008).
- H. Krawczyk, M. Bellare and R. Canetti, *HMAC: Keyed-Hashing for Message Authentication*, RFC 2104 (1997).
- Modbus Organization, *Modbus Application Protocol Specification*.
- The pymodbus project, version 3.16.3 (pinned in `requirements.txt`).
- The Containernet project (Mininet with Docker containers).
- The Nmap Project, nmap 7.94; tcpdump, version 4.99.4.
- Hyperledger Besu documentation, for the QBFT consensus (planned ledger).
- The OWASP ZAP project (planned web scan).
- The pytest project, version 9.2.0 (pinned in `requirements.txt`).

---

## 22. Author, license and citation

- **Author:** `[Muhammad Talha Shamas]`, `[University Of Management and Technology Computer science Department ]`, `[2026]`
- **Supervisor:** `[Dr Baqar Hussain]` (optional)
- **License:** `TBD`. Add a `LICENSE` file before sharing the repository publicly.
- **Citation:** `[Add after publication]`
- **Acknowledgements:** `[ALLAH]`

> [!WARNING]
> Before you show this project to an industry audience, read [section 14](#14-known-limitations) aloud and state the limits first. A claim that is not in the verified column of [section 2](#2-status-at-a-glance) should not be presented as a result.
