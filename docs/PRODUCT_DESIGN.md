# ZTAC Control Room: product design

Version 0.1. Status: Phase 1 implemented and tested (read-only control room on loopback). Phases 2 to 4 designed, not built.

## 1. Purpose and scope

ZTAC is a zero-trust access control layer for industrial IoT. Gateways and users reach OT devices only through a verifier,
a PLC guard and the equipment; every decision is recorded. The control room shows those decisions live to operators and
security analysts. In Phase 2 it also lets authorised users submit requests, through the same enforced path.

Out of scope: real PLC safety functions, the physical process, multi-site federation, and any claim beyond the threat model
in section 5.

## 2. Users and use cases

| Role | Needs | Phase |
|---|---|---|
| Operator | live requests, device status, denials | 1 |
| Security analyst | denial spikes, reasons, gateway behaviour, evidence export | 1 (view), 2 (export) |
| Engineer | submit authorised requests to assigned devices, see their results | 2 |
| Auditor | verify the audit chain, see retention | 3 |
| Administrator | manage users, roles, gateway keys | 2 (keys rotation 3) |

## 3. Requirements

Functional

| ID | Requirement | Phase | Verified by |
|---|---|---|---|
| FR-01 | Live feed of requests: time, gateway, identity status, device, operation, address, value, decision, reason | 1 | test_ui_server (stream), demo |
| FR-02 | Totals: requests, allowed, denied | 1 | test_ui_telemetry (aggregator) |
| FR-03 | Decisions by reason | 1 | test_ui_telemetry |
| FR-04 | Gateway table: requests, last verified time, active in the last 30 s | 1 | test_ui_telemetry |
| FR-05 | Device status (online/offline) from a connect-only probe of the PLC port | 1 | test_probe_reports_closed_port (connect-only probe of the PLC port, so the device logs nothing) |
| FR-06 | Request explorer with filters | 2 | planned |
| FR-07 | Audit view with chain verification | 3 | planned |
| FR-08 | Users, login, roles, user-to-gateway mapping | 2 | planned |
| FR-09 | Submit a request from the UI through the gateway, never directly to a device | 2 | planned |
| FR-10 | Alert on denial spikes | 2 | planned |
| FR-11 | Evidence export (CSV/JSON) for authorised roles | 2 | planned |

Security

| ID | Requirement | Phase | Verified by |
|---|---|---|---|
| SR-01 | Phase 1 is read-only: only GET (and HEAD refused); other methods get 405 | 1 | test_post_is_refused |
| SR-02 | Phase 1 binds to loopback only; any other bind address is refused | 1 | test_non_loopback_refused |
| SR-03 | Every response carries CSP, nosniff, X-Frame-Options DENY, Referrer-Policy no-referrer, Cache-Control no-store | 1 | test_security_headers |
| SR-04 | Static files come from a fixed whitelist; no file path comes from the request | 1 | test_traversal_is_404 |
| SR-05 | Strict query validation (limit 1 to 200, no unknown parameters) | 1 | test_events_validation |
| SR-06 | Per-client rate limit on the API | 1 | test_rate_limit |
| SR-07 | Bounded resources: at most 5 live stream clients, bounded per-client queues | 1 | test_stream_limit |
| SR-08 | No secret material in the UI or the event feed: no MAC, no keys, no raw nonce | 1 | test_normalize_hides_secrets |
| SR-09 | Identities that failed verification are labelled "claimed", never "verified" | 1 | test_forged_is_unverified |
| SR-10 | Untrusted data is rendered as text only (no innerHTML) | 1 | code review, test_static_no_innerhtml |
| SR-11 | Authentication: password hashing (argon2id), MFA for operators, session cookies HttpOnly, Secure, SameSite=Strict, CSRF tokens on every state change | 2 | planned |
| SR-12 | RBAC with least privilege; every user action is audited | 2 | planned |
| SR-13 | TLS 1.3 for the UI and the zone; HSTS; mTLS between services | 3 | planned (roadmap step 8) |
| SR-14 | Audit log is append-only, hash-chained, and periodically anchored | 3 | planned (roadmap step 9) |
| SR-15 | Dependencies pinned, SBOM produced, vulnerability scan is a release gate | 3 | planned |
| SR-16 | Containers run non-root, read-only filesystem, dropped capabilities, seccomp profile | 3 | planned |
| SR-17 | Keys live in 0600 files or a secret manager, with rotation and revocation | 3 | planned (roadmap step 10) |
| SR-18 | Access logs contain no query secrets and no personal data | 1 | code review |

Non-functional

| ID | Requirement | Target |
|---|---|---|
| NFR-01 | Live update latency after a decision | at most 1 s (tailer interval 0.5 s) |
| NFR-02 | Decision latency of the control path | unchanged by the UI (the UI only reads logs) |
| NFR-03 | Restart safety | the UI keeps no state of its own; it rebuilds from the logs |
| NFR-04 | Accessibility | semantic headings and tables, keyboard usable, WCAG 2.1 AA contrast |
| NFR-05 | Load (Phase 1) | UI ingestion keeps up with 200 records per second without loss. Measured: 1000 records at 200/s, all 1000 visible when the writer finished. The verifier's own per-source limit (50/s) is separate. |
| NFR-06 | Traceability | every FR and SR has a test or a documented plan |

## 4. Architecture

Trust zones: users (browser), zone (gateways, attacker-facing), control (verifier), equipment LAN (guard and PLC),
management (control room, logs).

```
 Browser --HTTP (loopback in P1, TLS in P3)--> Control room (read-only in P1)
                                                  | tails
 Gateway --signed JSON--> Verifier --signed JSON--> Guard --Modbus--> PLC emulator
  (zone)                  (control)               (equipment LAN)     (loopback only)
                              |                         |
                       verifier.jsonl              guard.jsonl
```

Data flows:
- Write path: gateway signs a request, verifier decides (schema, MAC, freshness, replay, limits), guard decides again
  (MAC, freshness, restart rule, replay, register map, limits), PLC is written only when both allow.
- Telemetry path: the verifier and the guard append one JSON line per decision; the control room tails the logs.
- UI path: the browser loads static files, polls the summary, and holds one Server-Sent Events stream for the feed.

Phase 1 components: `ui/telemetry.py` (tailer, normalisation, aggregation, probe), `ui/server.py` (HTTP, SSE, limits),
`ui/static/*` (page), `ui/lab_up.py` (launches the lab on loopback), `ui/simulate.py` (signed traffic generator).

## 5. Security architecture

### 5.1 Threat model (STRIDE per component)

| Component | Spoofing | Tampering | Repudiation | Information disclosure | Denial of service | Elevation |
|---|---|---|---|---|---|---|
| Gateway | forged identity: HMAC per gateway | payload change: HMAC | logged decisions | zone traffic is plaintext (open, step 8) | flood: limits, step 4 | n/a |
| Verifier | n/a | limits, schema | decision log | log is local (hash chain, step 9) | line cap, timeouts, rate limit | runs without privilege |
| Guard | copied IP/MAC: HMAC under the verifier-equipment key | key separate from gateway keys | decision log | key file 0600 (step 10) | line cap, concurrency cap | register map enforced again |
| PLC | only the guard can reach it (loopback) | register map | n/a | n/a | n/a | n/a |
| Control room | read-only, loopback | headers, no innerHTML | access log | no keys, no MAC, nonce hashed | rate limit, bounded SSE | no write path in P1 |

### 5.2 Control verification

Each control in section 3 names its test. Phase 1 controls are covered by `tests/unit/test_ui_telemetry.py` and
`tests/integration/test_ui_server.py`. The system-level controls (gateway, verifier, guard, PLC) are covered by the
pre-registered tests in `docs/PREREG_S1.md`.

## 6. UI specification

Pages (Phase 1): Control Room only. Phase 2 adds Requests, Devices, Gateways, Administration; Phase 3 adds Audit.

Control Room panels:
- KPI row: total requests, allowed, denied, active gateways (30 s), device status, feed status (live / reconnecting).
- Decisions by reason: table, sorted by count.
- Gateways: table of verified identities with requests and last verified time. Claimed (unverified) identities have their own table and are labelled "claimed" in the feed.
- Live requests: newest first, at most 100 rows. Columns: time (UTC), gateway, identity (verified or claimed), device,
  operation, address, value, decision, reason, nonce reference (8 hex characters, not the nonce).

States: empty feed ("no requests yet"), device unknown ("checking"), device offline (red), stream reconnecting (amber),
API error (message in the device cell, the rest keeps its last values).

Live behaviour: the feed uses Server-Sent Events; the browser reconnects automatically; the summary refreshes every 2 s.

## 7. API

Phase 1 (read-only, loopback):

| Method and path | Purpose | Errors |
|---|---|---|
| GET / | control room page | |
| GET /static/app.js, /static/app.css | assets (whitelist) | 404 otherwise |
| GET /api/summary | totals, reasons, gateways, device | 429 |
| GET /api/events?limit=N | newest N events, N 1 to 200 | 400 on bad input, 429 |
| GET /api/stream | Server-Sent Events, one event per decision | 503 when 5 clients are connected |
| any other method | refused | 405 |

Phase 2 (planned, authenticated): POST /api/requests (CSRF token, role check, submits through the gateway), GET /api/me,
admin endpoints for users, roles, gateway mapping.

## 8. Data model

Event v1 (normalised from the verifier log; the control room never sees MAC or the raw nonce):

```
{ "ts": 1735123456.1, "iso": "2026-12-25T10:17:36Z", "gateway": "gw1", "gateway_verified": true,
  "device": "plc-1", "op": "write", "addr": 0, "value": 5, "decision": "allow", "reason": "ok",
  "nonce_ref": "3f9a1c2e" }
```

`gateway_verified` is false when the reason is forged, bad_request or unknown_gateway: the identity is only claimed.

Audit record v1 (Phase 3): `{seq, ts, actor, action, object, result, prev_hash, hash}`, with `hash = H(prev_hash || record)`.

## 9. Verification plan

| Layer | Tool | What it shows | Status |
|---|---|---|---|
| Unit | pytest | telemetry, normalisation, aggregation, probe | Phase 1: 9 tests pass |
| Integration | pytest, loopback processes | HTTP headers, validation, stream, refusal of other methods | Phase 1: 10 tests pass |
| System | Containernet and Docker, pre-registered checks | the gateway-verifier-guard-PLC path under attack | done for S1 (13 checks) |
| Port exposure | nmap | open ports per zone match the design | done (lab): loopback 4 open, non-loopback 4 closed; docs/evidence/nmap_*.txt |
| Plaintext exposure | tcpdump on lo | what an attacker sees on the wire | done: gw_id, nonce, addr, value and MAC are readable (F-03); docs/evidence/tcpdump_loopback_excerpt.txt |
| Web security | OWASP ZAP baseline against the control room | header, input and reflection findings | Phase 2 (needs auth) |
| Static analysis | semgrep, bandit | injection, unsafe calls | Phase 3 gate |
| Dependencies | pip-audit | known vulnerabilities | Phase 3 gate |
| Load | synthetic writer into the control room log, 200 per second | NFR-05 | done: 1000 of 1000 records visible |
| End-to-end | tests/system/check_phase1_e2e.py (lab and control room running) | totals equal the raw log, stream latency, no secret or raw nonce in any reply, refusals | done: 15 of 15 checks pass |

## 10. Deployment and operations

Phase 1: one host, processes on loopback, runtime files under `runtime/` (git-ignored, keys 0600).
Phase 3: containers in a compose project with three networks (zone, control, equipment), the control room on the management
network only, TLS terminated by a reverse proxy, logs shipped to an append-only store, backups of the audit chain.

## 11. Test commands (evidence for the demo)

Port exposure on the lab host (Phase 1, loopback):
```
nmap -sV -p 5020,5021,5030,8080 127.0.0.1
```
Expected: 5020 (PLC emulator), 5021 (verifier), 5030 (guard) and 8080 (control room) open on loopback only. From any other
host, all four must be closed or filtered.

Plaintext exposure of the zone path:
```
sudo tcpdump -i lo -A -s0 'tcp port 5021'
```
Expected today: the JSON request and the decision are readable (risk R1, zone confidentiality). After TLS (step 8) the
capture must show only encrypted records. This test is kept in the demo on purpose, to show the gap and the fix.

Web checks (Phase 2): `zap-baseline.py` against the control room, with findings triaged in the report.

## 12. Roadmap and exit criteria

| Phase | Scope | Exit criteria |
|---|---|---|
| 1 (now) | read-only control room, lab launcher, traffic generator, tests | all Phase 1 tests pass; demo runs end to end; nmap and tcpdump results recorded. Status: met, except the browser test of the page (see section 13) |
| 2 | users, login, RBAC, requests from the UI through the gateway, audit of user actions, ZAP baseline | no high findings in ZAP; CSRF and RBAC tests pass; a user request is visible in the feed with the user identity |
| 3 | TLS and mTLS, hashed audit chain with anchoring, hardened containers, SBOM and scan gate | tcpdump shows encrypted records only; chain verification detects a tampered record; scan gate green |
| 4 | ledger anchoring integration, ML intrusion detection in shadow mode, pilot | pilot site acceptance; detection metrics reported on held-out data |

## 13. Known limitations

- The PLC is an emulator (Modbus subset FC3 and FC6). No real process, no safety function.
- Phase 1 has no user identity; the "live users" panel shows gateway identities.
- Containers share the host kernel; the lab is not a hardware test bed.
- The stdlib HTTP server is for Phase 1 only. Phase 2 moves to a framework behind a TLS reverse proxy.
- The control room is read-only, so it cannot be used to change a device in Phase 1.
- The page was checked for JavaScript syntax (node --check) and its data source was tested through the API. It was not opened in a real browser yet; a browser test is needed before the demo.
- Device status is a connect-only probe of the PLC port. It shows that the port accepts connections, not that Modbus works.
- The verifier log has no unit field, so the device is shown as plc-1 for all traffic (the lab has one PLC, unit 1).

## 14. Industry demonstration script

1. Architecture and trust zones (section 4).
2. Start the lab, start the traffic generator, open the control room: live feed, totals, gateways.
3. Show a claimed (forged) identity: it is labelled unverified, and the device is not touched.
4. Show the port scan and the plaintext capture, then explain the TLS step as the fix.
5. Show the pre-registered test record (`docs/PREREG_S1.md`) and the system checks (13 of 13).
6. State the limits (section 13) before the questions.

## 15. Findings from Phase 1 testing

| ID | Finding | Evidence | Severity | Status |
|---|---|---|---|---|
| F-01 | The verifier answers every connection with its decision and a specific reason. An unauthenticated client can tell unknown_gateway from forged, which reveals whether a gateway id exists (enumeration). No key and no bypass is exposed. | docs/evidence/nmap_loopback.txt: the probe fingerprint shows {"decision": "deny", "reason": "bad_request"} | Medium | Open. Planned fix: reply with a generic deny only and keep the reasons in the decision log. Needs pre-registered amendment A4 and updated verifier tests, because the S1 evidence was produced with the current replies. |
| F-02 | The control room sent its product name and version in the Server header. | nmap banner ZTACControlRoom/1.0 before the fix | Low | Fixed. The Server header is empty. Regression assertion in test_index_and_security_headers. |
| F-03 | Zone traffic is cleartext. Gateway id, nonce, address, value and MAC can be read on the wire. This is the known gap R1. | docs/evidence/tcpdump_loopback_excerpt.txt | High for confidentiality | Open until TLS or mTLS (roadmap step 8). |
| F-04 | One nmap service scan produced 47 bad_request records in the verifier log. The control room shows them, but there is no rate alert yet. | Phase 1 run: 52 log records, 47 of them bad_request | Info (useful for detection) | Open. Scan-rate alert planned for Phase 2 (FR-10). |
| F-05 | The traffic generator printed a BrokenPipe traceback when its output was piped into head. | Observed during testing | Low | Fixed (default SIGPIPE handling). |
