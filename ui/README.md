# ZTAC control room (Phase 1)

A read-only, live view of the verifier's decisions. It listens on 127.0.0.1 only.

## Run (WSL2 Ubuntu, Python 3.12, from the repository root)

1. `python3 ui/lab_up.py`: starts the PLC emulator, the PLC guard and the verifier. Ctrl+C stops them.
2. In a second terminal: `python3 ui/server.py`, then open http://127.0.0.1:8080
3. Traffic: `python3 ui/simulate.py --rate 5` (valid, out-of-limit, forged and replayed signed requests)
4. Tests: `python3 -m pytest -q tests/unit/test_ui_telemetry.py tests/integration/test_ui_server.py`
5. End-to-end checks, with steps 1 and 2 running: `python3 tests/system/check_phase1_e2e.py`

## Security properties in Phase 1

- Read-only: only GET is accepted; every other method gets 405. There is no write path.
- Loopback only: a non-loopback bind is refused at start-up.
- Secrets never leave the server: no MAC, no gateway key, no equipment key, and the nonce is shown only as an 8-character hash.
- Claimed identities (MAC did not verify) are labelled "claimed" and are never shown as verified.
- Every response carries CSP (default-src and script-src 'self', frame-ancestors 'none'), nosniff, X-Frame-Options DENY, Referrer-Policy no-referrer and Cache-Control no-store. The Server header carries no product or version.
- Strict query validation (limit 1 to 200, no unknown parameters); static files from a fixed whitelist; per-client rate limit; at most 5 live stream clients.
- The page renders text only (textContent), never innerHTML.

## Known limits

- No user login yet (Phase 2). The "active gateways" panel shows gateway identities, not people.
- The page was syntax-checked, not opened in a browser. Its data source is tested.
- The verifier replies reveal decision reasons to any client (finding F-01, planned amendment A4).
- The lab runs on one host; keys are generated fresh on every lab_up start and kept in runtime/ (mode 0600, git-ignored).

Design: docs/PRODUCT_DESIGN.md. Evidence: docs/evidence/.
