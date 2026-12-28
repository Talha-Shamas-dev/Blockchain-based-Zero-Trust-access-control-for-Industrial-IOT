# docs/PREREG.md: Phase 2 pre-registration (process-aware testbed)

Ye file experiments se pehle commit hoti hai. Koi parameter ya threshold badalne par version bump hoga (v2), aur purane runs "exploratory" likhe jayenge.

Version: v1 (Sprint 2.1)

## 1. Plant parameters (proposed, locked)
- dt = 0.1 s, a_in = 5 %/s, a_out = 2 %/s, tau_pump = 1.0 s, tau_valve = 0.5 s, sensor sigma = 0.3 %.
- Model equations: `src/plant/tank.py` ke header mein.

## 2. Sprint 2.1 tests
- T-TANK-01 .. T-TANK-13 (`tests/unit/test_tank.py`): physics, mass balance, overflow, actuator lag, sensor. Koi threshold tuning nahi.

## 3. Controller aur operator parameters (Sprint 2.2 aur 2.3 mein use honge)
- Pump ON jab measured level < 30 %; pump OFF jab level > 80 %; alarm 90 %.
- Policy hard max (pump-OFF setpoint): 85 %.
- Interlock: pump ON allowed nahi jab measured level >= 85 %.
- Slew limit: operator setpoint change <= 10 % per minute.

## 4. Phase 2 success criteria (Sprint 2.4 mein evaluate honge)
- Sanity: B0 aur B1 mein overflow >= 19 of 20 runs (S1 aur S2 dono mein). Agar sanity fail ho to scenario reject hoga.
- B2 (ours): overflow = 0 in 20 of 20 runs, S1 se S5 tak.
- S3 replay: B2 mein accepted replays = 0. S4 zone direct write: B1 aur B2 mein accepted = 0. S5 gateway step: B2 mein unsafe step accepted = 0.
- Nominal operator commands: B2 mein false denials <= 1 %.
- Report: saare runs, koi exclusion nahi; bootstrap CI.
