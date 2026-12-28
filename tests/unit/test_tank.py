# tests/unit/test_tank.py
# Sprint 2.1 pre-registered tests T-TANK-01..13: plant physics and level sensor (pure logic, no network).
import math
import random
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src/plant"))
import tank as tk

P = tk.TankParams()


def make(level=50.0, seed=0):
    return tk.Tank(P, level_pct=level, seed=seed)


def random_trajectory(seed, seconds=600.0):
    t = make(50.0, seed=seed)
    cmd = random.Random(seed + 1000)
    rates = []
    for k in range(round(seconds / P.dt_s)):
        if k % 10 == 0:                      # new operator-like command every 1 s
            t.set_pump(cmd.random() < 0.5)
            t.set_valve(cmd.random())
        before = t.level_pct
        t.step()
        rates.append((t.level_pct - before) / P.dt_s)
    return t, rates


def test_T_TANK_01_initial_state():
    t = make(40.0)
    assert t.level_pct == 40.0
    assert t.pump_cmd is False and t.valve_cmd == 0.0
    assert t.pump_state == 0.0 and t.valve_state == 0.0
    assert t.total_in_pct == t.total_out_pct == t.total_spill_pct == 0.0
    assert t.overflow_s == 0.0 and t.t_s == 0.0
    with pytest.raises(ValueError):
        tk.Tank(P, level_pct=101.0)


def test_T_TANK_02_commands_clamped_and_typed():
    t = make()
    assert t.set_valve(1.7) == 1.0
    assert t.set_valve(-0.2) == 0.0
    t.set_pump(1)
    assert t.pump_cmd is True


def test_T_TANK_03_hold_when_pump_off_and_valve_closed():
    t = make(50.0)
    t.run(60.0)
    assert t.level_pct == 50.0
    assert t.total_in_pct == t.total_out_pct == 0.0


def test_T_TANK_04_pump_ramp_then_full_inflow_rate():
    t = make(0.0)
    t.set_pump(True)
    t.run(1.0)                                   # one time constant
    assert t.pump_state == pytest.approx(1.0 - math.exp(-1.0), rel=1e-9)
    t.run(18.0)                                  # pump is effectively fully on now
    before = t.level_pct
    t.run(1.0)
    assert (t.level_pct - before) == pytest.approx(P.a_in_pct_per_s * 1.0, rel=1e-6)


def test_T_TANK_05_first_overflow_time_matches_analytic_ramp():
    # inflow(t) = a_in * (t - tau + tau*e^(-t/tau)); reaching 50 units of inflow needs t ~ 11.0 s
    t = make(50.0)
    t.set_pump(True)
    first = None
    while t.t_s < 20.0:
        t.step()
        if first is None and t.total_spill_pct > 0.0:
            first = t.t_s
    assert first is not None
    assert 10.9 <= first <= 11.2
    assert t.level_pct == 100.0
    assert t.overflow_s > 0.0


def test_T_TANK_06_overflow_clamped_and_mass_balance_holds():
    t = make(90.0)
    t.set_pump(True)
    t.run(30.0)
    assert t.level_pct == 100.0
    assert t.total_spill_pct > 0.0
    assert t.overflow_s > 0.0
    assert abs(t.mass_balance_residual()) < 1e-9


def test_T_TANK_07_actuator_lag_causes_overshoot_past_setpoint():
    # Pump OFF command at 98 % still overflows: the pump keeps delivering ~ a_in * tau_pump after the command.
    t = make(75.0)
    t.set_pump(True)
    t.run(5.0)
    while t.level_pct < 98.0:
        t.step()
    t.set_pump(False)
    t.run(5.0)
    assert t.total_spill_pct == pytest.approx(3.0, abs=0.5)
    assert t.level_pct == 100.0


def test_T_TANK_08_drain_time_matches_analytic_100s():
    # With the valve open and the pump off: s = sqrt(level/100) falls linearly, so 100 % -> 0 % takes ~100 s.
    t = make(100.0)
    t.set_valve(1.0)
    t_zero = None
    while t.t_s < 130.0:
        t.step()
        if t.level_pct <= 0.0:
            t_zero = t.t_s
            break
    assert t_zero is not None
    assert 99.8 <= t_zero <= 100.4               # analytic 100 s; valve lag adds ~0.1 s (measured 100.10 s)
    assert t.level_pct >= 0.0
    assert abs(t.mass_balance_residual()) < 1e-9


def test_T_TANK_09_no_outflow_from_empty_tank():
    t = make(0.0)
    t.set_valve(1.0)
    t.run(20.0)
    assert t.level_pct == 0.0
    assert t.total_out_pct == 0.0


def test_T_TANK_10_mass_balance_on_random_trajectories():
    for seed in range(3):
        t, _ = random_trajectory(seed)
        assert abs(t.mass_balance_residual()) < 1e-9
        assert 0.0 <= t.level_pct <= 100.0


def test_T_TANK_11_rate_bounds_hold_every_step():
    fall, rise = make().rate_bounds_pct_per_s()
    _, rates = random_trajectory(7)
    assert all(fall - 1e-9 <= r <= rise + 1e-9 for r in rates)


def test_T_TANK_12_sensor_seeded_and_unbiased():
    a, b, c = make(50.0, seed=5), make(50.0, seed=5), make(50.0, seed=6)
    ra = [a.measure() for _ in range(50)]
    assert ra == [b.measure() for _ in range(50)]
    assert ra != [c.measure() for _ in range(50)]
    big = make(50.0, seed=11)
    xs = [big.measure() for _ in range(20000)]
    mean = sum(xs) / len(xs)
    std = math.sqrt(sum((x - mean) ** 2 for x in xs) / (len(xs) - 1))
    assert abs(mean - 50.0) < 0.02
    assert abs(std - P.sensor_sigma_pct) < 0.009


def test_T_TANK_13_sensor_clipped_to_range():
    low = make(0.0, seed=3)
    readings_low = [low.measure() for _ in range(2000)]
    high = make(100.0, seed=4)
    readings_high = [high.measure() for _ in range(2000)]
    assert min(readings_low) >= 0.0 and max(readings_high) <= 100.0
    assert any(r == 0.0 for r in readings_low)   # clipping really happens at the bottom
