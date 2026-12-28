# src/plant/tank.py
# Lab-scale water tank (Sprint 2.1): pump (inflow), valve (outflow), level sensor with seeded noise.
# Units: level in percent of capacity (0..100), rates in percent per second, time in seconds.
# Model per step dt:
#   pump_state  <- u_pump  + (pump_state  - u_pump)  * exp(-dt / tau_pump)    (exact first-order lag)
#   valve_state <- u_valve + (valve_state - u_valve) * exp(-dt / tau_valve)
#   inflow  = a_in * pump_state * dt
#   outflow = min(a_out * valve_state * sqrt(level / 100) * dt, level + inflow)
#   spill   = max(0, level + inflow - outflow - 100)          # overflow above capacity
# Mass balance is exact by construction: level = level0 + total_in - total_out - total_spill.
import math
import random
from dataclasses import dataclass


@dataclass(frozen=True)
class TankParams:
    dt_s: float = 0.1               # simulation step (equals the planned 100 ms PLC scan)
    a_in_pct_per_s: float = 5.0     # inflow rate with the pump fully on
    a_out_pct_per_s: float = 2.0    # outflow rate with the valve fully open and the tank full
    tau_pump_s: float = 1.0         # pump actuator lag
    tau_valve_s: float = 0.5        # valve actuator lag
    sensor_sigma_pct: float = 0.3   # level sensor noise (standard deviation, percent)


class Tank:
    def __init__(self, params=TankParams(), level_pct=50.0, seed=0):
        if not 0.0 <= level_pct <= 100.0:
            raise ValueError("level_pct must be in [0, 100]")
        self.p = params
        self.level_pct = float(level_pct)
        self.pump_cmd = False
        self.valve_cmd = 0.0
        self.pump_state = 0.0
        self.valve_state = 0.0
        self.t_s = 0.0
        self.total_in_pct = 0.0
        self.total_out_pct = 0.0
        self.total_spill_pct = 0.0
        self.overflow_s = 0.0
        self._level0 = self.level_pct
        self._rng = random.Random(seed)

    def set_pump(self, on):
        self.pump_cmd = bool(on)

    def set_valve(self, opening):
        self.valve_cmd = min(1.0, max(0.0, float(opening)))
        return self.valve_cmd

    def rate_bounds_pct_per_s(self):
        """Model ke physical bounds on dLevel/dt: (fall, rise)."""
        return (-self.p.a_out_pct_per_s, self.p.a_in_pct_per_s)

    def step(self):
        p = self.p
        u_pump = 1.0 if self.pump_cmd else 0.0
        self.pump_state = u_pump + (self.pump_state - u_pump) * math.exp(-p.dt_s / p.tau_pump_s)
        self.valve_state = self.valve_cmd + (self.valve_state - self.valve_cmd) * math.exp(-p.dt_s / p.tau_valve_s)
        head = math.sqrt(self.level_pct / 100.0)
        inflow = p.a_in_pct_per_s * self.pump_state * p.dt_s
        outflow = min(p.a_out_pct_per_s * self.valve_state * head * p.dt_s, self.level_pct + inflow)
        new_level = self.level_pct + inflow - outflow
        spill = max(0.0, new_level - 100.0)
        self.level_pct = min(new_level, 100.0)
        self.total_in_pct += inflow
        self.total_out_pct += outflow
        self.total_spill_pct += spill
        if spill > 0.0:
            self.overflow_s += p.dt_s
        self.t_s += p.dt_s

    def run(self, seconds):
        for _ in range(round(seconds / self.p.dt_s)):
            self.step()

    def measure(self):
        """Level sensor: true level + seeded Gaussian noise, clipped to the 0..100 range."""
        reading = self.level_pct + self._rng.gauss(0.0, self.p.sensor_sigma_pct)
        return min(100.0, max(0.0, reading))

    def mass_balance_residual(self):
        return self._level0 + self.total_in_pct - self.total_out_pct - self.total_spill_pct - self.level_pct
