# tests/unit/test_replay_restart.py
# S1 step 1 (gap G1: replay after a verifier restart). T-REP-01 at unit level, plus the skew case that showed the
# first version was not enough. The regression cases at the end check that the old decisions are unchanged.
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src/verifier"))
import verifier_core as vc

SECRET = b"unit-secret"
KEYS = {"gw1": SECRET}


def msg(ts, nonce="n1", value=5, addr=0, gw="gw1", secret=SECRET):
    return vc.make_message(gw, secret, nonce, ts, 1, addr, value)


def test_T_REP_01_restart_replay_is_denied():
    s1 = vc.VerifierState(KEYS, start_ts=900.0)
    m = msg(950.0)
    assert vc.verify(m, s1, 950.0) == ("allow", "ok")
    s2 = vc.VerifierState(KEYS, start_ts=960.0)          # restart: nonce cache is empty
    assert vc.verify(m, s2, 961.0) == ("deny", "pre_start")


def test_gateway_ahead_by_skew_is_denied_after_restart():
    # gateway clock 5 s ahead: ts 903 is accepted by the old process at its time 898 (ts - now = 5 is allowed)
    s1 = vc.VerifierState(KEYS, start_ts=800.0)
    m = msg(903.0)
    assert vc.verify(m, s1, 898.0) == ("allow", "ok")
    # restart at 900 (warm-up ends at 905): the same command must not pass again
    s2 = vc.VerifierState(KEYS, start_ts=900.0)
    assert vc.verify(m, s2, 901.0) == ("deny", "pre_start")


def test_barrier_is_start_plus_future_skew():
    s = vc.VerifierState(KEYS, start_ts=900.0)
    assert vc.verify(msg(905.0), s, 905.0) == ("deny", "pre_start")
    assert vc.verify(msg(905.5, nonce="n2"), s, 905.5) == ("allow", "ok")


def test_pre_start_denial_does_not_store_nonce():
    s = vc.VerifierState(KEYS, start_ts=1000.0)
    assert vc.verify(msg(999.0), s, 999.5) == ("deny", "pre_start")
    assert s.seen == {}


def test_command_after_warm_up_is_allowed():
    s = vc.VerifierState(KEYS, start_ts=900.0)
    assert vc.verify(msg(1000.0), s, 1000.0) == ("allow", "ok")


def test_same_process_replay_still_denied():
    s = vc.VerifierState(KEYS, start_ts=900.0)
    m = msg(1000.0)
    assert vc.verify(m, s, 1000.0) == ("allow", "ok")
    assert vc.verify(m, s, 1001.0) == ("deny", "replay")


def test_old_valid_and_replay_unchanged():
    s = vc.VerifierState(KEYS)                           # no restart rule, as before
    m = msg(1000.0)
    assert vc.verify(m, s, 1000.0) == ("allow", "ok")
    assert vc.verify(m, s, 1001.0) == ("deny", "replay")


def test_old_forged_unknown_gateway_and_tamper():
    s = vc.VerifierState(KEYS)
    tampered = msg(1000.0)
    tampered["value"] = 9
    assert vc.verify(tampered, s, 1000.0) == ("deny", "forged")
    assert vc.verify(msg(1000.0, gw="gw9", secret=b"x"), s, 1000.0) == ("deny", "unknown_gateway")


def test_old_limits_and_writability():
    s = vc.VerifierState(KEYS)
    assert vc.verify(msg(1000.0, value=50), s, 1000.0) == ("deny", "out_of_limit")
    assert vc.verify(msg(1000.0, addr=50, nonce="n2"), s, 1000.0) == ("deny", "not_writable")


def test_old_freshness_bounds():
    s = vc.VerifierState(KEYS)
    assert vc.verify(msg(1000.0 - 61), s, 1000.0) == ("deny", "expired")
    assert vc.verify(msg(1000.0 + 6, nonce="n3"), s, 1000.0) == ("deny", "future_ts")


def test_old_bad_request():
    s = vc.VerifierState(KEYS)
    assert vc.verify("not a dict", s, 1000.0) == ("deny", "bad_request")
