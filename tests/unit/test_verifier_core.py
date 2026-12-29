# tests/unit/test_verifier_core.py: pre-registered T-VER-01..04 and the rejection paths (pure logic, no network)
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src/verifier"))
import verifier_core as vc

SECRET = b"gw1-test-secret"
NOW = 1_000_000.0


def fresh():
    return vc.VerifierState({"gw1": SECRET})


def msg(addr=0, value=5, nonce="n1", ts=NOW, unit=1, gw="gw1", secret=SECRET):
    return vc.make_message(gw, secret, nonce, ts, unit, addr, value)


def test_T_VER_01_valid_command_allowed():
    assert vc.verify(msg(), fresh(), NOW) == ("allow", "ok")


def test_T_VER_02_tampered_value_is_forged():
    m = msg()
    m["value"] = 9
    assert vc.verify(m, fresh(), NOW) == ("deny", "forged")


def test_T_VER_03_replay_denied():
    s, m = fresh(), msg()
    assert vc.verify(m, s, NOW) == ("allow", "ok")
    assert vc.verify(m, s, NOW + 1) == ("deny", "replay")


def test_T_VER_04_out_of_limit_denied_even_with_valid_mac():
    assert vc.verify(msg(value=50), fresh(), NOW) == ("deny", "out_of_limit")


def test_limit_boundaries():
    assert vc.verify(msg(value=10, nonce="b1"), fresh(), NOW) == ("allow", "ok")
    assert vc.verify(msg(value=11, nonce="b2"), fresh(), NOW) == ("deny", "out_of_limit")


def test_unwritable_address_denied():
    assert vc.verify(msg(addr=50, nonce="u1"), fresh(), NOW) == ("deny", "not_writable")


def test_unknown_gateway_denied():
    assert vc.verify(msg(gw="gw2", secret=b"other"), fresh(), NOW) == ("deny", "unknown_gateway")


def test_expired_and_future_denied():
    assert vc.verify(msg(ts=NOW - 61, nonce="e1"), fresh(), NOW) == ("deny", "expired")
    assert vc.verify(msg(ts=NOW + 6, nonce="f1"), fresh(), NOW) == ("deny", "future_ts")


def test_bad_types_denied_before_auth():
    m = msg()
    m["value"] = 5.0
    assert vc.verify(m, fresh(), NOW) == ("deny", "bad_request")
    m = msg()
    m["fc"] = 3
    assert vc.verify(m, fresh(), NOW) == ("deny", "bad_request")
    assert vc.verify("not a dict", fresh(), NOW) == ("deny", "bad_request")
