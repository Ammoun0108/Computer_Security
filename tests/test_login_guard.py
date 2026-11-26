"""Login brute-force lockout and password hashing (hardening 7.x)."""
from __future__ import annotations

from cloud_api.app import create_app
from cloud_api.login_guard import CredentialStore, LoginGuard, hash_password, verify_password
from config import TestbedConfig
from testing.lab_fixtures import LAB_USERS


class FakeClock:
    def __init__(self, t: float = 1_700_000_000.0) -> None:
        self.t = t

    def __call__(self) -> float:
        return self.t


def _login(client, user, pw):
    return client.post("/login", json={"username": user, "password": pw})


# --- password hashing -------------------------------------------------------

def test_hash_roundtrip_and_salt():
    h1, h2 = hash_password("s3cret"), hash_password("s3cret")
    assert h1 != h2  # random salt
    assert h1.startswith("pbkdf2_sha256$")
    assert verify_password(h1, "s3cret") and not verify_password(h1, "wrong")
    assert not verify_password("garbage", "s3cret")


def test_secured_store_never_holds_plaintext():
    store = CredentialStore(LAB_USERS, secure=True)
    for user, pw in LAB_USERS.items():
        assert pw not in store.records[user]
        assert store.verify(user, pw)
        assert not store.verify(user, store.records[user])  # a leaked hash is not a password
    assert not store.verify("nobody", "x") and not store.verify(None, "x")


def test_vulnerable_store_is_plaintext_baseline():
    store = CredentialStore(LAB_USERS, secure=False)
    assert store.records == LAB_USERS
    assert store.verify("alaina", LAB_USERS["alaina"])


# --- lockout logic ----------------------------------------------------------

def test_guard_locks_after_max_failures_and_expires():
    clock = FakeClock()
    g = LoginGuard(max_failures=3, window_s=60, lockout_s=120, clock=clock)
    for _ in range(3):
        assert g.check("alaina", "1.2.3.4") is None
        g.record_failure("alaina", "1.2.3.4")
    assert g.check("alaina", "1.2.3.4") == "account_locked"
    clock.t += 121
    assert g.check("alaina", "1.2.3.4") is None


def test_guard_failures_outside_window_do_not_count():
    clock = FakeClock()
    g = LoginGuard(max_failures=3, window_s=10, lockout_s=60, clock=clock)
    for _ in range(5):
        g.record_failure("alaina", None)
        clock.t += 11
    assert g.check("alaina", None) is None


def test_success_resets_user_counter():
    g = LoginGuard(max_failures=3, clock=FakeClock())
    g.record_failure("alaina", None)
    g.record_failure("alaina", None)
    g.record_success("alaina", None)
    g.record_failure("alaina", None)
    assert g.check("alaina", None) is None


def test_client_throttle_stops_password_spraying_across_users():
    g = LoginGuard(max_failures=100, ip_max_failures=4, clock=FakeClock())
    for i in range(4):
        g.record_failure(f"user{i}", "10.0.0.9")
    assert g.check("fresh-user", "10.0.0.9") == "client_throttled"
    assert g.check("fresh-user", "10.0.0.10") is None


def test_guard_disabled_in_vulnerable_mode():
    g = LoginGuard(max_failures=1, secure=False, clock=FakeClock())
    for _ in range(50):
        g.record_failure("alaina", "x")
    assert g.check("alaina", "x") is None


# --- through the API --------------------------------------------------------

def test_api_brute_force_locked_in_secured_mode():
    clock = FakeClock()
    app = create_app(config=TestbedConfig.from_mode("secured"), clock=clock)
    c = app.test_client()
    codes = [_login(c, "alaina", f"guess{i}").status_code for i in range(5)]
    assert codes == [401] * 5
    r = _login(c, "alaina", LAB_USERS["alaina"])
    assert r.status_code == 429 and r.get_json()["error"] == "account_locked"
    # other users are unaffected
    assert _login(c, "chris", LAB_USERS["chris"]).status_code == 200
    reasons = [e["reason"] for e in app.config["EVENTS"].snapshot()]
    assert "account_locked" in reasons
    clock.t += app.config["CONFIG"].login_lockout_s + 1
    assert _login(c, "alaina", LAB_USERS["alaina"]).status_code == 200


def test_api_brute_force_succeeds_in_vulnerable_mode():
    app = create_app(config=TestbedConfig.from_mode("vulnerable"))
    c = app.test_client()
    for i in range(30):
        assert _login(c, "alaina", f"guess{i}").status_code == 401
    assert _login(c, "alaina", LAB_USERS["alaina"]).status_code == 200


def test_security_headers_only_in_secured_mode():
    sec = create_app(secure=True).test_client().post("/login", json={})
    vul = create_app(secure=False).test_client().post("/login", json={})
    assert sec.headers["X-Content-Type-Options"] == "nosniff"
    assert sec.headers["X-Frame-Options"] == "DENY"
    assert "X-Frame-Options" not in vul.headers
