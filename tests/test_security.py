"""Unit tests for secure/security.py (hashing, tokens, throttling)."""

import threading

from secure import security


def test_hash_is_argon2id_and_salted():
    h1 = security.hash_password("same password!")
    h2 = security.hash_password("same password!")
    assert h1.startswith("$argon2id$")
    assert h1 != h2  # random salt per hash
    assert security.verify_password(h1, "same password!")
    assert not security.verify_password(h1, "wrong password")


def test_verify_never_raises_on_garbage():
    assert security.verify_password("not-a-hash", "x") is False
    assert security.verify_password(None, "x") is False
    assert security.verify_password("", "x") is False


def test_burn_password_check_runs():
    security.burn_password_check("anything")  # must not raise


def test_needs_rehash_false_for_current_params():
    assert security.needs_rehash(security.hash_password("pw-for-rehash")) is False


def test_reset_tokens_are_unique_high_entropy_and_hashed():
    tokens = {security.new_reset_token()[0] for _ in range(200)}
    assert len(tokens) == 200
    tok, tok_hash = security.new_reset_token()
    assert len(tok) == 43  # 32 bytes base64url
    assert tok_hash == security.hash_token(tok)
    assert tok not in tok_hash and len(tok_hash) == 64
    assert security.tokens_equal(tok_hash, security.hash_token(tok))


class FakeClock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


def test_throttle_locks_after_max_failures_and_expires():
    clock = FakeClock()
    t = security.LoginThrottle(max_failures=3, window_seconds=60, clock=clock)
    for _ in range(3):
        assert not t.is_locked("bob")
        t.record_failure("bob")
    assert t.is_locked("bob")
    assert not t.is_locked("alice")  # per-account
    clock.now += 61
    assert not t.is_locked("bob")  # window slid past


def test_throttle_reset_clears_failures():
    t = security.LoginThrottle(max_failures=1)
    t.record_failure("x")
    assert t.is_locked("x")
    t.reset("x")
    assert not t.is_locked("x")


def test_throttle_is_thread_safe():
    """Concurrency: 50 threads x 20 failures must all be counted exactly."""
    t = security.LoginThrottle(max_failures=10**6)

    def hammer():
        for _ in range(20):
            t.record_failure("victim")

    threads = [threading.Thread(target=hammer) for _ in range(50)]
    for th in threads:
        th.start()
    for th in threads:
        th.join()
    assert len(t._failures["victim"]) == 1000
