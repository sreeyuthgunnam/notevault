"""Security helpers for NoteVault (secure version).

Covers course module 6 (cryptography / RNG and privacy-preserving storage):
  * Password hashing with Argon2id (salted, memory-hard, tunable cost).
  * Reset tokens from the OS CSPRNG via `secrets`, stored only as SHA-256 hashes.
  * A small login throttle to stop online password guessing.
"""

import hashlib
import hmac
import secrets
import threading
import time

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

# Argon2id with the library's RFC 9106 "low memory" defaults (64 MiB, t=3, p=4).
_hasher = PasswordHasher()

# A real hash of a random value, used so that logins for unknown usernames take
# the same time as logins for real ones (prevents timing-based user enumeration).
_DUMMY_HASH = _hasher.hash(secrets.token_hex(16))


def hash_password(password):
    return _hasher.hash(password)


def verify_password(stored_hash, password):
    """Constant-time verify. Returns True/False, never raises on bad input."""
    try:
        return _hasher.verify(stored_hash or _DUMMY_HASH, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def needs_rehash(stored_hash):
    return _hasher.check_needs_rehash(stored_hash)


def burn_password_check(password):
    """Spend the same time as a real verify, for unknown users."""
    verify_password(_DUMMY_HASH, password)


# ------------------------------------------------------------ reset tokens --
RESET_TOKEN_TTL_SECONDS = 15 * 60


def new_reset_token():
    """Return (token_for_user, token_hash_for_db).

    32 random bytes from the OS CSPRNG = 256 bits of entropy. Only the SHA-256
    hash is stored, so a leaked database does not leak usable tokens. (A fast
    hash is fine here because the token itself is high-entropy, unlike a password.)
    """
    token = secrets.token_urlsafe(32)
    return token, hash_token(token)


def hash_token(token):
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def tokens_equal(a, b):
    return hmac.compare_digest(a, b)


# ---------------------------------------------------------- login throttle --
class LoginThrottle:
    """Lock an account after too many failed logins within a time window.

    Thread-safe (Flask may serve requests concurrently). In-memory is enough
    for a single-process demo; a multi-server deployment would use Redis.
    """

    def __init__(self, max_failures=5, window_seconds=15 * 60, clock=time.monotonic):
        self.max_failures = max_failures
        self.window = window_seconds
        self.clock = clock
        self._failures = {}
        self._lock = threading.Lock()

    def _recent(self, key, now):
        return [t for t in self._failures.get(key, []) if now - t < self.window]

    def is_locked(self, key):
        with self._lock:
            now = self.clock()
            recent = self._recent(key, now)
            self._failures[key] = recent
            return len(recent) >= self.max_failures

    def record_failure(self, key):
        with self._lock:
            now = self.clock()
            recent = self._recent(key, now)
            recent.append(now)
            self._failures[key] = recent

    def reset(self, key):
        with self._lock:
            self._failures.pop(key, None)
