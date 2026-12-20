"""Authentication, password hashing, CSRF protection, and rate limiting."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
import hashlib
import hmac
import math
import re
import secrets
import threading
import time
from typing import Any

from .config import Config
from .db import Database

USERNAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{2,31}$")

# Small baseline blocklist of very common weak passwords.
# TODO(security): Integrate breached-password screening (e.g. k-anonymity HIBP
# API) for production deployments with public signups.
_COMMON_WEAK_PASSWORDS = frozenset({
    "123456789012",
    "password1234",
    "qwertyuiop12",
    "letmein12345",
    "animecards12",
    "administrator",
    "iloveyou1234",
    "welcome12345",
})

# TODO(security): Consider adding OAuth 2.0 / OIDC (e.g. Google Sign-In) and
# WebAuthn / Passkeys MFA for hardened account authentication on iPhone.


def normalize_username(raw: str) -> str:
  return str(raw or "").strip().lower()


def validate_username(raw: str) -> tuple[str | None, str | None]:
  username = normalize_username(raw)
  if not USERNAME_RE.fullmatch(username):
    return (
        None,
        "Username must be 3-32 characters (letters, digits, '.', '_', or '-').",
    )
  return username, None


def validate_password(password: str, username: str = "") -> str | None:
  """Validates password strength per NIST / OWASP guidelines."""
  if not isinstance(password, str):
    return "Password is required."
  if len(password) < 12:
    return "Password must be at least 12 characters long."
  if len(password) > 128:
    return "Password must be 128 characters or fewer."
  if "\x00" in password:
    return "Password contains an invalid character."
  if len(set(password)) < 4:
    return "Password is too repetitive; use a stronger passphrase."
  lowered = password.strip().lower()
  if lowered in _COMMON_WEAK_PASSWORDS:
    return "This password is too common; choose a unique passphrase."
  if username and len(username) >= 3 and username.lower() in lowered:
    return "Password must not contain your username."
  return None


def hash_password(password: str) -> str:
  """Hashes a password using memory-hard scrypt with a unique random salt."""
  n, r, p = 16384, 8, 1
  salt = secrets.token_bytes(16)
  dk = hashlib.scrypt(
      password.encode("utf-8"),
      salt=salt,
      n=n,
      r=r,
      p=p,
      dklen=32,
  )
  return f"scrypt${n}${r}${p}${salt.hex()}${dk.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
  """Verifies a plaintext password against a stored scrypt hash."""
  try:
    algo, n_s, r_s, p_s, salt_hex, expected_hex = stored_hash.split("$")
    if algo != "scrypt":
      return False
    salt = bytes.fromhex(salt_hex)
    expected = bytes.fromhex(expected_hex)
    dk = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=int(n_s),
        r=int(r_s),
        p=int(p_s),
        dklen=len(expected),
    )
    return hmac.compare_digest(dk, expected)
  except (ValueError, TypeError):
    return False


def hash_session_token(raw_token: str) -> str:
  return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class AuthenticatedSession:
  token_hash: str
  user_id: int
  username: str
  theme: str
  csrf_token: str


class SessionManager:
  """Server-side opaque session store with idle & absolute expiration."""

  def __init__(self, db: Database, config: Config) -> None:
    self._db = db
    self._config = config

  def issue_session(self, user_id: int) -> tuple[str, str]:
    raw_token = secrets.token_urlsafe(32)
    csrf_token = secrets.token_urlsafe(32)
    now_sec = int(time.time())
    expires_at = now_sec + self._config.session_max_age_seconds
    self._db.create_session(
        token_hash=hash_session_token(raw_token),
        user_id=user_id,
        csrf_token=csrf_token,
        now_sec=now_sec,
        expires_at=expires_at,
    )
    return raw_token, csrf_token

  def resolve_session(self, raw_token: str | None) -> AuthenticatedSession | None:
    if not raw_token or len(raw_token) < 20:
      return None
    token_hash = hash_session_token(raw_token)
    row = self._db.get_session(token_hash)
    if not row:
      return None

    now_sec = int(time.time())
    expires_at = int(row["expires_at"])
    last_seen = int(row["last_seen_at"])
    if (
        now_sec >= expires_at
        or (now_sec - last_seen) >= self._config.session_idle_timeout_seconds
    ):
      self._db.delete_session(token_hash)
      return None

    # Refresh sliding idle timestamp at most once per minute.
    if (now_sec - last_seen) >= 60:
      self._db.touch_session(token_hash, now_sec)

    return AuthenticatedSession(
        token_hash=token_hash,
        user_id=int(row["user_id"]),
        username=str(row["username"]),
        theme=str(row["theme"]),
        csrf_token=str(row["csrf_token"]),
    )

  def invalidate_all_for_user(self, user_id: int) -> None:
    self._db.delete_all_user_sessions(user_id)

  def sign_preauth_csrf(self, nonce: str) -> str:
    mac = hmac.new(
        self._config.secret_key.encode("utf-8"),
        f"preauth-csrf:{nonce}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    return f"{nonce}.{mac}"

  def issue_preauth_csrf(self) -> str:
    return self.sign_preauth_csrf(secrets.token_urlsafe(24))

  def verify_preauth_csrf(self, cookie_val: str | None, header_val: str | None) -> bool:
    if not cookie_val or not header_val:
      return False
    if not hmac.compare_digest(cookie_val, header_val):
      return False
    parts = cookie_val.split(".", 1)
    if len(parts) != 2:
      return False
    expected = self.sign_preauth_csrf(parts[0])
    return hmac.compare_digest(cookie_val, expected)


class RateLimiter:
  """Thread-safe sliding-window rate limiter.

  TODO(security): Back this rate limiter with Redis or PostgreSQL when scaling
  horizontally across multiple container instances.
  """

  def __init__(self) -> None:
    self._lock = threading.Lock()
    self._buckets: dict[str, deque[float]] = {}

  def check(
      self, key: str, limit: int, window_seconds: int
  ) -> tuple[bool, int]:
    now = time.monotonic()
    cutoff = now - window_seconds
    with self._lock:
      bucket = self._buckets.get(key)
      if bucket is None:
        if len(self._buckets) > 10_000:
          self._prune_locked(now)
        bucket = deque()
        self._buckets[key] = bucket
      while bucket and bucket[0] <= cutoff:
        bucket.popleft()
      if len(bucket) >= limit:
        retry_after = max(1, math.ceil(bucket[0] + window_seconds - now))
        return False, retry_after
      bucket.append(now)
      return True, 0

  def _prune_locked(self, now: float) -> None:
    stale_keys = [
        k for k, q in self._buckets.items() if not q or (now - q[-1]) > 3600
    ]
    for k in stale_keys:
      del self._buckets[k]
