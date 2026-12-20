"""WSGI web application for AnimeCards with auth, CSRF, rate limiting & BFF."""

from __future__ import annotations

from datetime import datetime, timezone
from http import cookies as http_cookies
import hmac
import json
import logging
from pathlib import Path
import sqlite3
from typing import Any, Callable
import urllib.parse

from .auth import (
    AuthenticatedSession,
    RateLimiter,
    SessionManager,
    hash_password,
    validate_password,
    validate_username,
    verify_password,
)
from .config import Config, load_config
from .db import Database
from .gemini import GeminiClient, GeminiError, get_stages

LOGGER = logging.getLogger(__name__)

STATIC_DIR = Path(__file__).resolve().parent / "static"

# Explicit allow-list of static assets; user paths are never joined onto disk.
STATIC_ASSETS: dict[str, tuple[str, str, str]] = {
    "/": ("index.html", "text/html; charset=utf-8", "no-cache"),
    "/manifest.webmanifest": (
        "manifest.webmanifest",
        "application/manifest+json; charset=utf-8",
        "public, max-age=3600",
    ),
    "/sw.js": (
        "sw.js",
        "application/javascript; charset=utf-8",
        "no-cache",
    ),
    "/static/styles.css": (
        "styles.css",
        "text/css; charset=utf-8",
        "public, max-age=3600",
    ),
    "/static/app.js": (
        "app.js",
        "application/javascript; charset=utf-8",
        "public, max-age=3600",
    ),
    "/static/icon-180.png": (
        "icon-180.png",
        "image/png",
        "public, max-age=86400",
    ),
    "/static/icon-192.png": (
        "icon-192.png",
        "image/png",
        "public, max-age=86400",
    ),
    "/static/icon-512.png": (
        "icon-512.png",
        "image/png",
        "public, max-age=86400",
    ),
}

ALLOWED_METHODS = frozenset({"GET", "HEAD", "POST"})
ALLOWED_SUBTITLE_EXTENSIONS = frozenset({".srt", ".ass", ".ssa", ".txt"})

# Pre-computed dummy scrypt hash used to equalize login timing for unknown users.
_DUMMY_PASSWORD_HASH = hash_password("DummyTimingEqualizerPassphrase!2026")

_STRICT_CSP = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "img-src 'self' data:; "
    "font-src 'self'; "
    "connect-src 'self'; "
    "manifest-src 'self'; "
    "worker-src 'self'; "
    "object-src 'none'; "
    "base-uri 'self'; "
    "form-action 'self'; "
    "frame-ancestors 'none'"
)


class _RequestTooLargeError(Exception):
  pass


class _BadRequestError(Exception):
  pass


class AnimeCardsApp:
  """Zero-dependency WSGI application serving the PWA and JSON APIs."""

  def __init__(
      self,
      config: Config | None = None,
      db: Database | None = None,
      gemini_client: GeminiClient | None = None,
  ) -> None:
    self.config = config or load_config()
    self.db = db or Database(self.config)
    self.sessions = SessionManager(self.db, self.config)
    self.rate_limiter = RateLimiter()
    self.gemini = gemini_client or GeminiClient(self.config)

  def __call__(
      self,
      environ: dict[str, Any],
      start_response: Callable[..., Any],
  ) -> list[bytes]:
    method = str(environ.get("REQUEST_METHOD", "GET")).upper()
    path = str(environ.get("PATH_INFO", "/")) or "/"
    is_api = path.startswith("/api/")

    if method not in ALLOWED_METHODS:
      return self._send_json(
          start_response,
          "405 Method Not Allowed",
          {"error": "Method not allowed."},
          extra_headers=[("Allow", "GET, HEAD, POST")],
          is_api=True,
      )

    # Strict same-origin / allow-listed Origin verification for state changes.
    if method == "POST" and not self._origin_is_allowed(environ):
      return self._send_json(
          start_response,
          "403 Forbidden",
          {"error": "Request origin is not permitted."},
          is_api=True,
      )

    if path == "/healthz" and method in {"GET", "HEAD"}:
      return self._send_json(
          start_response,
          "200 OK",
          {"ok": True},
          is_api=True,
          head_only=(method == "HEAD"),
      )

    # Static PWA assets
    if path in STATIC_ASSETS and method in {"GET", "HEAD"}:
      return self._serve_static(start_response, path, head_only=(method == "HEAD"))

    if not is_api:
      return self._send_json(
          start_response,
          "404 Not Found",
          {"error": "Resource not found."},
          is_api=True,
      )

    try:
      return self._dispatch_api(environ, start_response, method, path)
    except _RequestTooLargeError:
      return self._send_json(
          start_response,
          "413 Payload Too Large",
          {"error": "Request payload exceeds the maximum allowed size."},
          is_api=True,
      )
    except _BadRequestError as exc:
      return self._send_json(
          start_response,
          "400 Bad Request",
          {"error": str(exc)},
          is_api=True,
      )
    except GeminiError as exc:
      status_map = {
          400: "400 Bad Request",
          429: "429 Too Many Requests",
          500: "500 Internal Server Error",
          502: "502 Bad Gateway",
          503: "503 Service Unavailable",
      }
      return self._send_json(
          start_response,
          status_map.get(exc.status_code, "502 Bad Gateway"),
          {"error": str(exc)},
          is_api=True,
      )
    except Exception:
      LOGGER.exception("Unhandled error while handling %s %s", method, path)
      return self._send_json(
          start_response,
          "500 Internal Server Error",
          {"error": "An internal server error occurred."},
          is_api=True,
      )

  # ---------------------------------------------------------------------------
  # Helpers: Cookies, Origins, IPs, JSON Body, Security Headers
  # ---------------------------------------------------------------------------

  def _client_ip(self, environ: dict[str, Any]) -> str:
    if self.config.trust_proxy_headers:
      xff = str(environ.get("HTTP_X_FORWARDED_FOR", "")).strip()
      if xff:
        return xff.split(",")[0].strip()[:64]
    return str(environ.get("REMOTE_ADDR", "127.0.0.1")).strip()[:64]

  def _origin_is_allowed(self, environ: dict[str, Any]) -> bool:
    origin = str(environ.get("HTTP_ORIGIN", "")).strip().rstrip("/")
    if not origin:
      return True
    if origin in self.config.allowed_origins:
      return True
    parsed = urllib.parse.urlsplit(origin)
    if parsed.scheme not in {"http", "https"}:
      return False
    origin_host = parsed.netloc.lower()
    allowed_hosts = set()
    host = str(environ.get("HTTP_HOST", "")).strip().lower()
    if host:
      allowed_hosts.add(host)
    if self.config.trust_proxy_headers:
      fwd_host = str(environ.get("HTTP_X_FORWARDED_HOST", "")).strip().lower()
      if fwd_host:
        allowed_hosts.add(fwd_host.split(",")[0].strip())
    return origin_host in allowed_hosts

  def _parse_cookies(self, environ: dict[str, Any]) -> dict[str, str]:
    raw = str(environ.get("HTTP_COOKIE", ""))
    if not raw:
      return {}
    jar = http_cookies.SimpleCookie()
    try:
      jar.load(raw)
    except http_cookies.CookieError:
      return {}
    return {k: m.value for k, m in jar.items()}

  def _build_cookie(
      self, name: str, value: str, max_age: int | None
  ) -> tuple[str, str]:
    parts = [f"{name}={value}", "Path=/", "HttpOnly", "SameSite=Lax"]
    if self.config.secure_cookies:
      parts.append("Secure")
    if max_age is not None:
      parts.append(f"Max-Age={max_age}")
    return ("Set-Cookie", "; ".join(parts))

  def _clear_cookie(self, name: str) -> tuple[str, str]:
    return self._build_cookie(name, "", max_age=0)

  def _base_headers(self, is_api: bool) -> list[tuple[str, str]]:
    headers = [
        ("Content-Security-Policy", _STRICT_CSP),
        ("X-Content-Type-Options", "nosniff"),
        ("X-Frame-Options", "DENY"),
        ("Referrer-Policy", "no-referrer"),
        (
            "Permissions-Policy",
            "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
        ),
    ]
    if self.config.secure_cookies:
      headers.append(
          (
              "Strict-Transport-Security",
              "max-age=31536000; includeSubDomains",
          )
      )
    if is_api:
      headers.append(("Cache-Control", "no-store, max-age=0"))
      headers.append(("Pragma", "no-cache"))
    return headers

  def _send_json(
      self,
      start_response: Callable[..., Any],
      status: str,
      payload: dict[str, Any],
      extra_headers: list[tuple[str, str]] | None = None,
      is_api: bool = True,
      head_only: bool = False,
  ) -> list[bytes]:
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    headers = self._base_headers(is_api=is_api)
    headers.append(("Content-Type", "application/json; charset=utf-8"))
    headers.append(("Content-Length", str(len(body))))
    if extra_headers:
      headers.extend(extra_headers)
    start_response(status, headers)
    return [b""] if head_only else [body]

  def _serve_static(
      self,
      start_response: Callable[..., Any],
      path: str,
      head_only: bool = False,
  ) -> list[bytes]:
    filename, content_type, cache_control = STATIC_ASSETS[path]
    file_path = (STATIC_DIR / filename).resolve()
    # Defense-in-depth boundary check even though filename comes from allow-list.
    static_root = str(STATIC_DIR.resolve()) + "/"
    if not str(file_path).startswith(static_root) or not file_path.is_file():
      return self._send_json(
          start_response,
          "404 Not Found",
          {"error": "Asset not found."},
          is_api=True,
      )
    data = file_path.read_bytes()
    headers = self._base_headers(is_api=False)
    headers.append(("Content-Type", content_type))
    headers.append(("Cache-Control", cache_control))
    headers.append(("Content-Length", str(len(data))))
    if path == "/sw.js":
      headers.append(("Service-Worker-Allowed", "/"))
    start_response("200 OK", headers)
    return [b""] if head_only else [data]

  def _read_json_body(
      self, environ: dict[str, Any], max_bytes: int | None = None
  ) -> dict[str, Any]:
    limit = max_bytes or self.config.max_request_bytes
    content_length_raw = str(environ.get("CONTENT_LENGTH", "")).strip()
    if content_length_raw:
      try:
        content_length = int(content_length_raw)
      except ValueError as exc:
        raise _BadRequestError("Invalid Content-Length header.") from exc
      if content_length < 0:
        raise _BadRequestError("Invalid Content-Length header.")
      if content_length > limit:
        raise _RequestTooLargeError()
      raw = environ["wsgi.input"].read(content_length)
    else:
      raw = environ["wsgi.input"].read(limit + 1)
      if len(raw) > limit:
        raise _RequestTooLargeError()

    if not raw:
      return {}
    try:
      decoded = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
      raise _BadRequestError("Request body must be valid UTF-8 JSON.") from exc
    if not isinstance(decoded, dict):
      raise _BadRequestError("Request body must be a JSON object.")
    return decoded

  def _check_rate_limit(
      self,
      start_response: Callable[..., Any],
      bucket_key: str,
      limit: int,
      window_seconds: int = 60,
  ) -> list[bytes] | None:
    allowed, retry_after = self.rate_limiter.check(
        bucket_key, limit=limit, window_seconds=window_seconds
    )
    if not allowed:
      return self._send_json(
          start_response,
          "429 Too Many Requests",
          {"error": "Too many requests. Please slow down and try again."},
          extra_headers=[("Retry-After", str(retry_after))],
          is_api=True,
      )
    return None

  def _require_auth(
      self,
      environ: dict[str, Any],
      start_response: Callable[..., Any],
      require_csrf: bool,
  ) -> tuple[AuthenticatedSession | None, list[bytes] | None]:
    cookies = self._parse_cookies(environ)
    raw_sid = cookies.get(self.config.session_cookie_name)
    session = self.sessions.resolve_session(raw_sid)
    if session is None:
      return None, self._send_json(
          start_response,
          "401 Unauthorized",
          {"error": "Authentication required."},
          extra_headers=[self._clear_cookie(self.config.session_cookie_name)],
          is_api=True,
      )
    if require_csrf:
      header_csrf = str(environ.get("HTTP_X_CSRF_TOKEN", "")).strip()
      if not header_csrf or not hmac.compare_digest(
          header_csrf, session.csrf_token
      ):
        return None, self._send_json(
            start_response,
            "403 Forbidden",
            {"error": "Invalid or missing CSRF token."},
            is_api=True,
        )
    return session, None

  def _require_preauth_csrf(
      self,
      environ: dict[str, Any],
      start_response: Callable[..., Any],
  ) -> list[bytes] | None:
    cookies = self._parse_cookies(environ)
    cookie_csrf = cookies.get(self.config.csrf_cookie_name)
    header_csrf = str(environ.get("HTTP_X_CSRF_TOKEN", "")).strip()
    if not self.sessions.verify_preauth_csrf(cookie_csrf, header_csrf):
      return self._send_json(
          start_response,
          "403 Forbidden",
          {"error": "Invalid or missing CSRF token. Refresh the page and retry."},
          is_api=True,
      )
    return None

  # ---------------------------------------------------------------------------
  # API Router
  # ---------------------------------------------------------------------------

  def _dispatch_api(
      self,
      environ: dict[str, Any],
      start_response: Callable[..., Any],
      method: str,
      path: str,
  ) -> list[bytes]:
    client_ip = self._client_ip(environ)

    # ---- Auth endpoints ----
    if path == "/api/auth/me" and method in {"GET", "HEAD"}:
      limited = self._check_rate_limit(
          start_response, f"me:{client_ip}", limit=120
      )
      if limited:
        return limited
      return self._handle_auth_me(
          environ, start_response, head_only=(method == "HEAD")
      )

    if path == "/api/auth/register" and method == "POST":
      limited = self._check_rate_limit(
          start_response, f"auth:{client_ip}", limit=10
      )
      if limited:
        return limited
      return self._handle_register(environ, start_response)

    if path == "/api/auth/login" and method == "POST":
      limited = self._check_rate_limit(
          start_response, f"auth:{client_ip}", limit=10
      )
      if limited:
        return limited
      return self._handle_login(environ, start_response)

    # All remaining API endpoints strictly require authentication.
    session, err = self._require_auth(
        environ, start_response, require_csrf=(method == "POST")
    )
    if err is not None or session is None:
      return err or []

    # Per-user rate limits (stricter for Gemini BFF endpoints).
    is_gemini_route = path in {
        "/api/episodes/generate-stage",
        "/api/episodes/mine",
        "/api/episodes/extract-subtitles",
    }
    if is_gemini_route:
      limited = self._check_rate_limit(
          start_response, f"gemini:u{session.user_id}", limit=25
      )
    else:
      limited = self._check_rate_limit(
          start_response, f"api:u{session.user_id}", limit=180
      )
    if limited:
      return limited

    if path == "/api/auth/logout" and method == "POST":
      return self._handle_logout(session, start_response)

    if path == "/api/auth/change-password" and method == "POST":
      return self._handle_change_password(environ, session, start_response)

    if path == "/api/auth/delete-account" and method == "POST":
      return self._handle_delete_account(environ, session, start_response)

    if path == "/api/state" and method in {"GET", "HEAD"}:
      state = self.db.get_user_state(session.user_id)
      state["geminiConfigured"] = self.gemini.is_configured
      return self._send_json(
          start_response,
          "200 OK",
          state,
          head_only=(method == "HEAD"),
      )

    if path == "/api/preferences" and method == "POST":
      body = self._read_json_body(environ, max_bytes=4096)
      theme = str(body.get("theme") or "system")
      saved = self.db.update_user_theme(session.user_id, theme)
      return self._send_json(start_response, "200 OK", {"theme": saved})

    if path == "/api/study/position" and method == "POST":
      body = self._read_json_body(environ, max_bytes=4096)
      raw_idx = body.get("activeIndex", 0)
      try:
        active_idx = int(raw_idx) if not isinstance(raw_idx, bool) else 0
      except (TypeError, ValueError) as exc:
        raise _BadRequestError("activeIndex must be an integer.") from exc
      self.db.update_active_position(
          user_id=session.user_id,
          episode_id=body.get("episodeId"),
          deck_label=body.get("deckLabel"),
          active_index=active_idx,
      )
      return self._send_json(start_response, "200 OK", {"ok": True})

    if path == "/api/words/rate" and method == "POST":
      body = self._read_json_body(environ, max_bytes=4096)
      word_id = str(body.get("wordId") or "").strip()
      rating = str(body.get("rating") or "").strip()
      deck_name = str(body.get("deckName") or "Study").strip()
      next_index_raw = body.get("nextIndex")
      next_index = (
          int(next_index_raw)
          if isinstance(next_index_raw, int) and not isinstance(next_index_raw, bool)
          else None
      )
      if not word_id or rating not in {"again", "good", "easy"}:
        raise _BadRequestError("Valid wordId and rating are required.")
      result = self.db.rate_word(
          user_id=session.user_id,
          word_id=word_id,
          rating=rating,
          deck_name=deck_name,
          next_index=next_index,
      )
      if result is None:
        return self._send_json(
            start_response, "404 Not Found", {"error": "Word not found."}
        )
      return self._send_json(start_response, "200 OK", result)

    if path == "/api/episodes/create" and method == "POST":
      body = self._read_json_body(environ, max_bytes=4096)
      anime = str(body.get("anime") or "").strip()
      if not anime:
        raise _BadRequestError("Anime name is required.")
      try:
        episode_num = int(body.get("episode") or 1)
      except (TypeError, ValueError) as exc:
        raise _BadRequestError("Episode must be a number.") from exc
      ep = self.db.create_episode(session.user_id, anime, episode_num)
      return self._send_json(start_response, "201 Created", {"episode": ep})

    if path == "/api/episodes/generate-stage" and method == "POST":
      return self._handle_generate_stage(environ, session, start_response)

    if path == "/api/episodes/mine" and method == "POST":
      return self._handle_mine_episode(environ, session, start_response)

    if path == "/api/episodes/extract-subtitles" and method == "POST":
      return self._handle_extract_subtitles(environ, session, start_response)

    if path == "/api/episodes/delete" and method == "POST":
      body = self._read_json_body(environ, max_bytes=4096)
      episode_id = str(body.get("episodeId") or "").strip()
      if not episode_id:
        raise _BadRequestError("episodeId is required.")
      deleted = self.db.delete_episode(session.user_id, episode_id)
      if not deleted:
        return self._send_json(
            start_response, "404 Not Found", {"error": "Episode not found."}
        )
      return self._send_json(start_response, "200 OK", {"deleted": True})

    if path == "/api/backup/export" and method in {"GET", "HEAD"}:
      return self._handle_export_backup(
          session, start_response, head_only=(method == "HEAD")
      )

    if path == "/api/backup/import" and method == "POST":
      return self._handle_import_backup(environ, session, start_response)

    if path == "/api/data/reset" and method == "POST":
      self.db.reset_user_data(session.user_id)
      state = self.db.get_user_state(session.user_id)
      state["geminiConfigured"] = self.gemini.is_configured
      return self._send_json(start_response, "200 OK", state)

    return self._send_json(
        start_response, "404 Not Found", {"error": "API endpoint not found."}
    )

  # ---------------------------------------------------------------------------
  # Auth Handlers
  # ---------------------------------------------------------------------------

  def _handle_auth_me(
      self,
      environ: dict[str, Any],
      start_response: Callable[..., Any],
      head_only: bool = False,
  ) -> list[bytes]:
    cookies = self._parse_cookies(environ)
    session = self.sessions.resolve_session(
        cookies.get(self.config.session_cookie_name)
    )
    if session is not None:
      return self._send_json(
          start_response,
          "200 OK",
          {
              "authenticated": True,
              "username": session.username,
              "theme": session.theme,
              "csrfToken": session.csrf_token,
              "geminiConfigured": self.gemini.is_configured,
              "allowRegistration": self.config.allow_registration,
          },
          head_only=head_only,
      )

    existing_csrf = cookies.get(self.config.csrf_cookie_name)
    extra_headers: list[tuple[str, str]] = []
    if existing_csrf and self.sessions.verify_preauth_csrf(
        existing_csrf, existing_csrf
    ):
      preauth_csrf = existing_csrf
    else:
      preauth_csrf = self.sessions.issue_preauth_csrf()
      extra_headers.append(
          self._build_cookie(
              self.config.csrf_cookie_name, preauth_csrf, max_age=3600
          )
      )

    return self._send_json(
        start_response,
        "200 OK",
        {
            "authenticated": False,
            "csrfToken": preauth_csrf,
            "allowRegistration": self.config.allow_registration,
        },
        extra_headers=extra_headers,
        head_only=head_only,
    )

  def _handle_register(
      self,
      environ: dict[str, Any],
      start_response: Callable[..., Any],
  ) -> list[bytes]:
    csrf_err = self._require_preauth_csrf(environ, start_response)
    if csrf_err is not None:
      return csrf_err

    if not self.config.allow_registration:
      return self._send_json(
          start_response,
          "403 Forbidden",
          {"error": "New account registration is disabled on this server."},
      )

    body = self._read_json_body(environ, max_bytes=4096)
    username, user_err = validate_username(str(body.get("username") or ""))
    if user_err or username is None:
      raise _BadRequestError(user_err or "Invalid username.")
    password = body.get("password")
    pw_err = validate_password(password if isinstance(password, str) else "", username)
    if pw_err:
      raise _BadRequestError(pw_err)

    pw_hash = hash_password(password)
    try:
      user = self.db.create_user(username, pw_hash)
    except (sqlite3.IntegrityError, Exception) as exc:
      if "unique" in str(exc).lower() or isinstance(exc, sqlite3.IntegrityError):
        return self._send_json(
            start_response,
            "409 Conflict",
            {"error": "That username is already taken."},
        )
      raise

    raw_token, csrf_token = self.sessions.issue_session(int(user["id"]))
    return self._send_json(
        start_response,
        "201 Created",
        {
            "authenticated": True,
            "username": user["username"],
            "theme": user["theme"],
            "csrfToken": csrf_token,
            "geminiConfigured": self.gemini.is_configured,
        },
        extra_headers=[
            self._build_cookie(
                self.config.session_cookie_name,
                raw_token,
                max_age=self.config.session_max_age_seconds,
            ),
            self._clear_cookie(self.config.csrf_cookie_name),
        ],
    )

  def _handle_login(
      self,
      environ: dict[str, Any],
      start_response: Callable[..., Any],
  ) -> list[bytes]:
    csrf_err = self._require_preauth_csrf(environ, start_response)
    if csrf_err is not None:
      return csrf_err

    body = self._read_json_body(environ, max_bytes=4096)
    username, user_err = validate_username(str(body.get("username") or ""))
    password = body.get("password")
    if user_err or username is None or not isinstance(password, str) or not password:
      return self._send_json(
          start_response,
          "401 Unauthorized",
          {"error": "Invalid username or password."},
      )

    user = self.db.get_user_by_username(username)
    if user is None:
      # Equalize timing so attackers cannot enumerate existing usernames.
      verify_password(password, _DUMMY_PASSWORD_HASH)
      return self._send_json(
          start_response,
          "401 Unauthorized",
          {"error": "Invalid username or password."},
      )

    if not verify_password(password, str(user["password_hash"])):
      return self._send_json(
          start_response,
          "401 Unauthorized",
          {"error": "Invalid username or password."},
      )

    raw_token, csrf_token = self.sessions.issue_session(int(user["id"]))
    return self._send_json(
        start_response,
        "200 OK",
        {
            "authenticated": True,
            "username": user["username"],
            "theme": user["theme"],
            "csrfToken": csrf_token,
            "geminiConfigured": self.gemini.is_configured,
        },
        extra_headers=[
            self._build_cookie(
                self.config.session_cookie_name,
                raw_token,
                max_age=self.config.session_max_age_seconds,
            ),
            self._clear_cookie(self.config.csrf_cookie_name),
        ],
    )

  def _handle_logout(
      self,
      session: AuthenticatedSession,
      start_response: Callable[..., Any],
  ) -> list[bytes]:
    # Invalidate ALL sessions for the user across devices.
    self.sessions.invalidate_all_for_user(session.user_id)
    return self._send_json(
        start_response,
        "200 OK",
        {"authenticated": False},
        extra_headers=[self._clear_cookie(self.config.session_cookie_name)],
    )

  def _handle_change_password(
      self,
      environ: dict[str, Any],
      session: AuthenticatedSession,
      start_response: Callable[..., Any],
  ) -> list[bytes]:
    body = self._read_json_body(environ, max_bytes=4096)
    current_password = body.get("currentPassword")
    new_password = body.get("newPassword")
    if not isinstance(current_password, str) or not isinstance(new_password, str):
      raise _BadRequestError("Current and new passwords are required.")

    user = self.db.get_user_by_id(session.user_id)
    if not user or not verify_password(current_password, str(user["password_hash"])):
      return self._send_json(
          start_response,
          "401 Unauthorized",
          {"error": "Current password is incorrect."},
      )

    pw_err = validate_password(new_password, session.username)
    if pw_err:
      raise _BadRequestError(pw_err)

    self.db.update_user_password(session.user_id, hash_password(new_password))
    raw_token, csrf_token = self.sessions.issue_session(session.user_id)
    return self._send_json(
        start_response,
        "200 OK",
        {"ok": True, "csrfToken": csrf_token},
        extra_headers=[
            self._build_cookie(
                self.config.session_cookie_name,
                raw_token,
                max_age=self.config.session_max_age_seconds,
            )
        ],
    )

  def _handle_delete_account(
      self,
      environ: dict[str, Any],
      session: AuthenticatedSession,
      start_response: Callable[..., Any],
  ) -> list[bytes]:
    body = self._read_json_body(environ, max_bytes=4096)
    password = body.get("password")
    if not isinstance(password, str) or not password:
      raise _BadRequestError("Password confirmation is required.")
    user = self.db.get_user_by_id(session.user_id)
    if not user or not verify_password(password, str(user["password_hash"])):
      return self._send_json(
          start_response,
          "401 Unauthorized",
          {"error": "Password is incorrect."},
      )
    self.db.delete_user(session.user_id)
    return self._send_json(
        start_response,
        "200 OK",
        {"deleted": True},
        extra_headers=[self._clear_cookie(self.config.session_cookie_name)],
    )

  # ---------------------------------------------------------------------------
  # Gemini BFF Handlers (Episode Generation, Mining, Subtitle Extraction)
  # ---------------------------------------------------------------------------

  def _handle_generate_stage(
      self,
      environ: dict[str, Any],
      session: AuthenticatedSession,
      start_response: Callable[..., Any],
  ) -> list[bytes]:
    body = self._read_json_body(environ, max_bytes=8192)
    episode_id = str(body.get("episodeId") or "").strip()
    depth = str(body.get("depth") or "standard").strip()
    if depth not in {"standard", "deep"}:
      raise _BadRequestError("Depth must be 'standard' or 'deep'.")
    stage_index = body.get("stageIndex")
    if not isinstance(stage_index, int) or isinstance(stage_index, bool):
      raise _BadRequestError("stageIndex must be an integer.")
    stages = get_stages(depth)
    if stage_index < 0 or stage_index >= len(stages):
      raise _BadRequestError("stageIndex is out of range.")

    ep = self.db.get_episode(session.user_id, episode_id)
    if ep is None:
      return self._send_json(
          start_response, "404 Not Found", {"error": "Episode not found."}
      )

    existing_words = self.db.get_episode_words(session.user_id, episode_id)
    existing_ja = [w["ja"] for w in existing_words if w.get("ja")]
    default_scene, items = self.gemini.generate_stage(
        anime=ep["anime"],
        episode=ep["episode"],
        depth=depth,
        stage_index=stage_index,
        existing_ja=existing_ja,
    )
    added = self.db.append_episode_words(
        user_id=session.user_id,
        episode_id=episode_id,
        raw_items=items,
        default_scene=default_scene,
        id_tag="w",
    )
    return self._send_json(
        start_response,
        "200 OK",
        {
            "episodeId": episode_id,
            "stageLabel": stages[stage_index]["label"],
            "addedCount": len(added),
            "words": added,
        },
    )

  def _handle_mine_episode(
      self,
      environ: dict[str, Any],
      session: AuthenticatedSession,
      start_response: Callable[..., Any],
  ) -> list[bytes]:
    body = self._read_json_body(environ, max_bytes=4096)
    episode_id = str(body.get("episodeId") or "").strip()
    ep = self.db.get_episode(session.user_id, episode_id)
    if ep is None:
      return self._send_json(
          start_response, "404 Not Found", {"error": "Episode not found."}
      )
    existing_words = self.db.get_episode_words(session.user_id, episode_id)
    if not existing_words:
      raise _BadRequestError("No cards found in this episode to mine.")

    items = self.gemini.mine_sentences(
        anime=ep["anime"],
        episode=ep["episode"],
        existing_words=existing_words,
    )
    added = self.db.append_episode_words(
        user_id=session.user_id,
        episode_id=episode_id,
        raw_items=items,
        default_scene="Sentence Mine",
        id_tag="mine",
    )
    return self._send_json(
        start_response,
        "200 OK",
        {
            "episodeId": episode_id,
            "addedCount": len(added),
            "words": added,
        },
    )

  def _handle_extract_subtitles(
      self,
      environ: dict[str, Any],
      session: AuthenticatedSession,
      start_response: Callable[..., Any],
  ) -> list[bytes]:
    # Subtitles are parsed purely in memory and never stored as files on disk.
    # TODO(security): If binary subtitle/archive uploads are ever added, scan
    # uploads in an isolated sandbox before parsing.
    body = self._read_json_body(
        environ, max_bytes=self.config.max_subtitle_bytes + 4096
    )
    filename = str(body.get("filename") or "").strip()
    if filename:
      safe_name = Path(filename.replace("\\", "/")).name
      ext = Path(safe_name).suffix.lower()
      if ext not in ALLOWED_SUBTITLE_EXTENSIONS:
        raise _BadRequestError(
            "Unsupported subtitle file type. Allowed: .srt, .ass, .ssa, .txt."
        )

    transcript = body.get("text")
    if not isinstance(transcript, str) or not transcript.strip():
      raise _BadRequestError("Subtitle text is required.")
    if "\x00" in transcript:
      raise _BadRequestError("Subtitle content must be plain UTF-8 text.")
    if len(transcript.encode("utf-8")) > self.config.max_subtitle_bytes:
      raise _RequestTooLargeError()

    anime = str(body.get("anime") or "Imported Anime").strip() or "Imported Anime"
    try:
      episode_num = int(body.get("episode") or 1)
    except (TypeError, ValueError) as exc:
      raise _BadRequestError("Episode must be a number.") from exc

    items = self.gemini.extract_subtitles(anime, episode_num, transcript)
    if not items:
      raise _BadRequestError("No vocabulary words could be extracted.")

    ep = self.db.create_episode(
        session.user_id, anime, episode_num, prefix="sub-ep"
    )
    added = self.db.append_episode_words(
        user_id=session.user_id,
        episode_id=ep["episodeId"],
        raw_items=items,
        default_scene="Subtitle Import",
        id_tag="sub",
    )
    if not added:
      self.db.delete_episode(session.user_id, ep["episodeId"])
      raise _BadRequestError("No valid vocabulary words could be extracted.")

    return self._send_json(
        start_response,
        "201 Created",
        {"episode": ep, "words": added, "addedCount": len(added)},
    )

  # ---------------------------------------------------------------------------
  # Backup Export & Import
  # ---------------------------------------------------------------------------

  def _handle_export_backup(
      self,
      session: AuthenticatedSession,
      start_response: Callable[..., Any],
      head_only: bool = False,
  ) -> list[bytes]:
    state = self.db.get_user_state(session.user_id)
    export_payload = {
        "episodes": state["episodes"],
        "words": state["words"],
        "streak": state["streak"],
        "lastStudyDate": state["lastStudyDate"],
        "totalReviews": state["totalReviews"],
        "sessions": state["sessions"],
    }
    today = datetime.now(timezone.utc).date().isoformat()
    return self._send_json(
        start_response,
        "200 OK",
        export_payload,
        extra_headers=[
            (
                "Content-Disposition",
                f'attachment; filename="animecards-backup-{today}.json"',
            )
        ],
        is_api=True,
        head_only=head_only,
    )

  def _handle_import_backup(
      self,
      environ: dict[str, Any],
      session: AuthenticatedSession,
      start_response: Callable[..., Any],
  ) -> list[bytes]:
    body = self._read_json_body(environ, max_bytes=self.config.max_import_bytes)
    filename = str(body.get("filename") or "").strip()
    if filename:
      safe_name = Path(filename.replace("\\", "/")).name
      if Path(safe_name).suffix.lower() != ".json":
        raise _BadRequestError("Backup file must have a .json extension.")

    payload = body.get("data") if "data" in body else body
    try:
      summary = self.db.replace_user_state_from_backup(session.user_id, payload)
    except ValueError as exc:
      raise _BadRequestError(str(exc)) from exc

    state = self.db.get_user_state(session.user_id)
    state["geminiConfigured"] = self.gemini.is_configured
    state["importSummary"] = summary
    return self._send_json(start_response, "200 OK", state)


def create_app(config_overrides: dict[str, object] | None = None) -> AnimeCardsApp:
  return AnimeCardsApp(config=load_config(config_overrides))
