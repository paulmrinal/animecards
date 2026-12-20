"""Application configuration loaded strictly from environment variables."""

from __future__ import annotations

from dataclasses import dataclass
import logging
import os
from pathlib import Path
import secrets

LOGGER = logging.getLogger(__name__)


def _parse_bool(value: str | None, default: bool) -> bool:
  if value is None or value.strip() == "":
    return default
  return value.strip().lower() in {"1", "true", "yes", "on"}


def _parse_int(value: str | None, default: int, minimum: int = 1) -> int:
  if value is None or value.strip() == "":
    return default
  try:
    parsed = int(value.strip())
  except ValueError:
    return default
  return max(minimum, parsed)


def _resolve_secret_key(data_dir: Path) -> str:
  """Resolves server signing key: Env -> local key file -> ephemeral random."""
  env_secret = os.environ.get("ANIMECARDS_SECRET_KEY", "").strip()
  if env_secret:
    return env_secret

  secret_file = data_dir / ".secret_key"
  if secret_file.exists():
    stored = secret_file.read_text(encoding="utf-8").strip()
    if stored:
      return stored

  is_prod = _parse_bool(os.environ.get("PRODUCTION"), default=False)
  if is_prod:
    raise RuntimeError(
        "ANIMECARDS_SECRET_KEY environment variable is required when "
        "PRODUCTION=true. Configure it via your cloud secret manager."
    )

  # TODO(security): For multi-instance production deployments, always inject
  # ANIMECARDS_SECRET_KEY via a KMS / secret manager instead of an ephemeral
  # per-process key.
  LOGGER.warning(
      "ANIMECARDS_SECRET_KEY not set; generating an ephemeral per-process "
      "secret. Set ANIMECARDS_SECRET_KEY for multi-instance deployments."
  )
  return secrets.token_hex(32)


@dataclass(frozen=True)
class Config:
  """Immutable runtime configuration for AnimeCards."""

  database_url: str
  sqlite_path: Path
  secret_key: str
  gemini_api_key: str
  gemini_model: str
  secure_cookies: bool
  trust_proxy_headers: bool
  allow_registration: bool
  session_max_age_seconds: int
  session_idle_timeout_seconds: int
  max_request_bytes: int
  max_subtitle_bytes: int
  max_import_bytes: int
  allowed_origins: tuple[str, ...]
  production: bool

  @property
  def is_postgres(self) -> bool:
    return self.database_url.startswith(("postgres://", "postgresql://"))

  @property
  def session_cookie_name(self) -> str:
    # Use __Host- prefix whenever Secure cookies are enabled (production HTTPS).
    return "__Host-animecards_sid" if self.secure_cookies else "animecards_sid"

  @property
  def csrf_cookie_name(self) -> str:
    return (
        "__Host-animecards_csrf" if self.secure_cookies else "animecards_csrf"
    )


def _load_local_dotenv(env_path: Path) -> dict[str, str]:
  """Reads key=value pairs from a local .env file for non-prod dev runs."""
  parsed: dict[str, str] = {}
  if not env_path.is_file():
    return parsed
  try:
    for raw_line in env_path.read_text(encoding="utf-8").splitlines():
      line = raw_line.strip()
      if not line or line.startswith("#") or "=" not in line:
        continue
      key, val = line.split("=", 1)
      key = key.strip()
      val = val.strip()
      if len(val) >= 2 and val[0] == val[-1] and val[0] in {"'", '"'}:
        val = val[1:-1]
      if key:
        parsed[key] = val
  except OSError:
    return {}
  return parsed


def load_config(overrides: dict[str, object] | None = None) -> Config:
  """Builds Config from environment variables plus optional test overrides."""
  overrides = overrides or {}

  production = bool(
      overrides.get(
          "production",
          _parse_bool(os.environ.get("PRODUCTION"), default=False),
      )
  )

  # In local non-production dev mode only, allow fallback to ./.env (gitignored).
  # In PRODUCTION=true, secrets MUST come strictly from environment / KMS.
  dotenv_values: dict[str, str] = {}
  if not production:
    dotenv_path = Path(
        str(overrides.get("dotenv_path", Path.cwd() / ".env"))
    )
    dotenv_values = _load_local_dotenv(dotenv_path)

  def _env(key: str, default: str = "") -> str:
    val = os.environ.get(key)
    if val is not None and val != "":
      return val
    if key in dotenv_values and dotenv_values[key] != "":
      return dotenv_values[key]
    return default

  default_data_dir = Path(
      _env(
          "ANIMECARDS_DATA_DIR",
          str(Path.home() / ".local" / "share" / "animecards"),
      )
  )
  sqlite_path_val = overrides.get(
      "sqlite_path",
      _env("ANIMECARDS_DB_PATH", str(default_data_dir / "animecards.db")),
  )
  sqlite_path = Path(str(sqlite_path_val)).expanduser().resolve()
  database_url = str(
      overrides.get("database_url", _env("DATABASE_URL", ""))
  ).strip()

  # Default to Secure cookies in production, or when SECURE_COOKIES is set.
  secure_cookies = bool(
      overrides.get(
          "secure_cookies",
          _parse_bool(_env("SECURE_COOKIES") or None, default=production),
      )
  )

  secret_key_override = overrides.get("secret_key")
  if secret_key_override is not None:
    secret_key = str(secret_key_override)
  else:
    env_secret = _env("ANIMECARDS_SECRET_KEY", "").strip()
    secret_key = env_secret or _resolve_secret_key(sqlite_path.parent)

  raw_origins = str(
      overrides.get("allowed_origins", _env("ALLOWED_ORIGINS", ""))
  )
  allowed_origins = tuple(
      o.strip().rstrip("/") for o in raw_origins.split(",") if o.strip()
  )

  return Config(
      database_url=database_url,
      sqlite_path=sqlite_path,
      secret_key=secret_key,
      gemini_api_key=str(
          overrides.get("gemini_api_key", _env("GEMINI_API_KEY", ""))
      ).strip(),
      gemini_model=str(
          overrides.get(
              "gemini_model",
              _env("GEMINI_MODEL", "gemini-3-flash-preview"),
          )
      ).strip()
      or "gemini-3-flash-preview",
      secure_cookies=secure_cookies,
      trust_proxy_headers=bool(
          overrides.get(
              "trust_proxy_headers",
              _parse_bool(
                  _env("TRUST_PROXY_HEADERS") or None, default=production
              ),
          )
      ),
      allow_registration=bool(
          overrides.get(
              "allow_registration",
              _parse_bool(_env("ALLOW_REGISTRATION") or None, default=True),
          )
      ),
      session_max_age_seconds=int(
          overrides.get(
              "session_max_age_seconds",
              _parse_int(
                  _env("SESSION_MAX_AGE_SECONDS") or None,
                  default=7 * 24 * 3600,
                  minimum=300,
              ),
          )
      ),
      session_idle_timeout_seconds=int(
          overrides.get(
              "session_idle_timeout_seconds",
              _parse_int(
                  _env("SESSION_IDLE_TIMEOUT_SECONDS") or None,
                  default=24 * 3600,
                  minimum=60,
              ),
          )
      ),
      max_request_bytes=int(
          overrides.get("max_request_bytes", 6 * 1024 * 1024)
      ),
      max_subtitle_bytes=int(overrides.get("max_subtitle_bytes", 512 * 1024)),
      max_import_bytes=int(overrides.get("max_import_bytes", 5 * 1024 * 1024)),
      allowed_origins=allowed_origins,
      production=production,
  )
