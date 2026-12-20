"""Database persistence layer supporting SQLite (default) and PostgreSQL."""

from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import logging
import os
import re
import sqlite3
import time
from typing import Any, Iterator
import uuid

from .config import Config
from .starter_data import (
    STARTER_ANIME,
    STARTER_EPISODE_NUM,
    STARTER_EPISODE_SLUG,
    STARTER_ROWS,
)

LOGGER = logging.getLogger(__name__)

VALID_STATUSES = frozenset({"new", "learning", "mastered"})
VALID_THEMES = frozenset({"light", "dark", "system"})

_NORMALIZE_RE = re.compile(
    r"[\s\u3000・、。！？!?,.\"'’`()\[\]{}\-—_]+"
)


def normalize_vocab_key(value: str) -> str:
  return _NORMALIZE_RE.sub("", str(value or "").lower()).strip()


def _clean_text(value: Any, max_len: int) -> str:
  return str(value or "").replace("\x00", "").strip()[:max_len]


def _safe_int(value: Any, default: int, min_val: int, max_val: int) -> int:
  try:
    parsed = int(value)
  except (TypeError, ValueError):
    return default
  return max(min_val, min(max_val, parsed))


class _CursorAdapter:
  """Thin parameterized query adapter unifying SQLite `?` and Postgres `%s`."""

  def __init__(self, cursor: Any, is_postgres: bool) -> None:
    self._cursor = cursor
    self._is_postgres = is_postgres

  def _adapt_sql(self, sql: str) -> str:
    if self._is_postgres:
      return sql.replace("?", "%s")
    return sql

  def execute(self, sql: str, params: tuple[Any, ...] = ()) -> Any:
    return self._cursor.execute(self._adapt_sql(sql), params)

  def executemany(self, sql: str, seq_params: list[tuple[Any, ...]]) -> Any:
    return self._cursor.executemany(self._adapt_sql(sql), seq_params)

  def fetchone(self) -> dict[str, Any] | None:
    row = self._cursor.fetchone()
    if row is None:
      return None
    if isinstance(row, dict):
      return row
    cols = [d[0] for d in self._cursor.description]
    return dict(zip(cols, row))

  def fetchall(self) -> list[dict[str, Any]]:
    rows = self._cursor.fetchall()
    if not rows:
      return []
    if isinstance(rows[0], dict):
      return list(rows)
    cols = [d[0] for d in self._cursor.description]
    return [dict(zip(cols, r)) for r in rows]


class Database:
  """Thread-safe persistence store for AnimeCards."""

  def __init__(self, config: Config) -> None:
    self._config = config
    self._is_postgres = config.is_postgres
    if not self._is_postgres:
      config.sqlite_path.parent.mkdir(parents=True, exist_ok=True)
    self._init_schema()

  def _connect(self) -> Any:
    if self._is_postgres:
      try:
        import psycopg  # type: ignore[import-not-found]
      except ImportError as exc:
        raise RuntimeError(
            "PostgreSQL DATABASE_URL configured, but psycopg is not installed."
        ) from exc
      # TODO(security): Enforce TLS/mTLS (e.g. sslmode=verify-full with client
      # certs) and a dedicated least-privilege database user in DATABASE_URL
      # when deploying to managed PostgreSQL.
      return psycopg.connect(self._config.database_url, connect_timeout=15)

    conn = sqlite3.connect(
        str(self._config.sqlite_path),
        timeout=15.0,
        isolation_level=None,
    )
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    conn.execute("PRAGMA busy_timeout=5000")
    conn.execute("PRAGMA synchronous=NORMAL")
    try:
      os.chmod(self._config.sqlite_path, 0o600)
    except OSError:
      pass
    return conn

  @contextmanager
  def transaction(self) -> Iterator[_CursorAdapter]:
    conn = self._connect()
    try:
      if not self._is_postgres:
        conn.execute("BEGIN IMMEDIATE")
      cur = _CursorAdapter(conn.cursor(), self._is_postgres)
      yield cur
      conn.commit()
    except Exception:
      conn.rollback()
      raise
    finally:
      conn.close()

  @contextmanager
  def readonly(self) -> Iterator[_CursorAdapter]:
    conn = self._connect()
    try:
      cur = _CursorAdapter(conn.cursor(), self._is_postgres)
      yield cur
    finally:
      conn.close()

  def _init_schema(self) -> None:
    id_col = (
        "BIGSERIAL PRIMARY KEY"
        if self._is_postgres
        else "INTEGER PRIMARY KEY AUTOINCREMENT"
    )
    statements = [
        f"""
        CREATE TABLE IF NOT EXISTS users (
            id {id_col},
            username TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            theme TEXT NOT NULL DEFAULT 'system',
            created_at BIGINT NOT NULL
        )
        """,
        """
        CREATE TABLE IF NOT EXISTS sessions (
            token_hash TEXT PRIMARY KEY,
            user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            csrf_token TEXT NOT NULL,
            created_at BIGINT NOT NULL,
            last_seen_at BIGINT NOT NULL,
            expires_at BIGINT NOT NULL
        )
        """,
        """
        CREATE INDEX IF NOT EXISTS idx_sessions_user_id ON sessions(user_id)
        """,
        """
        CREATE INDEX IF NOT EXISTS idx_sessions_expires_at ON sessions(expires_at)
        """,
        """
        CREATE TABLE IF NOT EXISTS episodes (
            user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            id TEXT NOT NULL,
            anime TEXT NOT NULL,
            episode_number INTEGER NOT NULL,
            created_at BIGINT NOT NULL,
            PRIMARY KEY (user_id, id)
        )
        """,
        """
        CREATE TABLE IF NOT EXISTS words (
            user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            id TEXT NOT NULL,
            episode_id TEXT NOT NULL,
            sort_order INTEGER NOT NULL DEFAULT 0,
            anime TEXT NOT NULL,
            episode_number INTEGER NOT NULL DEFAULT 1,
            scene TEXT NOT NULL DEFAULT '',
            ja TEXT NOT NULL DEFAULT '',
            romaji TEXT NOT NULL DEFAULT '',
            phonetic TEXT NOT NULL DEFAULT '',
            meaning TEXT NOT NULL DEFAULT '',
            mnemonic TEXT NOT NULL DEFAULT '',
            example_ja TEXT NOT NULL DEFAULT '',
            example_romaji TEXT NOT NULL DEFAULT '',
            example_en TEXT NOT NULL DEFAULT '',
            audio_note TEXT NOT NULL DEFAULT '',
            status TEXT NOT NULL DEFAULT 'new',
            review_count INTEGER NOT NULL DEFAULT 0,
            next_review BIGINT NOT NULL DEFAULT 0,
            updated_at BIGINT NOT NULL DEFAULT 0,
            PRIMARY KEY (user_id, id),
            FOREIGN KEY (user_id, episode_id)
                REFERENCES episodes(user_id, id) ON DELETE CASCADE
        )
        """,
        """
        CREATE INDEX IF NOT EXISTS idx_words_user_episode
            ON words(user_id, episode_id, sort_order)
        """,
        """
        CREATE TABLE IF NOT EXISTS study_sessions (
            user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            study_date TEXT NOT NULL,
            deck_name TEXT NOT NULL,
            review_count INTEGER NOT NULL DEFAULT 0,
            updated_at BIGINT NOT NULL DEFAULT 0,
            PRIMARY KEY (user_id, study_date, deck_name)
        )
        """,
        """
        CREATE TABLE IF NOT EXISTS user_stats (
            user_id BIGINT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
            streak INTEGER NOT NULL DEFAULT 1,
            last_study_date TEXT,
            total_reviews INTEGER NOT NULL DEFAULT 0,
            active_episode_id TEXT,
            active_deck_label TEXT,
            active_index INTEGER NOT NULL DEFAULT 0
        )
        """,
    ]
    with self.transaction() as cur:
      for stmt in statements:
        cur.execute(stmt)

  # ---------------------------------------------------------------------------
  # Users & Sessions
  # ---------------------------------------------------------------------------

  def create_user(self, username: str, password_hash: str) -> dict[str, Any]:
    now_ms = int(time.time() * 1000)
    with self.transaction() as cur:
      if self._is_postgres:
        cur.execute(
            "INSERT INTO users (username, password_hash, theme, created_at) "
            "VALUES (?, ?, 'system', ?) RETURNING id, username, theme, created_at",
            (username, password_hash, now_ms),
        )
        user = cur.fetchone()
        assert user is not None
        user_id = int(user["id"])
      else:
        cur.execute(
            "INSERT INTO users (username, password_hash, theme, created_at) "
            "VALUES (?, ?, 'system', ?)",
            (username, password_hash, now_ms),
        )
        cur.execute(
            "SELECT id, username, theme, created_at FROM users WHERE username = ?",
            (username,),
        )
        user = cur.fetchone()
        assert user is not None
        user_id = int(user["id"])

      self._seed_starter_deck_in_tx(cur, user_id, now_ms)
      return user

  def _seed_starter_deck_in_tx(
      self, cur: _CursorAdapter, user_id: int, now_ms: int
  ) -> None:
    cur.execute(
        "INSERT INTO episodes (user_id, id, anime, episode_number, created_at) "
        "VALUES (?, ?, ?, ?, ?)",
        (
            user_id,
            STARTER_EPISODE_SLUG,
            STARTER_ANIME,
            STARTER_EPISODE_NUM,
            now_ms,
        ),
    )
    rows_to_insert = []
    for idx, row in enumerate(STARTER_ROWS, start=1):
      rows_to_insert.append((
          user_id,
          f"{STARTER_EPISODE_SLUG}-w-{idx}",
          STARTER_EPISODE_SLUG,
          idx,
          STARTER_ANIME,
          STARTER_EPISODE_NUM,
          row[0],
          row[1],
          row[2],
          row[3],
          row[4],
          row[5],
          row[6],
          row[7],
          row[8],
          row[9],
          "new",
          0,
          0,
          now_ms,
      ))
    cur.executemany(
        """
        INSERT INTO words (
            user_id, id, episode_id, sort_order, anime, episode_number,
            scene, ja, romaji, phonetic, meaning, mnemonic,
            example_ja, example_romaji, example_en, audio_note,
            status, review_count, next_review, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        rows_to_insert,
    )
    cur.execute(
        """
        INSERT INTO user_stats (
            user_id, streak, last_study_date, total_reviews,
            active_episode_id, active_deck_label, active_index
        ) VALUES (?, 1, NULL, 0, ?, ?, 0)
        """,
        (
            user_id,
            STARTER_EPISODE_SLUG,
            f"{STARTER_ANIME} • Ep {STARTER_EPISODE_NUM}",
        ),
    )

  def get_user_by_username(self, username: str) -> dict[str, Any] | None:
    with self.readonly() as cur:
      cur.execute(
          "SELECT id, username, password_hash, theme, created_at "
          "FROM users WHERE username = ?",
          (username,),
      )
      return cur.fetchone()

  def get_user_by_id(self, user_id: int) -> dict[str, Any] | None:
    with self.readonly() as cur:
      cur.execute(
          "SELECT id, username, password_hash, theme, created_at "
          "FROM users WHERE id = ?",
          (user_id,),
      )
      return cur.fetchone()

  def update_user_theme(self, user_id: int, theme: str) -> str:
    safe_theme = theme if theme in VALID_THEMES else "system"
    with self.transaction() as cur:
      cur.execute(
          "UPDATE users SET theme = ? WHERE id = ?",
          (safe_theme, user_id),
      )
    return safe_theme

  def update_user_password(self, user_id: int, new_password_hash: str) -> None:
    with self.transaction() as cur:
      cur.execute(
          "UPDATE users SET password_hash = ? WHERE id = ?",
          (new_password_hash, user_id),
      )
      # Invalidate all existing sessions on password change.
      cur.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))

  def delete_user(self, user_id: int) -> None:
    with self.transaction() as cur:
      cur.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))
      cur.execute("DELETE FROM users WHERE id = ?", (user_id,))

  def create_session(
      self,
      token_hash: str,
      user_id: int,
      csrf_token: str,
      now_sec: int,
      expires_at: int,
  ) -> None:
    with self.transaction() as cur:
      # opportunistically purge expired sessions
      cur.execute("DELETE FROM sessions WHERE expires_at <= ?", (now_sec,))
      cur.execute(
          "INSERT INTO sessions "
          "(token_hash, user_id, csrf_token, created_at, last_seen_at, expires_at) "
          "VALUES (?, ?, ?, ?, ?, ?)",
          (token_hash, user_id, csrf_token, now_sec, now_sec, expires_at),
      )

  def get_session(self, token_hash: str) -> dict[str, Any] | None:
    with self.readonly() as cur:
      cur.execute(
          """
          SELECT s.token_hash, s.user_id, s.csrf_token, s.created_at,
                 s.last_seen_at, s.expires_at, u.username, u.theme
          FROM sessions s
          JOIN users u ON u.id = s.user_id
          WHERE s.token_hash = ?
          """,
          (token_hash,),
      )
      return cur.fetchone()

  def touch_session(self, token_hash: str, now_sec: int) -> None:
    with self.transaction() as cur:
      cur.execute(
          "UPDATE sessions SET last_seen_at = ? WHERE token_hash = ?",
          (now_sec, token_hash),
      )

  def delete_session(self, token_hash: str) -> None:
    with self.transaction() as cur:
      cur.execute("DELETE FROM sessions WHERE token_hash = ?", (token_hash,))

  def delete_all_user_sessions(self, user_id: int) -> None:
    with self.transaction() as cur:
      cur.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))

  # ---------------------------------------------------------------------------
  # Full State Read & Study Progress
  # ---------------------------------------------------------------------------

  def get_user_state(self, user_id: int) -> dict[str, Any]:
    with self.readonly() as cur:
      cur.execute(
          "SELECT id, anime, episode_number, created_at "
          "FROM episodes WHERE user_id = ? ORDER BY created_at ASC, id ASC",
          (user_id,),
      )
      ep_rows = cur.fetchall()

      cur.execute(
          """
          SELECT id, episode_id, sort_order, anime, episode_number, scene,
                 ja, romaji, phonetic, meaning, mnemonic,
                 example_ja, example_romaji, example_en, audio_note,
                 status, review_count, next_review
          FROM words
          WHERE user_id = ?
          ORDER BY episode_id ASC, sort_order ASC, id ASC
          """,
          (user_id,),
      )
      word_rows = cur.fetchall()

      cur.execute(
          """
          SELECT streak, last_study_date, total_reviews,
                 active_episode_id, active_deck_label, active_index
          FROM user_stats
          WHERE user_id = ?
          """,
          (user_id,),
      )
      stats = cur.fetchone() or {
          "streak": 1,
          "last_study_date": None,
          "total_reviews": 0,
          "active_episode_id": None,
          "active_deck_label": None,
          "active_index": 0,
      }

      cur.execute(
          """
          SELECT study_date, deck_name, review_count
          FROM study_sessions
          WHERE user_id = ?
          ORDER BY study_date DESC, updated_at DESC
          LIMIT 20
          """,
          (user_id,),
      )
      session_rows = cur.fetchall()

      cur.execute("SELECT theme FROM users WHERE id = ?", (user_id,))
      user_row = cur.fetchone()

    return {
        "episodes": [
            {
                "episodeId": r["id"],
                "anime": r["anime"],
                "episode": int(r["episode_number"]),
                "createdAt": int(r["created_at"]),
            }
            for r in ep_rows
        ],
        "words": [
            {
                "id": r["id"],
                "episodeId": r["episode_id"],
                "order": int(r["sort_order"]),
                "anime": r["anime"],
                "episode": int(r["episode_number"]),
                "scene": r["scene"],
                "ja": r["ja"],
                "romaji": r["romaji"],
                "phonetic": r["phonetic"],
                "meaning": r["meaning"],
                "mnemonic": r["mnemonic"],
                "exampleJa": r["example_ja"],
                "exampleRomaji": r["example_romaji"],
                "exampleEn": r["example_en"],
                "audioNote": r["audio_note"],
                "status": r["status"],
                "reviewCount": int(r["review_count"]),
                "nextReview": int(r["next_review"]),
            }
            for r in word_rows
        ],
        "streak": int(stats["streak"]),
        "lastStudyDate": stats["last_study_date"],
        "totalReviews": int(stats["total_reviews"]),
        "activeEpisodeId": stats["active_episode_id"],
        "activeDeckLabel": stats["active_deck_label"],
        "activeIndex": int(stats["active_index"] or 0),
        "theme": (user_row["theme"] if user_row else "system"),
        "sessions": [
            {
                "date": r["study_date"],
                "deck": r["deck_name"],
                "count": int(r["review_count"]),
            }
            for r in session_rows
        ],
    }

  def update_active_position(
      self,
      user_id: int,
      episode_id: str | None,
      deck_label: str | None,
      active_index: int,
  ) -> None:
    safe_index = _safe_int(active_index, 0, 0, 100000)
    safe_label = _clean_text(deck_label, 120) if deck_label else None
    safe_ep_id = _clean_text(episode_id, 120) if episode_id else None
    with self.transaction() as cur:
      if safe_ep_id:
        cur.execute(
            "SELECT 1 FROM episodes WHERE user_id = ? AND id = ?",
            (user_id, safe_ep_id),
        )
        if not cur.fetchone():
          safe_ep_id = None
      cur.execute(
          """
          UPDATE user_stats
          SET active_episode_id = ?, active_deck_label = ?, active_index = ?
          WHERE user_id = ?
          """,
          (safe_ep_id, safe_label, safe_index, user_id),
      )

  def rate_word(
      self,
      user_id: int,
      word_id: str,
      rating: str,
      deck_name: str,
      next_index: int | None = None,
  ) -> dict[str, Any] | None:
    if rating not in {"again", "good", "easy"}:
      raise ValueError("Invalid rating")

    now_ms = int(time.time() * 1000)
    day_ms = 86_400_000
    today_dt = datetime.now(timezone.utc).date()
    today = today_dt.isoformat()
    yesterday = (today_dt - timedelta(days=1)).isoformat()

    if rating == "again":
      new_status = "new"
      next_review = now_ms
    elif rating == "good":
      new_status = "learning"
      next_review = now_ms + day_ms
    else:
      new_status = "mastered"
      next_review = now_ms + day_ms * 4

    safe_deck = _clean_text(deck_name, 120) or "Study"

    with self.transaction() as cur:
      cur.execute(
          "SELECT id, review_count FROM words WHERE user_id = ? AND id = ?",
          (user_id, word_id),
      )
      word = cur.fetchone()
      if not word:
        return None

      new_review_count = int(word["review_count"]) + 1
      cur.execute(
          """
          UPDATE words
          SET status = ?, review_count = ?, next_review = ?, updated_at = ?
          WHERE user_id = ? AND id = ?
          """,
          (new_status, new_review_count, next_review, now_ms, user_id, word_id),
      )

      cur.execute(
          "SELECT streak, last_study_date, total_reviews "
          "FROM user_stats WHERE user_id = ?",
          (user_id,),
      )
      stats = cur.fetchone()
      if stats is None:
        streak = 1
        total_reviews = 1
        cur.execute(
            """
            INSERT INTO user_stats (
                user_id, streak, last_study_date, total_reviews, active_index
            ) VALUES (?, 1, ?, 1, ?)
            """,
            (user_id, today, _safe_int(next_index, 0, 0, 100000)),
        )
      else:
        last_date = stats["last_study_date"]
        streak = int(stats["streak"] or 1)
        if last_date != today:
          streak = streak + 1 if last_date == yesterday else 1
        total_reviews = int(stats["total_reviews"] or 0) + 1
        if next_index is not None:
          cur.execute(
              """
              UPDATE user_stats
              SET streak = ?, last_study_date = ?, total_reviews = ?,
                  active_index = ?
              WHERE user_id = ?
              """,
              (
                  streak,
                  today,
                  total_reviews,
                  _safe_int(next_index, 0, 0, 100000),
                  user_id,
              ),
          )
        else:
          cur.execute(
              """
              UPDATE user_stats
              SET streak = ?, last_study_date = ?, total_reviews = ?
              WHERE user_id = ?
              """,
              (streak, today, total_reviews, user_id),
          )

      cur.execute(
          """
          SELECT review_count FROM study_sessions
          WHERE user_id = ? AND study_date = ? AND deck_name = ?
          """,
          (user_id, today, safe_deck),
      )
      sess = cur.fetchone()
      if sess:
        cur.execute(
            """
            UPDATE study_sessions
            SET review_count = review_count + 1, updated_at = ?
            WHERE user_id = ? AND study_date = ? AND deck_name = ?
            """,
            (now_ms, user_id, today, safe_deck),
        )
      else:
        cur.execute(
            """
            INSERT INTO study_sessions (
                user_id, study_date, deck_name, review_count, updated_at
            ) VALUES (?, ?, ?, 1, ?)
            """,
            (user_id, today, safe_deck, now_ms),
        )

    return {
        "wordId": word_id,
        "status": new_status,
        "reviewCount": new_review_count,
        "nextReview": next_review,
        "streak": streak,
        "lastStudyDate": today,
        "totalReviews": total_reviews,
    }

  # ---------------------------------------------------------------------------
  # Episodes & Words CRUD
  # ---------------------------------------------------------------------------

  def create_episode(
      self, user_id: int, anime: str, episode_number: int, prefix: str = "ep"
  ) -> dict[str, Any]:
    clean_anime = _clean_text(anime, 120)
    if not clean_anime:
      raise ValueError("Anime name is required")
    safe_ep = _safe_int(episode_number, 1, 1, 2000)
    slug = re.sub(r"[^a-z0-9]+", "-", clean_anime.lower()).strip("-")[:40]
    slug = slug or "anime"
    ep_id = f"{slug}-{prefix}-{safe_ep}-{uuid.uuid4().hex[:8]}"
    now_ms = int(time.time() * 1000)
    with self.transaction() as cur:
      cur.execute(
          "INSERT INTO episodes (user_id, id, anime, episode_number, created_at) "
          "VALUES (?, ?, ?, ?, ?)",
          (user_id, ep_id, clean_anime, safe_ep, now_ms),
      )
    return {
        "episodeId": ep_id,
        "anime": clean_anime,
        "episode": safe_ep,
        "createdAt": now_ms,
    }

  def get_episode(self, user_id: int, episode_id: str) -> dict[str, Any] | None:
    with self.readonly() as cur:
      cur.execute(
          "SELECT id, anime, episode_number, created_at "
          "FROM episodes WHERE user_id = ? AND id = ?",
          (user_id, episode_id),
      )
      row = cur.fetchone()
    if not row:
      return None
    return {
        "episodeId": row["id"],
        "anime": row["anime"],
        "episode": int(row["episode_number"]),
        "createdAt": int(row["created_at"]),
    }

  def get_episode_words(
      self, user_id: int, episode_id: str
  ) -> list[dict[str, Any]]:
    with self.readonly() as cur:
      cur.execute(
          """
          SELECT id, episode_id, sort_order, anime, episode_number, scene,
                 ja, romaji, phonetic, meaning, mnemonic,
                 example_ja, example_romaji, example_en, audio_note,
                 status, review_count, next_review
          FROM words
          WHERE user_id = ? AND episode_id = ?
          ORDER BY sort_order ASC, id ASC
          """,
          (user_id, episode_id),
      )
      rows = cur.fetchall()
    return [
        {
            "id": r["id"],
            "episodeId": r["episode_id"],
            "order": int(r["sort_order"]),
            "anime": r["anime"],
            "episode": int(r["episode_number"]),
            "scene": r["scene"],
            "ja": r["ja"],
            "romaji": r["romaji"],
            "phonetic": r["phonetic"],
            "meaning": r["meaning"],
            "mnemonic": r["mnemonic"],
            "exampleJa": r["example_ja"],
            "exampleRomaji": r["example_romaji"],
            "exampleEn": r["example_en"],
            "audioNote": r["audio_note"],
            "status": r["status"],
            "reviewCount": int(r["review_count"]),
            "nextReview": int(r["next_review"]),
        }
        for r in rows
    ]

  def append_episode_words(
      self,
      user_id: int,
      episode_id: str,
      raw_items: list[dict[str, Any]],
      default_scene: str,
      id_tag: str = "w",
  ) -> list[dict[str, Any]]:
    """Appends deduplicated vocabulary items to a user-owned episode."""
    now_ms = int(time.time() * 1000)
    added: list[dict[str, Any]] = []
    with self.transaction() as cur:
      cur.execute(
          "SELECT id, anime, episode_number FROM episodes "
          "WHERE user_id = ? AND id = ?",
          (user_id, episode_id),
      )
      ep = cur.fetchone()
      if not ep:
        raise LookupError("Episode not found")

      cur.execute(
          "SELECT ja, romaji, sort_order FROM words "
          "WHERE user_id = ? AND episode_id = ?",
          (user_id, episode_id),
      )
      existing = cur.fetchall()
      seen_ja = {
          normalize_vocab_key(r["ja"]) for r in existing if r.get("ja")
      }
      seen_romaji = {
          normalize_vocab_key(r["romaji"]) for r in existing if r.get("romaji")
      }
      max_order = max((int(r["sort_order"]) for r in existing), default=0)

      rows_to_insert = []
      for item in raw_items:
        if not isinstance(item, dict):
          continue
        ja = _clean_text(item.get("ja"), 120)
        romaji = _clean_text(item.get("romaji"), 160)
        if not ja and not romaji:
          continue
        ja_key = normalize_vocab_key(ja)
        rom_key = normalize_vocab_key(romaji)
        if (ja_key and ja_key in seen_ja) or (
            rom_key and rom_key in seen_romaji
        ):
          continue
        if ja_key:
          seen_ja.add(ja_key)
        if rom_key:
          seen_romaji.add(rom_key)

        max_order += 1
        word_id = f"{episode_id}-{id_tag}-{max_order}-{uuid.uuid4().hex[:6]}"
        scene = _clean_text(item.get("scene"), 120) or _clean_text(
            default_scene, 120
        )
        phonetic = _clean_text(item.get("phonetic"), 160)
        meaning = _clean_text(item.get("meaning"), 240)
        mnemonic = _clean_text(item.get("mnemonic"), 500)
        example_ja = _clean_text(item.get("exampleJa"), 300)
        example_romaji = _clean_text(item.get("exampleRomaji"), 360)
        example_en = _clean_text(item.get("exampleEn"), 360)
        audio_note = _clean_text(item.get("audioNote"), 300)

        rows_to_insert.append((
            user_id,
            word_id,
            episode_id,
            max_order,
            ep["anime"],
            int(ep["episode_number"]),
            scene,
            ja,
            romaji,
            phonetic,
            meaning,
            mnemonic,
            example_ja,
            example_romaji,
            example_en,
            audio_note,
            "new",
            0,
            0,
            now_ms,
        ))
        added.append({
            "id": word_id,
            "episodeId": episode_id,
            "order": max_order,
            "anime": ep["anime"],
            "episode": int(ep["episode_number"]),
            "scene": scene,
            "ja": ja,
            "romaji": romaji,
            "phonetic": phonetic,
            "meaning": meaning,
            "mnemonic": mnemonic,
            "exampleJa": example_ja,
            "exampleRomaji": example_romaji,
            "exampleEn": example_en,
            "audioNote": audio_note,
            "status": "new",
            "reviewCount": 0,
            "nextReview": 0,
        })

      if rows_to_insert:
        cur.executemany(
            """
            INSERT INTO words (
                user_id, id, episode_id, sort_order, anime, episode_number,
                scene, ja, romaji, phonetic, meaning, mnemonic,
                example_ja, example_romaji, example_en, audio_note,
                status, review_count, next_review, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            rows_to_insert,
        )

    return added

  def delete_episode(self, user_id: int, episode_id: str) -> bool:
    with self.transaction() as cur:
      cur.execute(
          "SELECT 1 FROM episodes WHERE user_id = ? AND id = ?",
          (user_id, episode_id),
      )
      if not cur.fetchone():
        return False
      cur.execute(
          "DELETE FROM words WHERE user_id = ? AND episode_id = ?",
          (user_id, episode_id),
      )
      cur.execute(
          "DELETE FROM episodes WHERE user_id = ? AND id = ?",
          (user_id, episode_id),
      )
      cur.execute(
          """
          UPDATE user_stats
          SET active_episode_id = NULL, active_index = 0
          WHERE user_id = ? AND active_episode_id = ?
          """,
          (user_id, episode_id),
      )
    return True

  # ---------------------------------------------------------------------------
  # Backup Import & Reset
  # ---------------------------------------------------------------------------

  def replace_user_state_from_backup(
      self, user_id: int, payload: dict[str, Any]
  ) -> dict[str, int]:
    """Validates and imports a JSON backup (compatible with original v9 format)."""
    if not isinstance(payload, dict):
      raise ValueError("Backup must be a JSON object")
    raw_episodes = payload.get("episodes")
    raw_words = payload.get("words")
    if not isinstance(raw_episodes, list) or not isinstance(raw_words, list):
      raise ValueError("Backup must include 'episodes' and 'words' arrays")
    if len(raw_episodes) > 500 or len(raw_words) > 25000:
      raise ValueError("Backup exceeds maximum allowed deck size")

    now_ms = int(time.time() * 1000)
    clean_eps: list[tuple[Any, ...]] = []
    valid_ep_ids: set[str] = set()
    for idx, ep in enumerate(raw_episodes):
      if not isinstance(ep, dict):
        continue
      ep_id = _clean_text(ep.get("episodeId"), 120) or f"imported-ep-{idx + 1}"
      if ep_id in valid_ep_ids:
        continue
      anime = _clean_text(ep.get("anime"), 120) or "Imported Anime"
      ep_num = _safe_int(ep.get("episode"), 1, 1, 2000)
      created_at = _safe_int(ep.get("createdAt"), now_ms, 0, 9_999_999_999_999)
      valid_ep_ids.add(ep_id)
      clean_eps.append((user_id, ep_id, anime, ep_num, created_at))

    clean_words: list[tuple[Any, ...]] = []
    seen_word_ids: set[str] = set()
    for idx, w in enumerate(raw_words):
      if not isinstance(w, dict):
        continue
      ep_id = _clean_text(w.get("episodeId"), 120)
      if ep_id not in valid_ep_ids:
        continue
      word_id = _clean_text(w.get("id"), 120) or f"{ep_id}-w-{idx + 1}"
      if word_id in seen_word_ids:
        word_id = f"{word_id[:100]}-{uuid.uuid4().hex[:6]}"
      seen_word_ids.add(word_id)
      status = str(w.get("status") or "new")
      if status not in VALID_STATUSES:
        status = "new"
      clean_words.append((
          user_id,
          word_id,
          ep_id,
          _safe_int(w.get("order"), idx + 1, 0, 100000),
          _clean_text(w.get("anime"), 120) or "Imported Anime",
          _safe_int(w.get("episode"), 1, 1, 2000),
          _clean_text(w.get("scene"), 120),
          _clean_text(w.get("ja"), 120),
          _clean_text(w.get("romaji"), 160),
          _clean_text(w.get("phonetic"), 160),
          _clean_text(w.get("meaning"), 240),
          _clean_text(w.get("mnemonic"), 500),
          _clean_text(w.get("exampleJa"), 300),
          _clean_text(w.get("exampleRomaji"), 360),
          _clean_text(w.get("exampleEn"), 360),
          _clean_text(w.get("audioNote"), 300),
          status,
          _safe_int(w.get("reviewCount"), 0, 0, 1_000_000),
          _safe_int(w.get("nextReview"), 0, 0, 9_999_999_999_999),
          now_ms,
      ))

    raw_sessions = payload.get("sessions")
    clean_sessions: list[tuple[Any, ...]] = []
    seen_sess: set[tuple[str, str]] = set()
    if isinstance(raw_sessions, list):
      for s in raw_sessions[:50]:
        if not isinstance(s, dict):
          continue
        s_date = _clean_text(s.get("date"), 20)
        deck = _clean_text(s.get("deck"), 120)
        if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", s_date) or not deck:
          continue
        if (s_date, deck) in seen_sess:
          continue
        seen_sess.add((s_date, deck))
        clean_sessions.append((
            user_id,
            s_date,
            deck,
            _safe_int(s.get("count"), 1, 0, 1_000_000),
            now_ms,
        ))

    streak = _safe_int(payload.get("streak"), 1, 1, 100_000)
    total_reviews = _safe_int(payload.get("totalReviews"), 0, 0, 100_000_000)
    last_study = payload.get("lastStudyDate")
    last_study_str = (
        str(last_study)
        if isinstance(last_study, str)
        and re.fullmatch(r"\d{4}-\d{2}-\d{2}", last_study)
        else None
    )
    first_ep_id = clean_eps[0][1] if clean_eps else None
    first_label = (
        f"{clean_eps[0][2]} • Ep {clean_eps[0][3]}" if clean_eps else None
    )

    with self.transaction() as cur:
      cur.execute("DELETE FROM words WHERE user_id = ?", (user_id,))
      cur.execute("DELETE FROM episodes WHERE user_id = ?", (user_id,))
      cur.execute("DELETE FROM study_sessions WHERE user_id = ?", (user_id,))
      if clean_eps:
        cur.executemany(
            "INSERT INTO episodes (user_id, id, anime, episode_number, created_at) "
            "VALUES (?, ?, ?, ?, ?)",
            clean_eps,
        )
      if clean_words:
        cur.executemany(
            """
            INSERT INTO words (
                user_id, id, episode_id, sort_order, anime, episode_number,
                scene, ja, romaji, phonetic, meaning, mnemonic,
                example_ja, example_romaji, example_en, audio_note,
                status, review_count, next_review, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            clean_words,
        )
      if clean_sessions:
        cur.executemany(
            """
            INSERT INTO study_sessions (
                user_id, study_date, deck_name, review_count, updated_at
            ) VALUES (?, ?, ?, ?, ?)
            """,
            clean_sessions,
        )
      cur.execute("DELETE FROM user_stats WHERE user_id = ?", (user_id,))
      cur.execute(
          """
          INSERT INTO user_stats (
              user_id, streak, last_study_date, total_reviews,
              active_episode_id, active_deck_label, active_index
          ) VALUES (?, ?, ?, ?, ?, ?, 0)
          """,
          (
              user_id,
              streak,
              last_study_str,
              total_reviews,
              first_ep_id,
              first_label,
          ),
      )

    return {"episodes": len(clean_eps), "words": len(clean_words)}

  def reset_user_data(self, user_id: int) -> None:
    now_ms = int(time.time() * 1000)
    with self.transaction() as cur:
      cur.execute("DELETE FROM words WHERE user_id = ?", (user_id,))
      cur.execute("DELETE FROM episodes WHERE user_id = ?", (user_id,))
      cur.execute("DELETE FROM study_sessions WHERE user_id = ?", (user_id,))
      cur.execute("DELETE FROM user_stats WHERE user_id = ?", (user_id,))
      self._seed_starter_deck_in_tx(cur, user_id, now_ms)
