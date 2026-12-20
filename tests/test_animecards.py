"""Comprehensive unit, security, and live-server tests for AnimeCards."""

from __future__ import annotations

from http import cookies as http_cookies
import io
import json
from pathlib import Path
from socketserver import ThreadingMixIn
import tempfile
import threading
import time
import unittest
import urllib.request
from wsgiref.simple_server import WSGIRequestHandler, WSGIServer, make_server

from animecards.app import AnimeCardsApp, STATIC_DIR
from animecards.config import load_config
from animecards.db import Database
from animecards.gemini import GeminiClient


class _WsgiClient:
  """Minimal in-process WSGI test client with cookie jar."""

  def __init__(self, app: AnimeCardsApp) -> None:
    self.app = app
    self.cookies: dict[str, str] = {}

  def request(
      self,
      method: str,
      path: str,
      body: dict | None = None,
      headers: dict[str, str] | None = None,
      remote_addr: str = "127.0.0.1",
  ) -> tuple[int, dict[str, str], list[tuple[str, str]], bytes]:
    raw_body = json.dumps(body).encode("utf-8") if body is not None else b""
    environ: dict[str, object] = {
        "REQUEST_METHOD": method.upper(),
        "PATH_INFO": path,
        "QUERY_STRING": "",
        "SERVER_NAME": "127.0.0.1",
        "SERVER_PORT": "8080",
        "HTTP_HOST": "127.0.0.1:8080",
        "REMOTE_ADDR": remote_addr,
        "wsgi.version": (1, 0),
        "wsgi.url_scheme": "http",
        "wsgi.input": io.BytesIO(raw_body),
        "wsgi.errors": io.StringIO(),
        "wsgi.multithread": True,
        "wsgi.multiprocess": False,
        "wsgi.run_once": False,
        "CONTENT_LENGTH": str(len(raw_body)),
    }
    if body is not None:
      environ["CONTENT_TYPE"] = "application/json"
    if self.cookies:
      environ["HTTP_COOKIE"] = "; ".join(
          f"{k}={v}" for k, v in self.cookies.items()
      )
    for k, v in (headers or {}).items():
      environ["HTTP_" + k.upper().replace("-", "_")] = v

    status_holder: list[str] = []
    headers_holder: list[tuple[str, str]] = []

    def start_response(status: str, resp_headers: list[tuple[str, str]]) -> None:
      status_holder.append(status)
      headers_holder.extend(resp_headers)

    chunks = self.app(environ, start_response)
    payload = b"".join(chunks)

    for hk, hv in headers_holder:
      if hk.lower() == "set-cookie":
        jar = http_cookies.SimpleCookie()
        jar.load(hv)
        for ck, morsel in jar.items():
          if morsel["max-age"] == "0" or morsel.value == "":
            self.cookies.pop(ck, None)
          else:
            self.cookies[ck] = morsel.value

    status_code = int(status_holder[0].split(" ", 1)[0])
    header_map = {k.lower(): v for k, v in headers_holder}
    return status_code, header_map, headers_holder, payload

  def json(self, payload: bytes) -> dict:
    return json.loads(payload.decode("utf-8"))

  def register_and_login(
      self, username: str, password: str, remote_addr: str = "127.0.0.1"
  ) -> str:
    code, _, _, body = self.request("GET", "/api/auth/me", remote_addr=remote_addr)
    assert code == 200
    pre_csrf = self.json(body)["csrfToken"]
    code, _, _, body = self.request(
        "POST",
        "/api/auth/register",
        body={"username": username, "password": password},
        headers={"X-CSRF-Token": pre_csrf},
        remote_addr=remote_addr,
    )
    assert code == 201, f"Register failed ({code}): {body!r}"
    return self.json(body)["csrfToken"]


class AnimeCardsTestCase(unittest.TestCase):

  def setUp(self) -> None:
    self.tmp_dir = tempfile.TemporaryDirectory()
    self.db_path = Path(self.tmp_dir.name) / "test.db"

  def tearDown(self) -> None:
    self.tmp_dir.cleanup()

  def _make_app(
      self,
      overrides: dict[str, object] | None = None,
      gemini_transport=None,
  ) -> AnimeCardsApp:
    opts: dict[str, object] = {
        "sqlite_path": self.db_path,
        "secret_key": "test-only-random-secret-key-not-used-in-prod-0123456789abcdef",
        "secure_cookies": False,
        "production": False,
    }
    if overrides:
      opts.update(overrides)
    cfg = load_config(opts)
    db = Database(cfg)
    gemini = GeminiClient(cfg, transport=gemini_transport)
    return AnimeCardsApp(config=cfg, db=db, gemini_client=gemini)

  def test_security_headers_and_method_allowlist(self) -> None:
    app = self._make_app({"secure_cookies": True})
    client = _WsgiClient(app)

    code, headers, _, _ = client.request("GET", "/")
    self.assertEqual(code, 200)
    csp = headers["content-security-policy"]
    self.assertIn("default-src 'self'", csp)
    self.assertIn("script-src 'self'", csp)
    self.assertIn("frame-ancestors 'none'", csp)
    self.assertNotIn("unsafe-inline", csp)
    self.assertNotIn("unsafe-eval", csp)
    self.assertEqual(headers["x-content-type-options"], "nosniff")
    self.assertEqual(headers["x-frame-options"], "DENY")
    self.assertIn("camera=()", headers["permissions-policy"])
    self.assertIn("max-age=31536000", headers["strict-transport-security"])

    for forbidden_method in ("PUT", "DELETE", "PATCH", "TRACE"):
      code, headers, _, _ = client.request(forbidden_method, "/api/state")
      self.assertEqual(code, 405)
      self.assertEqual(headers["allow"], "GET, HEAD, POST")

    # Cross-origin POST must be blocked.
    code, _, _, _ = client.request(
        "POST",
        "/api/auth/login",
        body={"username": "abc", "password": "x" * 16},
        headers={"Origin": "https://evil.example"},
    )
    self.assertEqual(code, 403)

  def test_production_cookie_hardening(self) -> None:
    app = self._make_app({"secure_cookies": True})
    client = _WsgiClient(app)

    code, _, raw_headers, body = client.request("GET", "/api/auth/me")
    self.assertEqual(code, 200)
    set_cookies = [v for k, v in raw_headers if k.lower() == "set-cookie"]
    self.assertTrue(any("__Host-animecards_csrf=" in c for c in set_cookies))
    self.assertTrue(any("HttpOnly" in c and "Secure" in c and "SameSite=Lax" in c for c in set_cookies))

    pre_csrf = client.json(body)["csrfToken"]
    code, _, raw_headers, _ = client.request(
        "POST",
        "/api/auth/register",
        body={"username": "kousei", "password": "SpringMelody!2026"},
        headers={"X-CSRF-Token": pre_csrf},
    )
    self.assertEqual(code, 201)
    set_cookies = [v for k, v in raw_headers if k.lower() == "set-cookie"]
    sid_cookies = [c for c in set_cookies if c.startswith("__Host-animecards_sid=")]
    self.assertEqual(len(sid_cookies), 1)
    self.assertIn("HttpOnly", sid_cookies[0])
    self.assertIn("Secure", sid_cookies[0])
    self.assertIn("SameSite=Lax", sid_cookies[0])
    self.assertNotIn("Domain=", sid_cookies[0])

  def test_auth_password_policy_csrf_and_multi_device_logout(self) -> None:
    app = self._make_app()
    client = _WsgiClient(app)

    # Unauthenticated API access is denied.
    code, headers, _, _ = client.request("GET", "/api/state")
    self.assertEqual(code, 401)
    self.assertIn("no-store", headers["cache-control"])

    # Missing CSRF token on register is rejected.
    code, _, _, _ = client.request(
        "POST",
        "/api/auth/register",
        body={"username": "kaori", "password": "ViolinInApril#2026"},
    )
    self.assertEqual(code, 403)

    _, _, _, me_body = client.request("GET", "/api/auth/me")
    pre_csrf = client.json(me_body)["csrfToken"]

    # Weak passwords rejected.
    for weak in ("short123", "123456789012", "kaori_is_here_2026", "aaaaaaaaaaaa"):
      code, _, _, _ = client.request(
          "POST",
          "/api/auth/register",
          body={"username": "kaori", "password": weak},
          headers={"X-CSRF-Token": pre_csrf},
      )
      self.assertEqual(code, 400, f"Expected weak password rejected: {weak}")

    # Valid registration succeeds and seeds starter deck.
    csrf1 = client.register_and_login("kaori", "ViolinInApril#2026")
    code, _, _, state_body = client.request("GET", "/api/state")
    self.assertEqual(code, 200)
    state = client.json(state_body)
    self.assertEqual(len(state["episodes"]), 1)
    self.assertEqual(len(state["words"]), 25)

    # Second device (iPhone) logs in independently.
    iphone = _WsgiClient(app)
    _, _, _, me2 = iphone.request("GET", "/api/auth/me", remote_addr="10.0.0.2")
    code, _, _, login_body = iphone.request(
        "POST",
        "/api/auth/login",
        body={"username": "kaori", "password": "ViolinInApril#2026"},
        headers={"X-CSRF-Token": iphone.json(me2)["csrfToken"]},
        remote_addr="10.0.0.2",
    )
    self.assertEqual(code, 200)
    self.assertTrue(iphone.json(login_body)["authenticated"])

    # Logout on desktop MUST invalidate ALL sessions including iPhone.
    code, _, _, _ = client.request(
        "POST",
        "/api/auth/logout",
        body={},
        headers={"X-CSRF-Token": csrf1},
    )
    self.assertEqual(code, 200)

    code, _, _, _ = client.request("GET", "/api/state")
    self.assertEqual(code, 401)
    code, _, _, _ = iphone.request("GET", "/api/state", remote_addr="10.0.0.2")
    self.assertEqual(code, 401)

  def test_cross_device_persistence_and_tenant_isolation(self) -> None:
    app = self._make_app()
    alice = _WsgiClient(app)
    bob = _WsgiClient(app)

    alice_csrf = alice.register_and_login("alice", "SakuraBlossom#2026", remote_addr="10.0.0.1")
    bob_csrf = bob.register_and_login("bob", "PianoSonata#2026", remote_addr="10.0.0.2")

    # Alice creates a custom episode and rates a card.
    code, _, _, ep_body = alice.request(
        "POST",
        "/api/episodes/create",
        body={"anime": "Frieren", "episode": 1},
        headers={"X-CSRF-Token": alice_csrf},
        remote_addr="10.0.0.1",
    )
    self.assertEqual(code, 201)
    alice_ep_id = alice.json(ep_body)["episode"]["episodeId"]

    code, _, _, rate_body = alice.request(
        "POST",
        "/api/words/rate",
        body={
            "wordId": "ylia-ep-1-w-1",
            "rating": "easy",
            "deckName": "Your Lie in April • Ep 1",
            "nextIndex": 4,
        },
        headers={"X-CSRF-Token": alice_csrf},
        remote_addr="10.0.0.1",
    )
    self.assertEqual(code, 200)
    self.assertEqual(alice.json(rate_body)["status"], "mastered")

    # Alice changes theme preference.
    code, _, _, _ = alice.request(
        "POST",
        "/api/preferences",
        body={"theme": "dark"},
        headers={"X-CSRF-Token": alice_csrf},
        remote_addr="10.0.0.1",
    )
    self.assertEqual(code, 200)

    # Bob CANNOT delete Alice's episode.
    code, _, _, _ = bob.request(
        "POST",
        "/api/episodes/delete",
        body={"episodeId": alice_ep_id},
        headers={"X-CSRF-Token": bob_csrf},
        remote_addr="10.0.0.2",
    )
    self.assertEqual(code, 404)

    # Bob's own ylia-ep-1-w-1 word is still 'new' (isolated from Alice).
    _, _, _, bob_state_body = bob.request("GET", "/api/state", remote_addr="10.0.0.2")
    bob_state = bob.json(bob_state_body)
    bob_w1 = next(w for w in bob_state["words"] if w["id"] == "ylia-ep-1-w-1")
    self.assertEqual(bob_w1["status"], "new")

    # Simulate Alice restarting app / opening on iPhone with a fresh app instance!
    app2 = self._make_app()
    alice_iphone = _WsgiClient(app2)
    _, _, _, me = alice_iphone.request("GET", "/api/auth/me", remote_addr="10.0.0.3")
    code, _, _, _ = alice_iphone.request(
        "POST",
        "/api/auth/login",
        body={"username": "alice", "password": "SakuraBlossom#2026"},
        headers={"X-CSRF-Token": alice_iphone.json(me)["csrfToken"]},
        remote_addr="10.0.0.3",
    )
    self.assertEqual(code, 200)
    _, _, _, state_body = alice_iphone.request("GET", "/api/state", remote_addr="10.0.0.3")
    restored = alice_iphone.json(state_body)
    self.assertEqual(restored["theme"], "dark")
    self.assertEqual(restored["activeIndex"], 4)
    self.assertEqual(restored["totalReviews"], 1)
    w1 = next(w for w in restored["words"] if w["id"] == "ylia-ep-1-w-1")
    self.assertEqual(w1["status"], "mastered")
    self.assertTrue(any(e["episodeId"] == alice_ep_id for e in restored["episodes"]))

  def test_gemini_bff_generation_mining_subtitles_and_backups(self) -> None:
    def fake_gemini(prompt: str) -> list[dict]:
      if "Sentence Mine" in prompt:
        return [
            {
                "ja": "魔法",
                "romaji": "Mahou",
                "phonetic": "mah-hoh",
                "meaning": "Magic",
                "mnemonic": "Ma-ho! Magic show!",
                "exampleJa": "魔法を使う。",
                "exampleRomaji": "Mahou o tsukau.",
                "exampleEn": "To use magic.",
                "audioNote": "Hold the second o.",
                "scene": "Sentence Mine",
            }
        ]
      return [
          {
              "ja": "旅",
              "romaji": "Tabi",
              "phonetic": "tah-bee",
              "meaning": "Journey",
              "mnemonic": "Take a tabby cat on a journey.",
              "exampleJa": "長い旅が始まる。",
              "exampleRomaji": "Nagai tabi ga hajimaru.",
              "exampleEn": "A long journey begins.",
              "audioNote": "Crisp vowels.",
              "scene": "1 • Journey Begins",
          },
          # Duplicate entry should be deduplicated automatically.
          {
              "ja": "旅",
              "romaji": "Tabi",
              "phonetic": "tah-bee",
              "meaning": "Journey",
          },
      ]

    app = self._make_app(gemini_transport=fake_gemini)
    client = _WsgiClient(app)
    csrf = client.register_and_login("frieren", "BeyondJourneysEnd#2026")

    code, _, _, body = client.request(
        "POST",
        "/api/episodes/create",
        body={"anime": "Frieren", "episode": 1},
        headers={"X-CSRF-Token": csrf},
    )
    self.assertEqual(code, 201)
    ep_id = client.json(body)["episode"]["episodeId"]

    code, _, _, stage_body = client.request(
        "POST",
        "/api/episodes/generate-stage",
        body={"episodeId": ep_id, "depth": "standard", "stageIndex": 0},
        headers={"X-CSRF-Token": csrf},
    )
    self.assertEqual(code, 200)
    self.assertEqual(client.json(stage_body)["addedCount"], 1)

    code, _, _, mine_body = client.request(
        "POST",
        "/api/episodes/mine",
        body={"episodeId": ep_id},
        headers={"X-CSRF-Token": csrf},
    )
    self.assertEqual(code, 200)
    self.assertEqual(client.json(mine_body)["addedCount"], 1)

    # Disallowed subtitle file extension rejected.
    code, _, _, _ = client.request(
        "POST",
        "/api/episodes/extract-subtitles",
        body={"anime": "Test", "episode": 1, "filename": "../../evil.exe", "text": "こんにちは"},
        headers={"X-CSRF-Token": csrf},
    )
    self.assertEqual(code, 400)

    # Valid .srt subtitle accepted.
    code, _, _, sub_body = client.request(
        "POST",
        "/api/episodes/extract-subtitles",
        body={"anime": "Frieren", "episode": 2, "filename": "ep02.srt", "text": "1\n00:00:01,000 --> 00:00:03,000\n長い旅が始まる。"},
        headers={"X-CSRF-Token": csrf},
    )
    self.assertEqual(code, 201)
    self.assertEqual(client.json(sub_body)["addedCount"], 1)

    # Export backup has attachment header & nosniff.
    code, headers, _, export_bytes = client.request("GET", "/api/backup/export")
    self.assertEqual(code, 200)
    self.assertIn("attachment; filename=", headers["content-disposition"])
    self.assertEqual(headers["x-content-type-options"], "nosniff")
    backup = client.json(export_bytes)
    self.assertEqual(len(backup["episodes"]), 3)

    # Reset restores starter deck, then import brings all 3 episodes back.
    code, _, _, reset_body = client.request(
        "POST", "/api/data/reset", body={}, headers={"X-CSRF-Token": csrf}
    )
    self.assertEqual(code, 200)
    self.assertEqual(len(client.json(reset_body)["episodes"]), 1)

    code, _, _, imp_body = client.request(
        "POST",
        "/api/backup/import",
        body={"filename": "backup.json", "data": backup},
        headers={"X-CSRF-Token": csrf},
    )
    self.assertEqual(code, 200)
    self.assertEqual(len(client.json(imp_body)["episodes"]), 3)

  def test_rate_limiting_and_registration_lockdown(self) -> None:
    app = self._make_app({"allow_registration": False})
    client = _WsgiClient(app)
    _, _, _, me = client.request("GET", "/api/auth/me")
    pre_csrf = client.json(me)["csrfToken"]

    code, _, _, _ = client.request(
        "POST",
        "/api/auth/register",
        body={"username": "lockedout", "password": "LongStrongPassword!2026"},
        headers={"X-CSRF-Token": pre_csrf},
    )
    self.assertEqual(code, 403)

    # Trigger auth rate limit (>10 auth POSTs/min from same IP).
    last_code = 0
    retry_after = None
    for _ in range(11):
      last_code, headers, _, _ = client.request(
          "POST",
          "/api/auth/login",
          body={"username": "nobody", "password": "WrongPassword!2026"},
          headers={"X-CSRF-Token": pre_csrf},
      )
      retry_after = headers.get("retry-after")
    self.assertEqual(last_code, 429)
    self.assertIsNotNone(retry_after)

  def test_session_idle_expiry(self) -> None:
    app = self._make_app({"session_idle_timeout_seconds": 1})
    client = _WsgiClient(app)
    client.register_and_login("sessionuser", "CherryBlossomPass!2026")
    # Manually backdate session last_seen_at in DB to avoid sleeping.
    with app.db.transaction() as cur:
      cur.execute(
          "UPDATE sessions SET last_seen_at = ?",
          (int(time.time()) - 120,),
      )
    code, _, _, _ = client.request("GET", "/api/state")
    self.assertEqual(code, 401)

  def test_password_change_account_delete_and_sqli_resistance(self) -> None:
    app = self._make_app()
    desktop = _WsgiClient(app)
    iphone = _WsgiClient(app)

    csrf = desktop.register_and_login("shinji", "PianoConcertHall!2026")

    # Log in on second device too.
    _, _, _, me = iphone.request("GET", "/api/auth/me", remote_addr="10.0.0.9")
    code, _, _, _ = iphone.request(
        "POST",
        "/api/auth/login",
        body={"username": "shinji", "password": "PianoConcertHall!2026"},
        headers={"X-CSRF-Token": iphone.json(me)["csrfToken"]},
        remote_addr="10.0.0.9",
    )
    self.assertEqual(code, 200)

    # SQL injection attempt on login & episode delete must fail safely.
    code, _, _, _ = iphone.request(
        "POST",
        "/api/episodes/delete",
        body={"episodeId": "' OR '1'='1"},
        headers={"X-CSRF-Token": csrf},
        remote_addr="10.0.0.9",
    )
    self.assertEqual(code, 403)  # Wrong session's CSRF token rejected first.

    code, _, _, _ = desktop.request(
        "POST",
        "/api/episodes/delete",
        body={"episodeId": "' OR '1'='1"},
        headers={"X-CSRF-Token": csrf},
    )
    self.assertEqual(code, 404)

    # Change password invalidates other device session and rotates CSRF.
    code, _, _, cp_body = desktop.request(
        "POST",
        "/api/auth/change-password",
        body={
            "currentPassword": "PianoConcertHall!2026",
            "newPassword": "AutumnLeavesMelody!2027",
        },
        headers={"X-CSRF-Token": csrf},
    )
    self.assertEqual(code, 200)
    new_csrf = desktop.json(cp_body)["csrfToken"]
    self.assertNotEqual(new_csrf, csrf)

    code, _, _, _ = iphone.request("GET", "/api/state", remote_addr="10.0.0.9")
    self.assertEqual(code, 401)

    # Delete account removes user and invalidates active session.
    code, _, _, _ = desktop.request(
        "POST",
        "/api/auth/delete-account",
        body={"password": "AutumnLeavesMelody!2027"},
        headers={"X-CSRF-Token": new_csrf},
    )
    self.assertEqual(code, 200)
    code, _, _, _ = desktop.request("GET", "/api/state")
    self.assertEqual(code, 401)

  def test_frontend_static_security_invariants(self) -> None:
    html = (STATIC_DIR / "index.html").read_text(encoding="utf-8")
    js = (STATIC_DIR / "app.js").read_text(encoding="utf-8")

    # Strict CSP: zero inline scripts, zero inline styles, zero CDN URLs.
    self.assertNotIn("cdn.tailwindcss.com", html)
    self.assertNotIn("fonts.googleapis.com", html)
    self.assertNotIn("<style", html)
    self.assertNotIn(" style=", html)
    self.assertEqual(html.count("<script"), 1)
    self.assertIn('<script src="/static/app.js" defer></script>', html)

    # Zero unsafe DOM sinks or blocking native dialogs in JS.
    for forbidden in (
        "innerHTML",
        "outerHTML",
        "insertAdjacentHTML",
        "document.write",
        "eval(",
        "alert(",
        "confirm(",
        "prompt(",
        "GEMINI_API_KEY",
    ):
      if forbidden == "GEMINI_API_KEY":
        # Only allowed in the informational chip text, never stored/sent as key.
        self.assertNotIn("localStorage.setItem", js.replace("localStorage.setItem(THEME_CACHE_KEY", ""))
      else:
        self.assertNotIn(forbidden, js, f"Forbidden JS pattern found: {forbidden}")

  def test_dotenv_loaded_in_dev_only(self) -> None:
    dotenv = Path(self.tmp_dir.name) / ".env"
    dotenv.write_text('GEMINI_API_KEY="dev-test-key-value"\n', encoding="utf-8")

    dev_cfg = load_config({
        "sqlite_path": self.db_path,
        "secret_key": "test-secret",
        "production": False,
        "dotenv_path": dotenv,
    })
    self.assertEqual(dev_cfg.gemini_api_key, "dev-test-key-value")

    prod_cfg = load_config({
        "sqlite_path": self.db_path,
        "secret_key": "test-secret",
        "production": True,
        "dotenv_path": dotenv,
    })
    self.assertEqual(prod_cfg.gemini_api_key, "")

  def test_live_http_server_smoke_on_loopback(self) -> None:
    class _ThreadedServer(ThreadingMixIn, WSGIServer):
      daemon_threads = True

    class _SilentHandler(WSGIRequestHandler):
      def log_message(self, format: str, *args: object) -> None:
        pass

    app = self._make_app()
    server = make_server(
        "127.0.0.1",
        0,
        app,
        server_class=_ThreadedServer,
        handler_class=_SilentHandler,
    )
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
      base = f"http://127.0.0.1:{port}"
      for path, expected_ct in (
          ("/", "text/html"),
          ("/manifest.webmanifest", "application/manifest+json"),
          ("/sw.js", "application/javascript"),
          ("/static/styles.css", "text/css"),
          ("/static/app.js", "application/javascript"),
          ("/static/icon-180.png", "image/png"),
          ("/healthz", "application/json"),
      ):
        with urllib.request.urlopen(base + path, timeout=5) as resp:
          self.assertEqual(resp.status, 200)
          self.assertIn(expected_ct, resp.headers["Content-Type"])
          self.assertGreater(len(resp.read()), 0)
    finally:
      server.shutdown()
      server.server_close()
      thread.join(timeout=3)


if __name__ == "__main__":
  unittest.main()
