# AnimeCards — Japanese Vocab PWA

Full-stack, iPhone-ready Japanese anime vocabulary flashcard web application with server-side persistence (SQLite or PostgreSQL), session-cookie authentication, and a server-side Gemini BFF proxy.

## What Changed vs. Single-File HTML

- **Real Database Persistence (SQLite + PostgreSQL):** All episodes, cards, SRS status (`new` / `learning` / `mastered`), daily streaks, review logs, theme preference, and last studied card position persist on the server and sync between iPhone and desktop.
- **Account Authentication & Hardened Security:**
  - `scrypt` password hashing (12+ char passphrases), opaque `HttpOnly` + `SameSite=Lax` (`__Host-` + `Secure` over HTTPS) session cookies with idle & hard expiry.
  - Synchronizer CSRF tokens on every state-changing `POST` request, sliding-window rate limiting, strict CSP (`script-src 'self'`, zero external CDNs), zero `innerHTML`, and per-user row ownership checks.
  - **Server-side Gemini BFF proxy:** `GEMINI_API_KEY` stays in server environment variables and is never stored in browser `localStorage`.
- **iPhone PWA Ready:** Includes `manifest.webmanifest`, native PNG Apple touch icons, offline shell Service Worker (`/sw.js`, never caches `/api/*`), iOS safe-area layout, swipe/3D-flip physics, and `ja-JP` Speech Synthesis.
- **Backwards-Compatible Backup Import:** Export JSON from your previous HTML version and import it under **Stats → Import JSON** to migrate all your existing decks and progress.

---

## Run Locally (Zero Dependencies)

SQLite mode uses only Python 3.11+ standard library:

```bash
cd ~/animecards
export GEMINI_API_KEY="your-gemini-api-key"   # optional; enables AI deck generation
python3 -m animecards
```

Open `http://127.0.0.1:8080` in your browser and create your account.

---

## Deploy for iPhone Access

Pick whichever host fits you best — all provide HTTPS (required for iPhone PWA + `__Host-` secure cookies):

### Option 1: Fly.io (Persistent SQLite Volume — Fastest Personal Setup)

```bash
cd ~/animecards
fly launch --no-deploy --copy-config
fly volumes create animecards_data --size 1 --region sjc
fly secrets set \
  ANIMECARDS_SECRET_KEY="$(python3 -c 'import secrets; print(secrets.token_hex(32))')" \
  GEMINI_API_KEY="your-gemini-api-key"
fly deploy
```

After creating your account on the deployed URL, lock down registration so only you can sign in:

```bash
fly secrets set ALLOW_REGISTRATION=false
```

### Option 2: Render + Neon PostgreSQL (\$0 Permanent Free Tier, Zero CLI)

*(Note: Render's built-in Free Postgres expires after 30 days, so using Neon's permanent free Postgres keeps your decks forever.)*

1. Create a free PostgreSQL database at https://neon.tech and copy its connection string (`postgresql://...`).
2. Push `~/animecards` to a private GitHub repository (never commit `.env`).
3. In Render Dashboard → **New → Blueprint**, select your repository (`render.yaml` configures the Docker web service automatically).
4. Paste your `DATABASE_URL` (from Neon) and `GEMINI_API_KEY` (from Google AI Studio) when prompted, then click **Apply**.
5. After creating your account on the live `https://<app>.onrender.com` URL, set `ALLOW_REGISTRATION=false` in Render's **Environment** tab.

### Option 3: Google Cloud Run (+ External Postgres such as Neon / Supabase / Cloud SQL)

Because Cloud Run containers are stateless, pass a PostgreSQL `DATABASE_URL` (with `?sslmode=require`):

```bash
cd ~/animecards
gcloud run deploy animecards \
  --source . \
  --region us-central1 \
  --allow-unauthenticated \
  --set-env-vars "PRODUCTION=true,SECURE_COOKIES=true,TRUST_PROXY_HEADERS=true,ALLOW_REGISTRATION=true,GEMINI_MODEL=gemini-3-flash-preview" \
  --set-secrets "ANIMECARDS_SECRET_KEY=animecards-secret:latest,GEMINI_API_KEY=gemini-key:latest,DATABASE_URL=animecards-db-url:latest"
```

### Option 4: Private Self-Hosting with Tailscale (No Public Internet Exposure)

Run via Docker Compose on any always-on machine (Mac Mini, Linux server, Raspberry Pi) on your tailnet:

```bash
cp .env.example .env
# Edit .env with ANIMECARDS_SECRET_KEY and GEMINI_API_KEY
docker compose up -d
tailscale serve --bg https / http://127.0.0.1:8080
```

Open your machine's `https://<hostname>.<tailnet>.ts.net` URL on your iPhone with Tailscale enabled.

---

## Install on Your iPhone Home Screen

1. Open your deployed HTTPS URL in **Safari** on your iPhone.
2. Sign in (or create your account).
3. Tap the **Share** button (square with up arrow) → **Add to Home Screen** → **Add**.
4. Launch **AnimeCards** from your Home Screen like a native iOS app.

---

## Run Automated Tests

```bash
cd ~/animecards
python3 -m unittest discover -s tests -v
```
