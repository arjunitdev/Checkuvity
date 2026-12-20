# Working in this repo

Checkuvity signs files. Flask API in `backend/`, React app in `frontend/`, optional
Supabase storage in `supabase/`, scoring in `security_service/`. Read
`docs/architecture.md` before changing how signing, storage or scoring works.

## Commands

```bash
# API, demo mode (no database)
pip install -r backend/requirements.txt
DEMO_MODE=true python backend/server.py          # http://localhost:5000

# Web app, built and served by Flask
npm --prefix frontend ci
npm --prefix frontend run build
cp -r frontend/dist/* web/

# Quick syntax check of every Python file
git ls-files '*.py' | xargs python -m py_compile
```

There is no test suite yet. If you add one, put it in `tests/` and add its command here.

## Rules

1. Never rename or edit a file in `supabase/migrations/`. Add a new numbered file instead.
2. Never log, store or return a private key. Keys are made per upload and dropped.
3. Keep the bundle format: original file, `<stem>.sig` as raw bytes, `public_key.pem`.
   Recipients check bundles with plain OpenSSL, so any change breaks them.
4. Read env vars in one place per service (`backend/server.py`, `security_service/config.py`)
   and list every new one in `.env.example`.
5. Don't deploy, change Vercel or Supabase settings, or touch secrets without asking.
6. When you add, move or delete a file, update its line in `docs/files.md`.

## Gotchas

- `server.py` adds folders to `sys.path` at import time. Imports like
  `from supabase_client import ...` resolve through that, not through packages.
- `build_scripts/supabase_client.py` is missing, so the server always falls back to
  demo mode. A copy lives in the Checkuvity-Verify repo.
- The Vite dev server has no proxy to Flask. The web app calls `/api` on its own
  origin, so serve it from Flask (build, then copy to `web/`).
- `get_user_id()` trusts the `user_id` the client sends. Don't build anything that
  assumes requests are authenticated.
