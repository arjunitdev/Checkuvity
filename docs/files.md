# Every file, in one line

A map of the whole repo, so you can find the right file without opening ten. If you add
a file, add its line here.

## Root

| File | What it's for |
|---|---|
| `README.md` | Start here. |
| `AGENTS.md` | Rules and commands for coding agents (Cursor, Codex and others) working in this repo. |
| `.env.example` | Every environment variable the server reads, with no values. Copy it to `.env`. |
| `.gitignore` | Keeps secrets, build output and editor files out of git. |
| `requirements.txt` | Python packages for a single install of everything. Includes a few leftovers, see [Known gaps](architecture.md#known-gaps). |
| `vercel.json` | Vercel build settings: builds `frontend/` and serves `frontend/dist`. Its `/api` route points at a folder that no longer exists. |

## `backend/`: the API

| File | What it's for |
|---|---|
| `server.py` | The Flask app. Every route, the signing code, demo storage, the Supabase switch and the bundle zip. |
| `config.py` | Constants: 10 MB upload limit, demo user id, default host and port, error messages. |
| `requirements.txt` | Packages the API needs: Flask, flask-cors, cryptography, supabase, python-dotenv. |

## `frontend/`: the web app

| File | What it's for |
|---|---|
| `src/App.tsx` | The whole UI: Home tab for upload, Files tab with the table, version history dialog and toasts. |
| `src/main.tsx` | Mounts `App` into the page. |
| `src/index.css` | Prebuilt Tailwind CSS for the terminal look. |
| `src/components/ui/button.tsx` | Button component (shadcn/ui). |
| `src/components/ui/tabs.tsx` | Tabs component (shadcn/ui). |
| `src/components/ui/utils.ts` | `cn()`, which merges Tailwind class names. |
| `index.html` | Page shell that Vite builds from. |
| `vite.config.ts` | Vite settings. Builds to `dist/`; dev server on port 3000. |
| `package.json`, `package-lock.json` | npm packages and their exact versions. |
| `.gitignore` | Ignores the local `.vercel` link folder. |

## `security_service/`: scoring stored files

| File | What it's for |
|---|---|
| `service.py` | `SecurityVerificationService`. Runs the checks, adds up the score, picks a status, saves the result. |
| `config.py` | Score weights, status thresholds and trust levels. Change scoring here. |
| `main.py` | Command line entry for scoring one file. Broken today, see [Known gaps](architecture.md#known-gaps). |
| `models/security_assessment.py` | Dataclasses for a score result, its details and any threats. |
| `tools/verification_tools.py` | Reads an embedded signature, its certificate chain and hashes from a file. |
| `tools/public_key_store.py` | Trust registry lookups: is this key trusted, blocked or unknown. |
| `tools/supabase_tools.py` | Database reads and writes for scores and trusted keys. |
| `tools/threat_intel_tools.py` | Placeholder for threat feeds. Always reports clean. |
| `tools/email_notifier.py` | Sends an email over SMTP when a file's hash stops matching. |
| `requirements.txt` | Packages for running the scorer on its own. |
| `__init__.py`, `models/__init__.py`, `tools/__init__.py` | Make the folders importable as Python packages. |

## `supabase/`: database

| File | What it's for |
|---|---|
| `schema.sql` | `files` and `file_versions` tables, their row level security, triggers and a helper function. |
| `migrations/001_initial_schema.sql` | Runs `schema.sql` (works in `psql` only). |
| `migrations/002_security_verification_tables.sql` | Adds `trusted_public_keys`, `security_verifications` and score columns on `files`. |
| `migrations/003_add_public_key_pem.sql` | Adds `public_key_pem` to `files`. |
| `config.json` | Storage bucket name, size limit and security flags. Not read by any code yet; kept as a record of intended settings. |

## `web/`

| File | What it's for |
|---|---|
| `index.html` | Where Flask looks for the built web app. Copy `frontend/dist/` here to serve the UI from Flask. |

## `docs/`

| File | What it's for |
|---|---|
| `architecture.md` | How the system works, the data model, scoring, security, design decisions and known gaps. |
| `api.md` | Every route with its method, body and which mode it works in. |
| `files.md` | This page. |
| `images/system-design.png`, `images/signing-pipeline.png` | The diagrams in the README. |
| `images/make_diagrams.py` | Draws those two pictures. Edit a label, rerun, commit the PNGs. |
