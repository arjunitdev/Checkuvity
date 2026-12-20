<h1 align="center">Checkuvity</h1>

<p align="center">
  Upload a file, get back a zip that lets anyone prove it hasn't been changed.<br/>
  Checking it takes one OpenSSL command and no account.
</p>

<p align="center">
  <a href="docs/architecture.md">How it works</a>
  &nbsp;·&nbsp;
  <a href="docs/api.md">API</a>
  &nbsp;·&nbsp;
  <a href="https://github.com/arjunitdev/Checkuvity-Verify">Checkuvity-Verify</a>
</p>

<p align="center">
  <img src="docs/images/system-design.png" alt="System design: the browser sends files to a Flask API, which hashes and signs each one with a fresh RSA key, stores the result in memory or Supabase, and returns a zip with the file, its signature and the public key. A recipient checks the zip with OpenSSL." width="900"/>
</p>

<h3 align="center">Demo video</h3>

<p align="center">
  <a href="https://www.youtube.com/watch?v=t_fUJcdVEUk">
    <img src="https://img.youtube.com/vi/t_fUJcdVEUk/hqdefault.jpg" alt="Checkuvity demo video on YouTube. Click to play." width="640"/>
  </a>
  <br/>
  <a href="https://www.youtube.com/watch?v=t_fUJcdVEUk"><b>&#9654; Watch the demo on YouTube</b></a>
</p>

## Contents

- [What it does](#what-it-does)
- [How it works](#how-it-works)
- [One file, start to finish](#one-file-start-to-finish)
- [Security model](#security-model)
- [What it can't do yet](#what-it-cant-do-yet)
- [Tech stack](#tech-stack)
- [Repo layout](#repo-layout)
- [Run it locally](#run-it-locally)
- [Supabase mode](#supabase-mode)

## What it does

Say you're sending `notes.txt` to a friend and they want to know it's exactly what you sent.

1. **You drop the file** on the Home tab. You can drop several at once.
2. **Checkuvity signs it.** The server hashes the bytes with SHA-256, makes a new
   RSA-2048 key pair just for this file, signs the file and then throws the private key away.
3. **You download a bundle** from the Files tab: `notes.txt`, `notes.sig` and `public_key.pem`.
4. **Your friend checks it** with a tool they already have:

   ```bash
   openssl dgst -sha256 -verify public_key.pem -signature notes.sig notes.txt
   # Verified OK
   ```

   Change one character in `notes.txt` and the same command says `Verification failure`.

<p align="center">
  <img width="579" height="718" alt="image" src="https://github.com/user-attachments/assets/9b24fd54-2487-46f7-9a05-c8b29702190a" />
</p>

This repo is the signing side. The companion repo,
[Checkuvity-Verify](https://github.com/arjunitdev/Checkuvity-Verify), scores a file's
trust and has two AI agents explain the score in plain language. The
[demo video](https://www.youtube.com/watch?v=t_fUJcdVEUk) shows both.

## How it works

The whole system is one Flask process with a React front end. Storage is either memory
or Supabase, picked on the first request that needs it.

- **Web app**, [`frontend/`](frontend): React and Vite in a terminal style. One component
  file, [`App.tsx`](frontend/src/App.tsx), holds both tabs.
- **API**, [`backend/server.py`](backend/server.py): every route, the signing code and the
  zip builder. It also serves the built web app, so the UI and API share one origin.
- **Demo store**: two Python dicts inside `server.py`. This is the default
  (`DEMO_MODE=true`), so the app runs with nothing else set up. Restarting clears it.
- **Supabase**, [`supabase/`](supabase): Postgres tables for files, signature history,
  trusted keys and scores, plus a storage bucket for file bodies.
- **Security scoring**, [`security_service/`](security_service): re-checks a stored file
  and scores it from 0 to 100. It runs inside the Flask process and loads on first use.

The full walkthrough, with the data model, scoring rules and design decisions, is in
[docs/architecture.md](docs/architecture.md).

## One file, start to finish

```mermaid
sequenceDiagram
    autonumber
    actor You
    participant UI as Web app
    participant API as Flask API
    participant Store as Demo store or Supabase
    actor Friend as Recipient

    You->>UI: Drop notes.txt
    UI->>API: POST /api/files
    API->>API: SHA-256, new RSA-2048 key, sign
    API->>Store: Save hashes, signature, public key
    Note over API: Private key is dropped here
    You->>UI: Download
    UI->>API: GET /api/files/1/download
    API-->>You: notes_bundle.zip
    You->>Friend: Send the zip
    Friend->>Friend: openssl dgst -verify
```

<p align="center">
  <img src="docs/images/signing-pipeline.png" alt="Six steps for one upload: read bytes, SHA-256 hash, new RSA key pair, sign, seal with a second hash, forget the private key. The server keeps the hashes, signature and public key; the zip ships the file, the signature and the public key." width="900"/>
</p>

Why each step is there:

- **A new key for every file.** There's no long-lived key to steal, back up or rotate.
  The trade-off is that nothing can sign that file again later, so a changed file is
  uploaded as a new one.
- **Standard formats only.** PEM key, raw PKCS#1 v1.5 signature, SHA-256. Your friend
  doesn't need Checkuvity, an account or a library, just OpenSSL.
- **A second hash over the first hash plus the signature.** The server stores it as
  `post_signature_hash`, so it can tell later if either value was edited in the database.

## Security model

The server keeps the file text, its hash, the signature and the public key. It never
keeps the private key.

A bundle proves the file hasn't changed since it was signed with the key in the same
zip. It doesn't prove who signed it: someone who swaps the file could swap the key and
signature too. To close that gap, share the key's fingerprint through a channel your
friend already trusts, and have them compare:

```bash
sha256sum public_key.pem   # should match public_key_hash from the API
```

## What it can't do yet

Knowing the limits up front saves you a debugging session. Details for each are in
[Known gaps](docs/architecture.md#known-gaps).

- **Supabase mode and scoring don't start.** They import `build_scripts/supabase_client.py`,
  which left this repo in December 2025, so the server always runs in demo mode.
- **Requests aren't authenticated.** The API trusts the `user_id` the client sends.
  Don't put real users on it until token checks are in.
- **Text files only.** Binary files lose bytes when stored, so their bundles won't verify.
- **Demo mode can't edit.** Delete, history, edit and revert need Supabase.

## Tech stack

| Piece | Why it's here |
|---|---|
| Python 3 and Flask | Small API you can read in one file. Runs locally or as a serverless function. |
| `cryptography` | RSA key generation and PKCS#1 v1.5 signing from a widely audited library. |
| React 18, Vite 6, Tailwind | A single-page UI that builds to static files Flask can serve. |
| Supabase | Postgres with row level security and file storage in one service. |
| Vercel | Hosts the built web app. |

## Repo layout

```
checkuvity/
├── backend/             Flask API: routes, signing, demo store, bundle zip
│   ├── server.py
│   └── config.py        upload limit, demo user id, error messages
├── frontend/            React web app (Vite)
│   └── src/App.tsx      the whole UI: upload tab, files table, history dialog
├── security_service/    0-100 scoring of stored files
│   ├── service.py       runs the checks and adds up the score
│   ├── config.py        score weights and thresholds
│   └── tools/           signature checks, trust registry, email alerts
├── supabase/            schema.sql and numbered migrations
├── web/                 where Flask serves the built web app from
├── docs/                architecture, API, a line on every file, diagrams
├── AGENTS.md            rules for coding agents
└── .env.example         every setting the server reads
```

`backend/` used to be called `demo_server/`. It's the only API server and it runs in
both modes, so the old name sent people looking for a "real" server that doesn't exist.
[docs/files.md](docs/files.md) has one line on every file.

## Run it locally

You need Python 3.10 or newer, Node 20 or newer, and OpenSSL to check bundles.

```bash
git clone https://github.com/arjunitdev/Checkuvity.git
cd Checkuvity

# 1. Build the web app into web/, where Flask serves it
npm --prefix frontend ci
npm --prefix frontend run build
cp -r frontend/dist/* web/

# 2. Start the API in demo mode
python -m venv .venv && source .venv/bin/activate
pip install -r backend/requirements.txt
python backend/server.py
```

Open http://localhost:5000, drop a `.txt` file, then download its bundle from the Files
tab. On Windows, activate the venv with `.venv\Scripts\Activate.ps1`.

The web app calls `/api` on the same origin it was loaded from, so serve it through
Flask as above. The Vite dev server (`npm run dev`, port 3000) has no proxy to the API.

To use the API without the web app, see the curl examples in [docs/api.md](docs/api.md).

## Supabase mode

This needs `build_scripts/supabase_client.py` back in the repo first (see
[What it can't do yet](#what-it-cant-do-yet)). Then:

1. Create a Supabase project.
2. In the SQL editor, run `supabase/schema.sql`, then
   `supabase/migrations/002_security_verification_tables.sql` and `003_add_public_key_pem.sql`.
   Migration `001` only wraps `schema.sql` for `psql`.
3. Copy `.env.example` to `.env` and set `DEMO_MODE=false`, `SUPABASE_URL` and
   `SUPABASE_SERVICE_ROLE_KEY`. Keep the service role key on the server only.
4. Restart the API. `GET /health` should say `"supabase": "connected"`.

## License

MIT.
