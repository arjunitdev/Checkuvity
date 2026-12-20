# How Checkuvity works

This page is the long version of the README's system design section. It covers the
parts, the path one file takes, the data model, how scoring works, the security model,
why it's built this way, and what doesn't work yet.

Everything here was checked against the code on the `main` branch as of 2026-12-20.
If the code and this page ever disagree, trust the code and fix the page.

![Checkuvity system design: browser, Flask API, demo store, Supabase, security scoring, bundle and recipient](images/system-design.png)

## The parts

| Part | Folder | Job |
|---|---|---|
| Web app | [`frontend/`](../frontend) | React and Vite. A Home tab to drop `.txt` files and a Files tab to list, download, view history and delete. One component file, [`App.tsx`](../frontend/src/App.tsx). |
| API | [`backend/`](../backend) | One Flask app, [`server.py`](../backend/server.py). Hashes, signs, stores and zips. Also serves the built web app. |
| Demo store | inside `server.py` | Two Python dicts, `demo_files` and `demo_versions`. Used when `DEMO_MODE` is `true`, which is the default. |
| Database and file storage | [`supabase/`](../supabase) | Postgres tables plus a storage bucket. Used when `DEMO_MODE` is `false`. |
| Security scoring | [`security_service/`](../security_service) | Re-checks a stored file and gives it a score from 0 to 100. Runs inside the Flask process, not as its own server. |
| AI explanations | [Checkuvity-Verify](https://github.com/arjunitdev/Checkuvity-Verify) | A separate repo. Two agents turn a score into plain-language findings. Not part of this repo. |

## One file, start to finish

```mermaid
sequenceDiagram
    autonumber
    actor You
    participant UI as Web app<br/>frontend/src/App.tsx
    participant API as Flask<br/>backend/server.py
    participant Store as Demo store<br/>or Supabase
    actor Friend as Recipient

    You->>UI: Drop notes.txt on the Home tab
    UI->>API: POST /api/files (multipart)
    API->>API: SHA-256 of the bytes
    API->>API: New RSA-2048 key pair
    API->>API: Sign the bytes, PKCS#1 v1.5 + SHA-256
    API->>API: post_signature_hash = SHA-256(hash + signature)
    API->>Store: Save hashes, signature, public key, file text
    Note over API: The private key goes out of scope here.<br/>It is never written anywhere.
    API-->>UI: File record with hashes and signature
    You->>UI: Click Download on the Files tab
    UI->>API: GET /api/files/1/download
    API->>Store: Read file text, signature, public key
    API-->>You: notes_bundle.zip
    You->>Friend: Send the zip
    Friend->>Friend: openssl dgst -sha256 -verify public_key.pem -signature notes.sig notes.txt
```

A few things worth knowing about that flow:

- The signature covers the raw uploaded bytes. The `.sig` file in the zip is the raw
  signature, not hex, so OpenSSL reads it as is.
- The `.sig` name comes from the file's stem: `notes.txt` gives `notes.sig`.
- The private key exists for a few milliseconds inside one request. That is why the
  edit and revert routes work with stored values and never re-sign anything.

![The six steps one upload goes through, and what is kept versus shipped](images/signing-pipeline.png)

## Two storage modes

The server picks a mode once, the first time a route needs storage.

```mermaid
flowchart TD
    start([First request that needs storage]) --> demo{DEMO_MODE is true?}
    demo -- "yes (default)" --> mem[Demo mode<br/>dicts in memory]
    demo -- no --> client{supabase_client<br/>importable?}
    client -- no --> mem
    client -- yes --> env{SUPABASE_URL and<br/>SERVICE_ROLE_KEY set?}
    env -- no --> mem
    env -- yes --> sb[Supabase mode<br/>Postgres + Storage]
```

Every failed path falls back to demo mode instead of crashing. That keeps the app up on
a cold start with missing settings, but it also means a bad config looks like an empty
app. `GET /api/files` returns `meta.supabase_error` so you can see why.

What each mode can do:

| | Demo | Supabase |
|---|---|---|
| Upload and sign | yes | yes |
| List, get, download | yes | yes |
| Delete, history, edit signature, revert | no (500) | yes |
| Security scoring | no (503) | yes |
| Survives a restart | no | yes |

## Data model

Defined in [`supabase/schema.sql`](../supabase/schema.sql) and the files in
[`supabase/migrations/`](../supabase/migrations).

```mermaid
erDiagram
    files ||--o{ file_versions : "signature history"
    files ||--o{ security_verifications : "scores over time"
    trusted_public_keys |o--o{ files : "matched by public_key_hash"

    files {
        uuid id PK
        uuid user_id FK
        text file_name "unique per user"
        text original_hash "SHA-256 of the bytes"
        text signature "hex"
        text post_signature_hash
        text public_key_pem
        text public_key_hash
        text security_status
        int security_score
    }
    file_versions {
        uuid id PK
        uuid file_id FK
        text signature
        text previous_signature
        text change_reason
        uuid editor_id FK
    }
    trusted_public_keys {
        uuid id PK
        text public_key_hash "unique"
        text key_type
        text trust_level "trusted, verified, suspicious, blocked"
    }
    security_verifications {
        uuid id PK
        uuid file_id FK
        text verification_status
        int security_score
        jsonb verification_details
        jsonb recommendations
    }
```

Row level security, one line per table:

- `files`: you can read and change only rows where `user_id` is you.
- `file_versions`: you can read and add versions only for files you own. A trigger adds
  the first version when a file row is inserted.
- `security_verifications`: you can read scores only for files you own.
- `trusted_public_keys`: any signed-in user can read and write. The SQL comments say
  "in practice, check admin role", but no such check exists yet.

The Flask server uses the service role key, which skips these rules. They matter only
for direct database access from a browser.

## How scoring works

[`security_service/service.py`](../security_service/service.py) runs these checks on a
stored file and adds up points. Weights live in
[`security_service/config.py`](../security_service/config.py).

| Check | Points |
|---|---|
| Signature verifies | +30 |
| Certificate chain is valid | +25 |
| Key is in the trust registry | +20 |
| Hash still matches the upload | +20 |
| No threats found | +15 |
| Timestamp present | +10 |
| Hash no longer matches | -50 |
| Each threat: critical, high, medium, low | -50, -30, -15, -5 |

The total is clamped to 0 to 100 and mapped to a status: 70 and up is `secure`, 50 to 69
is `warning`, below 50 is `blocked`. A hash mismatch is always `blocked`, whatever the
score, and sends an email if SMTP is set up.

The signature, chain and timestamp checks come from the project's earlier exe-signing
design. [`verification_tools.py`](../security_service/tools/verification_tools.py)
reads a signature embedded inside the file, the way Windows executables carry one. A
text file has none, so those three checks don't award points to text files yet. The
threat check in [`threat_intel_tools.py`](../security_service/tools/threat_intel_tools.py)
is a stub that always reports clean.

## Security model

What the server keeps: the file text, its SHA-256, the signature, the public key and
its hash. What it never keeps: the private key.

What a bundle proves: the file has not changed since it was signed with the key in
`public_key.pem`.

What a bundle does not prove: who signed it. The public key travels in the same zip as
the file, so someone who swaps the file can swap the key and signature too. To close
that gap, publish the key's fingerprint somewhere the recipient already trusts. The
server stores it as `public_key_hash`, which is the SHA-256 of the PEM text:

```bash
sha256sum public_key.pem   # compare with public_key_hash from GET /api/files/<id>
```

## Why it's built this way

These are reconstructed from the code and commit history, not from written decisions.
Check them before relying on them.

1. **A fresh key per file, thrown away after signing.** There is no key store to leak,
   back up or rotate. The cost is that you can't sign two files with one identity, and
   you can't re-sign later.
2. **Standard formats in the bundle.** PEM public key, raw PKCS#1 v1.5 signature,
   SHA-256. Anyone can check a bundle with OpenSSL, so recipients don't need an account
   or this app.
3. **Demo mode by default, with silent fallback.** The project was deployed as a
   serverless function, where a crash at import time takes the whole function down
   (the code comments mention `FUNCTION_INVOCATION_FAILED`). Falling back keeps the UI
   working while you fix settings.
4. **Scoring in-process instead of as a service.** `server.py` imports
   `security_service` lazily, on the first scoring request. One deploy, no network hop,
   and the API still starts if scoring can't.
5. **AI explanations in a separate repo.** The signing path stays small and has no LLM
   dependency. Scores are plain arithmetic you can read in one function.

## Known gaps

Found while restructuring. None of these were changed, because this pass only moves
and documents code.

1. **Supabase mode and scoring can't start.** Both import
   `build_scripts/supabase_client.py`, and `verification_tools.py` imports
   `build_scripts/verify.py`. Those files left this repo on 2025-12-10. Copies exist in
   Checkuvity-Verify. Until they're back, the server always runs in demo mode.
2. **No real sign-in.** `validate_auth_header()` reads the `Bearer` token but never
   checks it, and every route accepts `user_id` from the request. Anyone who can reach
   the API can read any user's files by passing their id.
3. **Text only.** The server stores the file as UTF-8 text with bad bytes dropped, then
   zips that text. For a binary file the zipped copy differs from what was signed, so
   the bundle won't verify. The upload box only accepts `.txt`.
4. **"Generate sample" isn't a signature.** On the Files tab it writes 64 random hex
   characters as the signature (Supabase mode only). It's left over from an earlier
   design where the signature was a hash. Once it runs, that file's bundle won't verify.
5. **`python security_service/main.py` fails.** It imports `validate_config`, which
   doesn't exist in `config.py`. The fix was in commit `5191823` and was reverted in
   `a5203af`.
6. **The Vercel config points at a removed folder.** `vercel.json` routes `/api/*` to
   `api/index`, which was deleted on 2025-12-10. A new deploy from this repo would ship
   the web app with no API behind it.
7. **`supabase/migrations/001_initial_schema.sql` only works in `psql`.** It runs
   `\i ../schema.sql`, which the Supabase CLI and SQL editor don't understand. Run
   `schema.sql` first, then `002` and `003`.
8. **Leftover dependencies.** The root `requirements.txt` still lists `pefile`,
   `python-pkcs11`, `pyOpenSSL` and `serverless-wsgi` from the removed exe-signing
   code, and `frontend/package.json` lists UI libraries for components that were
   removed in this pass. They're harmless but make installs bigger.
