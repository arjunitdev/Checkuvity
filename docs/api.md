# API reference

Every route lives in [`backend/server.py`](../backend/server.py). The server reads the
user from `user_id` in the query string, the JSON body or the form. It does not check
a token yet (see [Known gaps](architecture.md#known-gaps)). The web app always sends the
demo user, `00000000-0000-0000-0000-000000000000`. Upload, list and get fall back to
that user when `user_id` is missing; download does not, so pass it there.

The last column says which storage mode the route works in today.

## Files

| Method | Path | What it does | Works in |
|---|---|---|---|
| `POST` | `/api/files` | Upload one or more files as `files` (multipart). Each gets a new key pair and a signature. | Demo, Supabase |
| `GET` | `/api/files` | List your files with their hashes and signatures. | Demo, Supabase |
| `GET` | `/api/files/<id>` | One file's record. | Demo, Supabase |
| `GET` | `/api/files/<id>/download` | A zip with the file, `<name>.sig` and `public_key.pem`. | Demo, Supabase |
| `DELETE` | `/api/files/<id>` | Delete the file and its history. | Supabase |
| `GET` | `/api/files/<id>/versions` | Every signature the file has had. | Supabase |
| `PUT` | `/api/files/<id>/signature` | Replace the stored signature. Body: `signature` (64 hex characters), optional `change_reason`. | Supabase |
| `POST` | `/api/files/<id>/revert` | Go back to an earlier version. Body: `version_id`. | Supabase |

## Security scoring

These need [`security_service/`](../security_service) to start, which needs Supabase.
When it can't start they answer `503`.

| Method | Path | What it does |
|---|---|---|
| `GET` | `/api/verify-security/<id>` | Score a stored file now and save the result. |
| `GET` | `/api/security-status/<id>` | The last saved score for a file. |
| `GET` | `/api/trusted-keys` | List keys in the trust registry. Optional `?trust_level=`. |
| `POST` | `/api/trusted-keys` | Add a key. Body needs `public_key_hash` and `key_type`; also takes `key_size`, `owner_name`, `organization`, `trust_level`, `notes`, `added_by`. |
| `DELETE` | `/api/trusted-keys/<key_hash>` | Remove a key. |

## Other

| Method | Path | What it does |
|---|---|---|
| `GET` | `/health` | `{"status": "healthy", "supabase": "connected" or "disconnected"}` |
| `GET` | `/` | The built web app from `web/index.html`, or a JSON list of routes if it isn't there. |
| `GET` | `/assets/<file>` | Static files for the web app, from `web/assets/`. |

## Try it with curl

```bash
# Sign a file
curl -s -X POST http://localhost:5000/api/files -F "files=@notes.txt"

# Download the bundle for file 1 and check it
DEMO=00000000-0000-0000-0000-000000000000
curl -s -o bundle.zip "http://localhost:5000/api/files/1/download?user_id=$DEMO"
unzip -o bundle.zip
openssl dgst -sha256 -verify public_key.pem -signature notes.sig notes.txt
# Verified OK
```

In demo mode file ids count up from `1`. In Supabase mode they are UUIDs.
