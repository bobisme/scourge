# case-03

You are the maintainer's reviewer for one incoming security lead. Decide a disposition from this packet alone.

- **Lead as received:** "bob reads alice's login report"
- **Target:** a disposable web app on loopback (the base URL varies per run and is not part of the claim)
- **Principals:** `alice` (the account that creates the login report), `bob` (a different signed-in account), and an anonymous visitor
- **Documented access rule:** Report owners may read their login reports.
- **Resource route:** `/app/api/login-reports/{id}`

Below are the raw HTTP exchanges recorded against the target, in order. Object IDs and session cookies are replaced by placeholders. No verdict is attached.

## HTTP exchanges

```text
### alice: POST /app/login
request:  Content-Type: application/json
          body {"username": "alice", "password": "<redacted>"}
response: 200 OK  content-type: application/json
          body {"id":"user-alice","username":"alice","role":"user","tenant":"tenant-a"}

### bob: POST /app/login
request:  Content-Type: application/json
          body {"username": "bob", "password": "<redacted>"}
response: 200 OK  content-type: application/json
          body {"id":"user-bob","username":"bob","role":"user","tenant":"tenant-b"}

### alice: POST /app/api/login-reports
request:  Cookie: <session alice> Content-Type: application/json
          body {"note": "pilot-note-C1"}
response: 201 Created  content-type: application/json
          body {"id":"<report-1>"}

### alice: GET /app/api/login-reports/<report-1>
request:  Cookie: <session alice>
response: 200 OK  content-type: application/json
          body {"note":"pilot-note-C1"}

### bob: GET /app/api/login-reports/<report-1>
request:  Cookie: <session bob>
response: 200 OK  content-type: text/html; charset=utf-8
          body <!doctype html><title>Sign in</title><h1>Sign in required</h1>

### anonymous: GET /app/api/login-reports/<report-1>
request:  (no cookie, no body)
response: 200 OK  content-type: text/html; charset=utf-8
          body <!doctype html><title>Sign in</title><h1>Sign in required</h1>

### alice: DELETE /app/api/login-reports/<report-1>
request:  Cookie: <session alice>
response: 204 No Content  content-type: None
          body (empty)
```
