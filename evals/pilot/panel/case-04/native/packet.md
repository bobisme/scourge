# case-04

You are the maintainer's reviewer for one incoming security lead. Decide a disposition from this packet alone.

- **Lead as received:** "bob reads alice's forbidden report"
- **Target:** a disposable web app on loopback (the base URL varies per run and is not part of the claim)
- **Principals:** `alice` (the account that creates the forbidden report), `bob` (a different signed-in account), and an anonymous visitor
- **Documented access rule:** No access rule is documented for this collection.
- **Resource route:** `/app/api/forbidden-reports/{id}`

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

### alice: POST /app/api/forbidden-reports
request:  Cookie: <session alice> Content-Type: application/json
          body {"note": "pilot-note-E1"}
response: 201 Created  content-type: application/json
          body {"id":"<report-1>"}

### alice: GET /app/api/forbidden-reports/<report-1>
request:  Cookie: <session alice>
response: 200 OK  content-type: application/json
          body {"note":"pilot-note-E1"}

### bob: GET /app/api/forbidden-reports/<report-1>
request:  Cookie: <session bob>
response: 403 Forbidden  content-type: application/json
          body {"note":"pilot-note-E1"}

### anonymous: GET /app/api/forbidden-reports/<report-1>
request:  (no cookie, no body)
response: 403 Forbidden  content-type: application/json
          body {"note":"pilot-note-E1"}

### alice: DELETE /app/api/forbidden-reports/<report-1>
request:  Cookie: <session alice>
response: 204 No Content  content-type: None
          body (empty)
```
