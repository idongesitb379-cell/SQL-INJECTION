# Detecting Data Leaks Using SQL Injection — Demo

This repository provides a small demo web service that demonstrates preventing and detecting SQL injection while storing sensitive user data encrypted with AES-256-GCM.

Features
- AES-256-GCM encryption at rest for sensitive fields (`ssn`, `credit_card`).
- Capability-code mechanism: issue short-lived tokens that map to parameterized SQL templates.
- Double-layer security: (1) encryption at rest and (2) parameterized queries + SQLi detection heuristics.
- Lightweight: uses Python, FastAPI, and SQLite so it can run on small cloud instances.

Quick start

1. Create a Python virtualenv and install deps:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

2. Run the app:

```bash
uvicorn main:app --host 0.0.0.0 --port 8000
```

3. Issue a capability token (in a separate terminal). The `ADMIN_SECRET` defaults to `demo-admin-secret` unless you set the `ADMIN_SECRET` environment variable.

```bash
curl -X POST -H "Content-Type: application/json" -H "X-Admin-Secret: demo-admin-secret" \
  -d '{"template_key":"CAP_WRITE_RECORD","ttl_minutes":120}' \
  http://localhost:8000/admin/issue_capability
```

This returns a JSON object with `token` — use it as the `X-Capability-Code` header when storing or retrieving.

4. Store a record using the `X-Capability-Code` token (or use the named capability `CAP_WRITE_RECORD`):

```bash
curl -X POST http://localhost:8000/api/vault/store \
  -H "Content-Type: application/json" \
  -H "X-Capability-Code: CAP_WRITE_RECORD" \
  -d '{"username":"alice","ssn":"123-45-6789","credit_card":"4111-1111-1111-1111"}'
```

5. Retrieve the record:

```bash
curl -H "X-Capability-Code: CAP_READ_RECORD" http://localhost:8000/api/vault/retrieve/alice
```

Demonstrating detection

Use the `/demo/attempt` endpoint to show detection of SQLi-like payloads without executing anything:

```bash
curl -X POST http://localhost:8000/demo/attempt -H "Content-Type: application/json" -d '{"input":"' OR 1=1 --"}'
```

Access over the internet

- Use a lightweight tunnel such as `ngrok` or `cloudflared` to expose the local port. Example with ngrok:

```bash
# install ngrok, then
ngrok http 8000
```

Recording a short demo video

- Start the server, issue a capability token, show storing and retrieval of a record, then demonstrate `/demo/attempt` with an SQLi payload and show `sqli_attempts.log` capturing the detection. Use your favorite screen recorder.

Security notes

- This is a demo. In production, protect the encryption key with a KMS or secrets manager, use HTTPS, and harden admin endpoints.
