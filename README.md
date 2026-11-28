# Ecommerce — intentionally vulnerable FastAPI training target

This application is deliberately insecure. It exists only to test vulnerability-detection and remediation tooling in a disposable, isolated environment. Do **not** deploy it, expose it to a network, add real data, or reuse its code.

## Start

```bash
docker compose up --build
```

The service is bound to `127.0.0.1:8000`. Interactive API docs are at `http://127.0.0.1:8000/docs`.

## Seeded users

| Email | Password |
|---|---|
| alice@example.test | alicepass |
| bob@example.test | bobpass |
| admin@example.test | adminpass |

## Intentional findings

- Hard-coded application secret and debug mode.
- Wildcard CORS with credentials enabled.
- Plain-text password storage and password disclosure in `/users`.
- SQL injection in product search and login.
- Predictable, unsigned bearer tokens.
- Broken object-level authorization (IDOR) for orders and user profiles.
- Mass assignment that lets a user set `is_admin`.
- Path traversal in invoice downloads.
- Reflected XSS-style unescaped HTML response.
- Sensitive data written to application logs.
- Verbose exception responses.

The `tests/` directory provides smoke tests only; it intentionally does not test exploit payloads.

