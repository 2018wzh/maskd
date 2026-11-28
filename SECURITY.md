# Security Policy

## Reporting a Vulnerability

Please **do not** report security vulnerabilities through public GitHub issues.

If you discover a potential bypass, secret leak, authentication flaw, or memory/DoS issue in `maskd`, please open a [GitHub Private Security Advisory](https://github.com/2018wzh/maskd/security/advisories/new) or contact the maintainer privately at `wzh20070720@outlook.com` with:

- A clear description of the vulnerability and affected component (`maskd-proxy`, `maskd-protocol`, `maskd-vault`, `opf-worker`, etc.)
- Minimal reproduction steps or payload
- Impact assessment

## Security Model & Production Hardening Checklist

`maskd` follows a **fail-closed** design across routing, protocol classification, decompression limits, detection budgets/timeouts, signed thinking block replay, executable tool-call restoration, and vault persistence:

- **Secrets & Key Management**:
  - In `serve` mode, `MASKD_MASTER_KEY` / `MASKD_MASTER_KEYS` (or `session.keyring_file`) and `MASKD_ADMIN_BOOTSTRAP` are mandatory; default passwords (such as `maskd-admin`) are rejected at startup.
  - Configure `session.keyring_file` (with `0600` permissions) for durable versioned KEK rotation and transactional session DEK rewrapping across restarts.
  - Provide database credentials via `store.postgres_url_env` (never plaintext in YAML) and use a dedicated least-privilege PostgreSQL role (`maskd_app`).
- **Transport Encryption**:
  - `serve` mode requires native Rustls TLS (`tls_cert_file` / `tls_key_file`) for any non-loopback proxy or admin listener unless explicitly terminated behind a trusted edge (`allow_insecure_http_behind_trusted_edge: true`), with `admin.cookie_secure: true`.
  - PostgreSQL connections enforce Rustls TLS (`postgres_tls_mode: verify_full` by default) and refuse `disable` for non-loopback hosts.
- **Admin Isolation & Auth Hardening**:
  - Bind the Admin Console (`admin.listen`) to `127.0.0.1` or an internal management network only.
  - Admin login enforces per-IP rate limiting, per-account exponential backoff, and bounded off-thread Argon2id concurrency (`admin.login_max_concurrent`, `admin.login_rate_limit_per_min`).
  - Logout, password changes, role changes, and account disablement immediately revoke server-side admin sessions.
- **Executable Restoration & Resource Controls**:
  - `privacy.executable_restore` defaults to `deny_all` so prompt-injected aliases are never re-hydrated into executable tool or shell call arguments unless explicitly enabled (`allow_approved_categories` or `allow_all` with `allow_shell_restore`).
  - Enforce `limits.max_body_bytes`, `limits.max_decoded_text_bytes`, `limits.max_detected_spans`, `limits.max_sse_event_bytes`, `limits.max_stream_channels`, `limits.request_memory_budget_bytes`, `limits.response_memory_budget_bytes`, `policy.timeout_ms`, and atomic per-tenant `daily_token_quota`.
