# Security Policy

## Reporting a Vulnerability

Please **do not** report security vulnerabilities through public GitHub issues.

If you discover a potential bypass, secret leak, authentication flaw, or memory/DoS issue in `maskd`, please open a [GitHub Private Security Advisory](https://github.com/2018wzh/maskd/security/advisories/new) or contact the maintainer privately at `wzh20070720@outlook.com` with:

- A clear description of the vulnerability and affected component (`maskd-proxy`, `maskd-protocol`, `maskd-vault`, `opf-worker`, etc.)
- Minimal reproduction steps or payload
- Impact assessment

## Security Model & Production Hardening Checklist

`maskd` follows a **fail-closed** design across routing, protocol classification, decompression limits, detection timeouts, and vault persistence:

- **Secrets & Key Management**: In `serve` mode, `MASKD_MASTER_KEY` (or the configured `master_key_env`) and `MASKD_ADMIN_BOOTSTRAP` must always be set to high-entropy secrets. Never ship default credentials in production.
- **Transport Encryption**: Enable native Rustls TLS (`tls_cert_file` / `tls_key_file`) and `admin.cookie_secure: true` (or terminate HTTPS in front of `maskd`).
- **Admin Isolation**: Bind the Admin Console (`admin.listen`) to `127.0.0.1` or an internal management network only.
- **Resource & DoS Protections**: Enforce `limits.max_body_bytes`, `limits.max_decoded_text_bytes`, `limits.max_json_depth`, `limits.max_json_nodes`, `policy.timeout_ms`, and per-tenant `daily_token_quota`.
