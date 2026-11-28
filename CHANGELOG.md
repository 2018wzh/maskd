# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.3.0] - 2026-11-28

### Added
- **New API–Style Shared-Prefix Coexisting Routing**: Multiple protocol endpoints (`anthropic_messages`, `openai_chat`, `openai_responses`, `gemini_native`) can now coexist on the same root prefix `/` (or any custom prefix) while dispatching independently to per-protocol upstreams and policies.
- **Material Design 3 (MD3) Admin Console & Visual Policy Editor**:
  - Rebuilt embedded Dioxus 0.7 WASM Admin UI strictly following Material Design 3 (light/dark tonal color system with native `color-scheme` support, SVG telemetry charts, live status strip, and configurable 2s/5s/manual polling).
  - Added a user-friendly Visual Policy & Route Editor with live bidirectional YAML sync, 5 detection engine switches, 17-category per-entity action dropdown matrix, removable allowlist/dictionary chips, New API coexisting routes table, unsaved-change indicator, pre-validation, and atomic hot-publish.
  - Added production hardening across all console tabs: cancelable polling tasks (zero background timer leaks), offline reconnect card, auto-dismissing snackbars, confirmation dialogs for all destructive actions (key deletion, session revocation, policy deletion, config publish, maintenance purge), live `GET /admin/v1/dictionary` synchronization, search/status filtering, and XSS-safe WASM fallback rendering.
- **Cross-Platform Native Desktop App & OS Installers**:
  - Shipped native Dioxus 0.7 Desktop applications and platform installers for Windows (`.msi` / `.exe`), macOS (`.dmg`), and Linux (`.deb` / `.AppImage`).
  - Added safe passwordless local direct access for the native Desktop app connecting to loopback `maskd local` (enforcing `RuntimeMode::Local`, loopback peer/host verification, and rejecting browser headers `Origin` / `Sec-Fetch-*` / `Cookie`), while preserving strict Argon2id + HttpOnly Cookie + Bearer + CSRF auth for Web browsers and `serve` mode.
- **Full Key Deletion (`DELETE /admin/v1/key-selectors/{id}` & CLI)**:
  - Added `delete_key_selector` across SQLite and PostgreSQL with immediate in-memory `selector_cache` eviction, audit logging, UI deletion button, and `maskd admin delete-key --id <UUID>`.
- **Full Cross-Platform Release Support & Bilingual Documentation**:
  - Added native Windows `x86_64`, macOS `aarch64`, Linux `x86_64`, and Linux `aarch64` builds in CI and Release workflows.
  - Added complete bilingual documentation ([README.md](README.md) & [README.zh-CN.md](README.zh-CN.md)).

### Changed
- Streamlined the Key management view and Admin API DTOs by removing internal `key_id` (key version) and `daily_token_quota` columns/fields from the console while preserving underlying KEK rotation and engine quota compatibility.
- Removed demo data seeding endpoints/buttons from production builds so telemetry dashboards operate strictly on live proxy data.

## [0.2.1] - 2026-11-27

### Changed
- Restructured `README.md` with clear onboarding paths (release binaries, Docker/Compose, source builds), client setup guides, configuration reference, CLI/HTTP endpoint tables, and concise performance highlights.
- Extracted detailed multi-environment benchmark tables and methodology into `docs/benchmarks.md`.
- Synchronized workspace and `maskd-admin-ui` crate versions to `0.2.1` to match release tags.

## [0.2.0] - 2026-11-27

### Added
- **Upstream SNI / IP Split (`upstream.resolve`)**: Pin upstream dial IPv4/IPv6 addresses per hostname while preserving HTTP `Host` authority, TLS SNI, and certificate verification across HTTP, SSE, and WebSockets.
- **Trusted Client IP Forwarding (`upstream.forward_client_ip` & `upstream.trusted_proxies`)**: Right-to-left `X-Forwarded-For` resolution through configured proxy CIDRs with `X-Forwarded-For`, `X-Real-IP`, and `Forwarded` emission across HTTP/SSE and OpenAI Responses WebSocket handshakes.
- Synthetic TLS and live public HTTPS benchmark measurements on EC2 `c5.large` and WSL2.

### Changed
- **BREAKING**: Upgraded Rust workspace to Edition 2024 with MSRV `1.100`.
- **BREAKING**: Replaced `trust_forwarded_for` with `upstream.forward_client_ip` and `upstream.trusted_proxies`.

### Fixed
- Resolved Rust 1.100 Clippy lints and Cargo manifest warnings in CI.

## [0.1.0] - 2026-11-27

### Added
- **16-Crate Rust Workspace & Process-Isolated OPF Worker**:
  - `maskd` dual-mode binary (`local` with SQLite WAL group commit and `serve` with PostgreSQL 17 `UNNEST` pipelined commits, key allowlist bypass, persistent `daily_quotas`, native Rustls TLS, and `SIGINT`/`SIGTERM` graceful draining).
  - C++17 `noexcept` `opf-worker` over Unix Domain Sockets + POSIX `/dev/shm` ring buffers wrapping `localai-org/privacy-filter.cpp` (CPU AVX2 & CUDA `sm_61`/`sm_89`), automatic crash respawn, two-tier `moka` cache (`UnitCache` + `f16` `WindowCache`), and algebraic `O(K)` BIOES Viterbi decoding.
- **5-Protocol Wire Support & Coding Agent Compatibility**:
  - OpenAI Chat Completions, OpenAI Responses (HTTP/SSE + WebSocket multiplexing), Anthropic Messages (`count_tokens`, `cache_control`, signed `thinking` dual-replay, `redacted_thinking`, text `document` scanning, telemetry no-op sink), Gemini Native (`:generateContent`, `:streamGenerateContent` SSE & JSON array, `:countTokens`, `thoughtSignature`, `continuationToken`), and authenticated `/v1/{detect,mask,unmask}` utility endpoints.
  - Structural JSON boolean scanner (`scan_json_document`), scan-all-strings byte-span splicing, `RuleCache` + `spawn_blocking` non-blocking sync rule execution, and home-prefix filesystem masking preserving relative workspace paths.
  - Verified live end-to-end against **Claude Code 2.1.332** and **Codex CLI 0.164.0**.
- **Admin Console, Telemetry & Packaging**:
  - Embedded Dioxus 0.7 Material Design 3 Admin Console (`maskd-admin-ui` + `maskd-admin-api`) with Argon2id + HttpOnly Cookie + CSRF/Origin auth and Prometheus `/metrics`.
  - Docker CPU (`deploy/Dockerfile.cpu`), Docker CUDA (`deploy/Dockerfile.cuda`), Compose (`deploy/docker-compose.yml`, `configs/serve.docker.yaml`), and GitHub Actions CI & Release workflows.
