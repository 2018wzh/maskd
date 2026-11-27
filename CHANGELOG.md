# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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
