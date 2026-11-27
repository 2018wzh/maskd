# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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
