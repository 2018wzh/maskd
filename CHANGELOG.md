# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.5.3] - 2026-11-29

### Fixed
- **`scripts/build-opf-worker.ps1` was corrupt**: a string replacement in the previous change swallowed the end of the MSVC patch line and duplicated the tail of the file, so PowerShell refused to parse it. Rebuilt and re-checked with the PowerShell parser.

## [0.5.2] - 2026-11-29

### Fixed
- **Worker build on a Windows CI runner**: the MSVC fix step matched the flag line with a line-ending anchor that never fires on a CRLF checkout, and the clone now asks for LF (`-c core.autocrlf=false`). Both were invisible locally because this checkout was cloned with LF.

## [0.5.1] - 2026-11-29

### Fixed
- **Worker build scripts on CI**: `scripts/build-opf-worker.ps1` now finds the GGML runtime wherever CMake placed it (a FetchContent build and a pre-cloned checkout differ), and `scripts/build-opf-worker.sh` accepts `OPF_ARCH` so a macOS runner can cross-build the worker for Intel. Needed to ship the worker from another repository's release pipeline.

## [0.5.0] - 2026-11-29

### Added
- **Token-Sized Neural Scan Budget**: The in-process engine now skips the neural detector by *token count* instead of bytes (`EngineConfig::opf_max_scan_tokens`, addon `opfMaxScanTokens`, default 131,072). `AsyncDetectorBackend` gained `count_tokens`, implemented by `OpfDetector` with the model tokenizer (encode only, no inference); `DetectionPipeline::token_count` aggregates it, and backends that cannot count fall back to a four-bytes-per-token estimate. Same number now means the same work on prose, code, and logs; requests above the budget stay rules-only and are counted as skipped.
- **Neural Detector on Windows (Named Shared Memory + Named Pipe)**: Ported the isolated `opf-worker` transport so the neural detector runs natively on Windows instead of being refused. Both sides now share one protocol (32-byte control frames plus a zero-copy window slot) behind a platform layer: `worker/opf-worker/src/platform.hpp` (POSIX socket/shm vs Win32 named pipe/shm) and `crates/maskd-detect-opf/src/shm_client.rs` (`unix_impl` vs `windows_impl`). The worker builds with MSVC after two one-line fixes to `privacy-filter.cpp`, applied by `scripts/build-opf-worker.ps1` and recorded in `worker/opf-worker/patches/msvc-cmake.patch`; `scripts/build-opf-worker.sh` installs the Linux/macOS worker. `opfStatus()` now reports `unsupported_platform` only for targets with neither transport.
- **In-Process Engine and Node-API Addon**: Added `maskd-engine`, a library facade over the existing detection, vault, protocol-splicing, and SSE-restoration crates, plus `maskd-napi`, a `panic = "unwind"` Node-API addon built as its own workspace. Hosts that produce provider traffic themselves — Electron coding harnesses, SDK bridges — can now mask requests and restore responses without a listener, child process, or admin console. See `docs/napi-integration.md`.
- **Neural Detector (OPF) in the In-Process Engine**: `MaskEngine` can drive the same isolated `opf-worker` as the proxy (`inference` config on `EngineConfig`, `opfStatus()` / `refreshOpfHealth()` / `configureInference()` on the addon). Opening never fails because the detector is unavailable: a missing model, missing worker, or non-Unix platform leaves detection rules-only and reports the reason, and the policy-level `enable_opf` gate follows whether a detector actually loaded so requests never fail with `maskd_detect_unavailable`. Counters now cover neural tokens, forwarded tokens, window-cache hits, errors, and worker respawns.
- **OPF Wiring Tests Without the Model**: `tests/opf_backend.rs` injects a mock `AsyncDetectorBackend` to prove neural spans merge into masking and that counters move on any platform, plus an `#[ignore]`d end-to-end test that runs the real worker when `MASKD_OPF_WORKER` and `MASKD_OPF_MODEL_DIR` are set.

## [0.4.0] - 2026-11-28

### Security
- **Executable Tool & Shell Restoration Isolation (BREAKING DEFAULT)**: Added `privacy.executable_restore` (defaulting to `deny_all`), `executable_restore_categories`, `allow_shell_restore`, and `max_executable_uses_per_alias` so observed aliases are no longer re-hydrated into upstream-authored executable tool or shell call arguments unless explicitly authorized.
- **Fail-Closed Signed Thinking Replay & Anthropic `/data` Scope**: Tightened Anthropic `/data` exclusion strictly to `redacted_thinking` blocks so `tool_use.input.data` is always scanned; canonicalized all fields of signed thinking blocks (`thinking` / `thoughtSignature`) and failed closed (`422 RewriteConflict`) on unrecognized, unlocated, or tampered signed blocks.
- **Strict Transport & Bootstrap Enforcement in `serve` Mode (BREAKING DEFAULT)**: Refused non-loopback `serve` proxy/admin binds without native Rustls TLS (`tls_cert_file` / `tls_key_file`) or explicit `allow_insecure_http_behind_trusted_edge: true`; removed all default `"maskd-admin"` and `"maskd-change-me"` credential fallbacks and enforced high-entropy bootstrap passwords (`>=16` chars).
- **PostgreSQL Rustls TLS & Least-Privilege Compose Deployment**: Implemented native Rustls TLS for PostgreSQL (`postgres_tls_mode: verify_full` default, refusing `disable` on non-loopback hosts), added `postgres_url_env`, isolated Compose PostgreSQL on an `internal: true` network with SSL and a least-privilege `maskd_app` role (`deploy/postgres-init.sh`).
- **Durable Versioned KEK Keyring & Transactional DEK Rewrapping**: Persisted rotated KEKs atomically (`session.keyring_file`, `0600` on Unix) with reload verification before activation and transactionally rewrapped all active session DEKs in SQLite/PostgreSQL.
- **Admin Auth, Session Revocation & Config Redaction**: Added bounded per-IP login rate limiting, per-account exponential backoff, off-thread `spawn_blocking` Argon2id concurrency control, and login Prometheus metrics; enforced server-side session revocation on logout, password change, role change, and account disablement; restricted `GET /admin/v1/config/revisions` to `admin` and redacted embedded URL credentials before persistence and display.
- **Protocol, Auth, Passthrough & Utility API Hardening**:
  - Enforced strict `#[serde(deny_unknown_fields)]` schemas and canonical serialization for WebSocket control frames (`ping`, `pong`, `response.cancel`).
  - Restricted `passthrough_paths` strictly to bodyless `GET`/`HEAD` requests with `/` segment boundaries.
  - Added RFC 7235 case-insensitive `Bearer` parsing, strict percent-decoded deduplicated `?key=` handling, and canonical upstream credential forwarding.
  - Enforced verified signed headers or enabled Key Selectors on `/v1/{detect,mask,unmask}` in `serve` mode regardless of `privacy.selection`, and rejected request-body overrides of authenticated policies or signed session bindings (`403`).
- **Detection, Cache, Memory Budget & Quota Hardening**:
  - Enforced `max_decoded_text_bytes`, `max_detected_spans`, and request `MemoryPermit` accounting across all deterministic detectors and pipelines; preserved full overlapping span unions in `SpanMerger`; prevented allowlists from ever discarding `Secret` or critical PII categories; isolated OPF `window_cache` and `rule_cache` by tenant `isolation_domain`.
  - Enforced `resp_budget`, bounded SSE/JSON-array parsers (`max_sse_event_bytes`, `max_stream_channels`), and response-wide restored byte limits; persisted streaming lineage/continuation/signed-block state before emitting client-visible frames; protected upstream object IDs against cross-session collisions; rejected duplicate active WS `stream_id`s with exact permit cleanup; enforced session idle/absolute expiry on commits and every WS turn; replaced daily token quotas with atomic transactional reserve/reconcile across HTTP, WS, and utility endpoints.
- **CI & Release Supply-Chain Hardening**: Scoped workflow permissions to `contents: read` (write only on `publish-release`), disabled checkout credential persistence (`persist-credentials: false`), pinned third-party GitHub Actions to full 40-character commit SHAs, switched `wasm-bindgen-cli` / `dioxus-cli` installs to locked crates.io builds, and added optional SHA-256 verification in `scripts/build-ui.sh`.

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
