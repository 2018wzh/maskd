# maskd — High-Performance Transparent LLM Privacy Proxy

[![CI](https://github.com/2018wzh/maskd/actions/workflows/ci.yml/badge.svg)](https://github.com/2018wzh/maskd/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/2018wzh/maskd)](https://github.com/2018wzh/maskd/releases)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-1.82%2B-orange.svg)](https://www.rust-lang.org)

`maskd` is a single-binary, high-performance transparent privacy reverse proxy for LLM applications and AI coding agents. It detects and reversibly masks PII, secrets, credentials, and sensitive filesystem paths before payloads leave your perimeter, and seamlessly restores original values across streaming SSE, JSON array streams, WebSocket frames, and escaped JSON tool arguments.

## Key Capabilities

- **5-Protocol Wire Fidelity**:
  - **Anthropic Messages** (`/v1/messages`, `/v1/messages/count_tokens`, `thinking` signature dual-replay, `redacted_thinking`, `cache_control`, text `document` scanning, `/api/event_logging/batch` local telemetry sink)
  - **OpenAI Chat Completions** (`/v1/chat/completions`, `reasoning` / `reasoning_content` / `refusal`, `tool_calls`)
  - **OpenAI Responses** (HTTP/SSE + WebSocket multiplexing with `response.created` lineage, `previous_response_id`, `custom_tool_call` / `apply_patch`, `local_shell_call`)
  - **Gemini Native** (`:generateContent`, `:streamGenerateContent?alt=sse`, streaming JSON array responses, `:countTokens`, `thoughtSignature` dual-replay, `continuationToken` lineage)
  - **Standalone Privacy Utility APIs**: Authenticated & quota-gated `/v1/detect`, `/v1/mask`, `/v1/unmask`
- **Hybrid Deterministic + Process-Isolated ML Detection**:
  - **Sync Rules (`spawn_blocking` + `RuleCache`)**: Chinese PII (`maskd-detect-cn`), global PII & home-prefix filesystem masking (`maskd-detect-common`), Aho-Corasick + DFA + Shannon entropy secret scanner (`maskd-detect-secrets`), and hot-reloadable `daachorse` enterprise dictionaries (`maskd-detect-dict`).
  - **Process-Isolated OPF (`opf-worker`)**: Wraps `localai-org/privacy-filter.cpp` in a `noexcept` C++17 worker over Unix Domain Sockets (32-byte control frames) + POSIX `/dev/shm` `ShmWindowSlot` ring buffers with automatic crash respawn, two-tier `moka` cache (`UnitCache` + `f16` `WindowCache`), and algebraic `O(K)` Viterbi decoding (`83.78 ms` for 1M tokens).
- **Reversible Vault & Fail-Closed Security**:
  - AES-256-GCM envelope encryption with HKDF domain separation, literal-escape anti-injection, per-entity actions (`pseudonymize`, `redact`, `hash`, `block`, `allow`), SQLite WAL Group Commit & PostgreSQL 17 `UNNEST` storage, restart-persistent `daily_quotas`, and native Rustls TLS.
  - Scan-all-strings default coverage with explicit structural exclusions, bounded request decompression (`zstd`, `br`, `gzip`, `deflate`) with zip-bomb `413` guard, and RFC 9110 header sanitization.
- **Embedded Material Design 3 Admin Console & Metrics**:
  - Dioxus 0.7 WASM UI embedded via `rust-embed`, Argon2id + HttpOnly Cookie + CSRF/Origin auth, request diagnostics, key management, maintenance APIs, and unified Prometheus `/metrics`.

## Architecture

```mermaid
flowchart LR
  Client["Coding Agent / SDK Client"] -->|"HTTP/2, TLS, Zstd/Br/Gzip, WS"| Proxy["maskd-proxy (Axum + Fail-Closed Router)"]
  Proxy -->|"key_allowlist / guarded passthrough"| Bypass["Zero-Copy Passthrough"]
  Proxy --> Resolver["Session, Persistent Quota & Route Resolver"]
  Resolver --> Pipeline["DetectionPipeline (spawn_blocking Rules + RuleCache || OPF)"]
  Pipeline --> Rules["CN / Common / Secrets / Dict"]
  Pipeline --> OPF["maskd-detect-opf (/dev/shm + moka + Viterbi)"]
  OPF <-->|"UDS + POSIX SHM"| Worker["opf-worker (C++17 CPU AVX2 / CUDA)"]
  Pipeline --> Vault["maskd-vault (AES-256-GCM + EntityAction)"]
  Vault --> Store["maskd-store (SQLite WAL / PostgreSQL 17)"]
  Vault --> Splicer["maskd-protocol Scan-All-Strings Splicer"]
  Splicer --> Upstream["Anthropic / OpenAI / Gemini / New API"]
  Upstream --> Restorer["memchr StreamRestorer (SSE, JSON Array, WS)"]
  Restorer --> Client
  Admin["Admin Browser"] <--> AdminAPI["maskd-admin-api + Embedded WASM UI + /metrics"]
```

## Coding Agent Compatibility Matrix

| Agent / Client | Transport / Protocol | Live Verified | Config Route |
|---|---|---|---|
| **Claude Code** (`2.1.332` verified) | Anthropic `/v1/messages` SSE, `Read` tool, `thinking` signature replay, telemetry sink | Yes (Rules-Only & OPF `Q8_0`, 0 leaks) | `ANTHROPIC_BASE_URL=http://127.0.0.1:8787/anthropic` |
| **Codex CLI** (`0.164.0` verified) | OpenAI Responses WebSocket & HTTP SSE, `zstd`, `apply_patch`, `exec_command` | Yes (WS & HTTP, 0 leaks) | `base_url = "http://127.0.0.1:8787/openai/v1"`, `wire_api = "responses"` |
| **Gemini Clients / SDKs** | Gemini Native `:generateContent`, `:streamGenerateContent` (SSE & JSON array), `:countTokens` | Integration tested (0 leaks) | `GEMINI_API_BASE_URL=http://127.0.0.1:8787/gemini` |
| **OpenCode / Aider / Cline / Roo Code** | OpenAI Chat / Anthropic SSE (`reasoning`, `refusal`, `tool_calls`) | Integration tested (0 leaks) | `OPENAI_BASE_URL=http://127.0.0.1:8787/openai/v1` |
| **Cursor IDE** | HTTPS cloud gateway routing (`api2.cursor.sh`) | Requires HTTPS `serve` endpoint | Deploy `maskd serve` with TLS (`tls_cert_file` / `tls_key_file`) |

## Workspace Layout

```text
maskd/
├── Cargo.toml                     # 15-crate Rust workspace (+ excluded wasm32 admin UI)
├── crates/
│   ├── maskd-core/                # Config, errors, MemoryBudgetSemaphore, EntityAction
│   ├── maskd-crypto/              # AES-256-GCM envelope encryption, HKDF, Argon2id
│   ├── maskd-store/               # SQLite WAL Group Commit & PostgreSQL UNNEST ACID store
│   ├── maskd-vault/               # Alias convergence, literal escape, StreamRestorer
│   ├── maskd-detect-core/         # NormalizedView, SpanMerger, AsyncDetectorBackend
│   ├── maskd-detect-cn/           # Chinese PII & financial/entity identifiers
│   ├── maskd-detect-common/       # Global PII & home-prefix path masking
│   ├── maskd-detect-secrets/      # Aho-Corasick + DFA + entropy secret scanner
│   ├── maskd-detect-dict/         # daachorse + ArcSwap hot-reload enterprise dictionary
│   ├── maskd-detect-opf/          # tokenizer, window stitcher, RuleCache, SHM IPC, Viterbi
│   ├── maskd-protocol/            # Byte-span splicer, SSE, OpenAI Chat/Responses/WS, Anthropic, Gemini
│   ├── maskd-proxy/               # Axum reverse proxy, fail-closed router, compression, metrics
│   ├── maskd-admin-types/         # Shared API DTOs (native + wasm32)
│   ├── maskd-admin-ui/            # Dioxus 0.7 MD3 WASM SPA (built via scripts/build-ui.sh)
│   ├── maskd-admin-api/           # Admin REST API, Prometheus /metrics, rust-embed UI assets
│   └── maskd-cli/                 # `maskd` CLI (`local`, `serve`, `model`, `check-config`, `bench`, `admin`)
├── worker/opf-worker/             # C++17 noexcept UDS + POSIX SHM inference worker
├── configs/                       # `local.example.yaml`, `serve.example.yaml`, `serve.docker.yaml`
├── deploy/                        # `Dockerfile.cpu`, `Dockerfile.cuda`, `docker-compose.yml`
└── scripts/build-ui.sh            # Optional Dioxus WASM bundle builder
```

## Quick Start

### 1. Build from Source

Prerequisites: Rust `1.82+`, CMake `3.16+`, a C++17 compiler, OpenSSL headers (`libssl-dev`), and `git` (used by CMake `FetchContent` if `worker/opf-worker/third_party/privacy-filter.cpp` is not pre-populated).

```bash
# Build C++ OPF worker (CPU AVX2+FMA)
cmake -B worker/opf-worker/build -S worker/opf-worker -DCMAKE_BUILD_TYPE=Release
cmake --build worker/opf-worker/build --target opf-worker -j $(nproc)

# Build Release `maskd` binary
cargo build --release --bin maskd
```

<details>
<summary>Optional: rebuild the embedded WASM Admin UI bundle</summary>

```bash
rustup target add wasm32-unknown-unknown
cargo install wasm-bindgen-cli
./scripts/build-ui.sh
cargo build --release --bin maskd
```

</details>

### 2. Pull Verified OPF Artifacts & Check Config

```bash
./target/release/maskd model pull --out-dir ./models/privacy-filter --quant q8
./target/release/maskd check-config --config ./configs/local.example.yaml
./target/release/maskd check-config --config ./configs/serve.example.yaml
```

### 3. Local Mode (Claude Code / Codex CLI / Gemini / OpenCode)

```bash
export MASKD_ADMIN_BOOTSTRAP="dev-admin-password"
export LD_LIBRARY_PATH=$PWD/worker/opf-worker/build/third_party/privacy-filter.cpp/ggml/src:$PWD/worker/opf-worker/build/third_party/privacy-filter.cpp/ggml/src/ggml-cpu:$PWD/worker/opf-worker/build/_deps/privacy_filter_cpp-build/ggml/src:$PWD/worker/opf-worker/build/_deps/privacy_filter_cpp-build/ggml/src/ggml-cpu

# OPF Q8_0 is enabled by default in local mode; pass --no-opf to run rules-only
./target/release/maskd local --config ./configs/local.example.yaml
```

Point your coding agents to `maskd`:
- **Claude Code / Anthropic**:
  ```bash
  export ANTHROPIC_BASE_URL=http://127.0.0.1:8787/anthropic
  ```
- **Codex CLI (`~/.codex/config.toml`)**:
  ```toml
  model = "gpt-5.2-codex"
  model_provider = "maskd"

  [model_providers.maskd]
  name = "maskd Local Privacy Proxy"
  base_url = "http://127.0.0.1:8787/openai/v1"
  env_key = "OPENAI_API_KEY"
  wire_api = "responses"
  ```
- **Gemini Native (`:generateContent` / `:streamGenerateContent` / `:countTokens`)**:
  ```bash
  export GEMINI_API_BASE_URL=http://127.0.0.1:8787/gemini
  ```
- **OpenCode / Aider / Cline / Roo Code**: `OPENAI_BASE_URL=http://127.0.0.1:8787/openai/v1`
- **Admin Console**: `http://127.0.0.1:8788`

### 4. Production Server & Docker Deployment

Before launching in `serve` mode, configure a strong random `MASKD_MASTER_KEY`, `MASKD_ADMIN_BOOTSTRAP`, and TLS (`tls_cert_file` / `tls_key_file` + `admin.cookie_secure: true`).

```bash
export MASKD_MASTER_KEY="<32-byte-hex-or-strong-passphrase>"
export MASKD_ADMIN_BOOTSTRAP="<admin-password>"
docker compose -f deploy/docker-compose.yml up -d
```

For unified GPU inference (`maskd` + CUDA `opf-worker` for Tesla P4 `sm_61` / L4 `sm_89`):

```bash
docker build -f deploy/Dockerfile.cuda -t maskd-opf-cuda:latest .
docker run --rm --gpus all --shm-size=256m -v "$PWD/models/privacy-filter:/models:ro" \
  maskd-opf-cuda:latest bench --model-dir /models --worker-bin /usr/local/bin/opf-worker \
  --gguf privacy-filter-q8.gguf --threads 1 --normal-workers 1 --bulk-workers 0
```

## Measured Benchmarks

Measured on **Intel Xeon E5-2696 v3 @ 2.30GHz** (Haswell-EP AVX2/FMA, 64 GiB RAM) and **NVIDIA Tesla P4** (8 GiB VRAM, Pascal `sm_61`) using `privacy-filter-q8.gguf`.

### End-to-End `maskd bench`

| Stage / Metric | Host CPU AVX2 (`2 norm + 1 bulk, 16t`, with RuleCache) | Unified Docker CUDA (`1 norm + 0 bulk, sm_61`, with RuleCache) |
|---|---|---|
| `[L0 Bypass]` (200 reqs) | `708 req/s` (`P50=358µs`, `P95=23,776µs`, `P99=89,971µs`) | `10,144 req/s` (`P50=321µs`, `P95=14,774µs`, `P99=15,015µs`) (pre-RuleCache) |
| `[L1 Pure Rules]` 1 KiB (500 iters) | `0.186 ms/req` (`5.3 MiB/s`, `36` hits) | `0.364 ms/req` (`2.7 MiB/s`, `36` hits) (pre-RuleCache) |
| `[L1 Pure Rules]` 32 KiB (50 iters) | `0.736 ms/req` (`42.4 MiB/s`, `1131` hits) | `0.751 ms/req` (`41.6 MiB/s`) |
| `[L1 Pure Rules]` 128 KiB (50 iters) | `2.874 ms/req` (`43.5 MiB/s`, `4521` hits) | `4.501 ms/req` (`27.8 MiB/s`) |
| `[L2 OPF SHM]` Cold 1,041 tokens | `461.72 ms` (`2,255 tok/s`, `120` spans) | `291.81 ms` (`3,567 tok/s`, `120` spans) |
| `[L2 OPF SHM]` Hot `UnitCache` | `17 µs` (`hits=1`) | `13 µs` |
| `[L4 100 Concurrent SSE Streams]` | `12,000` events in `622.22 ms` (`19,286 tok/s`) | `12,000` events in `856.24 ms` (`14,015 tok/s`) |

### End-to-End Multi-Protocol HTTP/SSE Proxy Throughput (`maskd serve`)

| Scenario | Concurrency | Throughput | SSE Events/s | Latency (`P50 / P95 / P99`) |
|---|---:|---:|---:|---:|
| Bypass Passthrough (OpenAI Chat, 2,000 reqs) | `64` | `1,897.6 req/s` | — | `15.33 / 103.30 / 558.40 ms` |
| Anthropic `/v1/messages` Cold Rules (2 KiB, 50 SSE) | `32` | `404.2 req/s` (`0.84 MiB/s`) | `20,209 ev/s` | `44.06 / 453.66 / 473.92 ms` |
| Anthropic `/v1/messages` Warm `RuleCache` (2 KiB, 50 SSE) | `32` | `717.6 req/s` (`1.48 MiB/s`) | `35,878 ev/s` | `44.09 / 45.64 / 48.35 ms` |
| Anthropic `/v1/messages` Cold Rules (32 KiB, 50 SSE) | `16` | `273.7 req/s` (`8.58 MiB/s`) | `13,684 ev/s` | `46.09 / 105.99 / 144.22 ms` |
| Anthropic `/v1/messages` Warm `RuleCache` (32 KiB, 50 SSE) | `16` | `348.4 req/s` (`10.93 MiB/s`) | `17,421 ev/s` | `45.63 / 47.38 / 52.00 ms` |
| OpenAI `/v1/responses` Cold Rules (2 KiB, 50 SSE) | `32` | `654.7 req/s` (`1.35 MiB/s`) | `32,737 ev/s` | `44.29 / 75.78 / 113.87 ms` |
| Gemini `:streamGenerateContent?alt=sse` Cold Rules (2 KiB, 50 SSE) | `32` | `682.9 req/s` (`1.38 MiB/s`) | `34,147 ev/s` | `44.53 / 50.18 / 52.94 ms` |
| Host CPU AVX2 OPF `Q8_0` Cold (~500 tok, 2 KiB, 50 SSE) | `2` | `5.4 req/s` | `268 ev/s` | `364.93 / 493.11 / 518.40 ms` |
| Host CPU AVX2 OPF `Q8_0` Warm `UnitCache+RuleCache` (2 KiB, 50 SSE) | `32` | `665.3 req/s` (`1.38 MiB/s`) | `33,263 ev/s` | `44.00 / 76.72 / 111.65 ms` |
| Tesla P4 CUDA OPF `Q8_0` Cold (~500 tok, 2 KiB, 50 SSE) | `1` | `4.9 req/s` | `244 ev/s` | `196.90 / 205.89 / 381.11 ms` |
| Tesla P4 CUDA OPF `Q8_0` Warm `UnitCache+RuleCache` (2 KiB, 50 SSE) | `32` | `682.6 req/s` (`1.41 MiB/s`) | `34,130 ev/s` | `44.12 / 63.76 / 81.49 ms` |

## Community & License

- **Changelog**: [CHANGELOG.md](CHANGELOG.md)
- **Contributing**: [CONTRIBUTING.md](CONTRIBUTING.md)
- **Security Policy**: [SECURITY.md](SECURITY.md)
- **Code of Conduct**: [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)
- **License**: [Apache License 2.0](LICENSE)
