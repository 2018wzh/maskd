# maskd — High-Performance Transparent LLM Privacy Proxy

[![CI](https://github.com/2018wzh/maskd/actions/workflows/ci.yml/badge.svg)](https://github.com/2018wzh/maskd/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/2018wzh/maskd)](https://github.com/2018wzh/maskd/releases)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-1.100%2B-orange.svg)](https://www.rust-lang.org)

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

Prerequisites include Rust `1.100+` (2024 Edition), CMake `3.16+`, a C++17 compiler, OpenSSL headers (`libssl-dev`), and `git` (used by CMake `FetchContent` if `worker/opf-worker/third_party/privacy-filter.cpp` is not pre-populated).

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

To connect to a fixed IP while keeping the upstream hostname as HTTP authority,
TLS SNI, and the certificate name, add an `upstream.resolve` entry:

```yaml
upstream:
  base_url: https://llm.example.com
  resolve:
    llm.example.com: 192.0.2.10
```

Use lowercase DNS names and IPv4 or IPv6 addresses. The URL supplies the port.
The mapping applies to the default upstream and matching route overrides for
HTTP, SSE, and WebSockets. With a mapping configured, maskd connects directly
to upstreams and resolves any unlisted hostnames through DNS.

For unified GPU inference (`maskd` + CUDA `opf-worker` for Tesla P4 `sm_61` / L4 `sm_89`):

```bash
docker build -f deploy/Dockerfile.cuda -t maskd-opf-cuda:latest .
docker run --rm --gpus all --shm-size=256m -v "$PWD/models/privacy-filter:/models:ro" \
  maskd-opf-cuda:latest bench --model-dir /models --worker-bin /usr/local/bin/opf-worker \
  --gguf privacy-filter-q8.gguf --threads 1 --normal-workers 1 --bulk-workers 0
```

### Client IP Forwarding

Enable client IP forwarding and list the CIDRs of reverse proxies you control.

```yaml
upstream:
  forward_client_ip: true
  trusted_proxies:
    - 192.0.2.10/32
    - 2001:db8:1::/48
```

maskd starts from the TCP peer address and walks `X-Forwarded-For` from right to
left through trusted proxies. For a direct connection it uses the TCP peer.
It writes the resolved address to `X-Forwarded-For`, `X-Real-IP`, and `Forwarded`
on HTTP and SSE requests and on Responses WebSocket handshakes. Forwarding is
disabled by default. Configure the public edge to replace client-supplied
forwarding headers with the verified client address before sending requests to
maskd.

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
| `[L4 100 Concurrent SSE Streams]` | `12,000` events in `622.22 ms` (`19,286 events/s`) | `12,000` events in `856.24 ms` (`14,015 events/s`) |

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

### DeepSeek V4 Flash Output Throughput With SNI/IP Split

Measured on November 27, 2026, from a Windows client over the public HTTPS
endpoint. The maskd relay ran on an EC2 c5.large (2 vCPUs, 4 GiB RAM) with
SQLite and rule-based masking. Each OpenAI Chat Completions SSE request used
the same prompt, the New API model ID `deepseek-v4-flash`, and a 128-token output
cap. Thinking was disabled, and the final usage event supplied completion-token
counts. [Chat Completions request options](https://api-docs.deepseek.com/api/create-chat-completion/)

Output throughput is the sum of the provider-reported `usage.completion_tokens`
from successful streams divided by the elapsed seconds for the stage, including
stream drain.

The soak test ran for 602.3 seconds including stream drain. Two workers each
started at most one request every four seconds and reused HTTPS connections.
All 295 streams completed with `x-maskd-coverage: checked`, generating 37,760
completion tokens at 62.7 tokens/s. First visible text arrived in
1.599 / 2.187 s (P50 / P95), and full stream latency was 2.718 / 4.090 s.

Ten one-minute process samples during the test window showed 62.0–63.4 MiB
RSS and zero service restarts.

The load ramp used fresh connections at each stage and reused them within
multi-wave stages. Every sampled stream completed.

| Public route | Concurrency | Successful streams | Completion tokens | Output tokens/s | First text P95 | Full stream P95 |
|---|---:|---:|---:|---:|---:|---:|
| maskd | 1 | 8 / 8 | 1,024 | 46.8 | 2.319 s | 3.227 s |
| maskd | 2 | 8 / 8 | 1,024 | 69.5 | 4.128 s | 5.164 s |
| maskd | 4 | 8 / 8 | 1,024 | 142.6 | 2.652 s | 4.214 s |
| maskd | 8 | 8 / 8 | 1,024 | 230.0 | 2.497 s | 4.449 s |
| maskd | 16 | 16 / 16 | 2,048 | 429.3 | 3.599 s | 4.766 s |
| maskd | 32 | 32 / 32 | 4,096 | 784.2 | 3.515 s | 4.682 s |
| Direct New API | 32 | 32 / 32 | 4,096 | 658.3 | 3.403 s | 5.204 s |

Concurrency 32 was the highest tested on the public deployment. Each public
route at 32 was measured with one batch.

### SNI/IP-Split Proxy Throughput With a Mock Upstream

A separate WSL2 loopback test used a release build on two pinned logical CPUs
of an AMD Ryzen AI 9 HX 370, with the HTTPS mock and load generator on other
cores. Both hops used HTTP/1.1 over TLS, and the mock checked the upstream Host
and SNI. SQLite was on tmpfs. Each concurrency stage had a one-second warmup
and eight seconds of measured traffic. The protected workload used the same
2,059-byte request throughout and 24 SSE events per stream, including a split
placeholder whose restored value the client checked.

| Workload | Concurrency | Successful req/s | P95 latency | Errors |
|---|---:|---:|---:|---:|
| Model-list bypass, peak | 64 | 8,003.5 | 12.96 ms | 0 / 64,086 |
| Protected SSE, fastest error-free stage | 96 | 1,715.4 | 68.22 ms | 0 / 13,809 |
| Protected SSE | 128 | 1,980.5 | 91.86 ms | 777 / 16,792 (HTTP 429) |
| Protected SSE | 192 | 1,423.4 | 133.75 ms | 31,451 / 42,938 (HTTP 429) |

The error-free protected stage delivered about 41,170 SSE events/s. At higher
concurrency the default limit of 100 active streams triggered HTTP 429. Latency
percentiles in the table cover completed requests.

### Synthetic Throughput With Rust 2024

Measured with the Rust 1.100.0 release build on two logical CPUs of an AMD
Ryzen AI 9 HX 370 under WSL2. The loopback HTTPS mock and load generator ran on
separate CPUs. Both hops used HTTP/1.1 over TLS with SNI/IP split and client IP
forwarding enabled. The protected workload used rule-based masking and
restoration, a warm rule cache, SQLite on tmpfs, and a limit of 256 active
response streams.

Each protected request was 2,059 bytes and produced 24 SSE text events. The
client checked that the assembled response matched the expected restored text.
The complete text encoded to 109 output tokens per stream with `o200k_base`.
Token throughput counts those tokens for successful streams over the measured wall time,
including the time to finish in-flight requests. [Tokenizer definition](https://github.com/openai/tiktoken/blob/main/tiktoken_ext/openai_public.py)

| Workload | Concurrency | Send window | Successful req/s | Output tokens/s | P95 | Errors / attempts |
|---|---:|---:|---:|---:|---:|---:|
| Model-list bypass, sweep peak | 128 | 8 s | 6,515.63 | — | 31.60 ms | 0 / 52,256 |
| Model-list bypass, repeat | 128 | 20 s | 5,750.62 | — | 38.03 ms | 0 / 115,192 |
| Protected SSE, sweep peak | 128 | 8 s | 1,535.88 | 167,411 | 127.89 ms | 0 / 12,453 |
| Protected SSE, repeat | 128 | 20 s | 1,688.33 | 184,028 | 108.25 ms | 0 / 33,896 |
| Protected SSE | 256 | 8 s | 1,292.60 | 140,894 | 293.77 ms | 0 / 10,537 |
| Protected SSE | 384 | 8 s | 1,251.35 | 136,398 | 333.14 ms | 20,627 / 30,768 (HTTP 429) |

Each stage had a one-second warmup. Latency percentiles cover successful
requests.

### Synthetic Throughput on the Deployment Host

The same synthetic workload ran with Rust 1.100.0 on the deployment EC2
c5.large (two vCPUs, Intel Xeon Platinum 8124M). A separate maskd release
instance shared both vCPUs with the HTTPS mock and load generator. Both hops
used loopback TLS. The test used the default limit of 100 active response
streams and 109 output tokens per complete protected stream. The live
endpoint passed its health checks throughout the run.

| Workload | Concurrency | Send window | Successful req/s | Output tokens/s | P95 | Errors / attempts |
|---|---:|---:|---:|---:|---:|---:|
| Model-list bypass, sweep peak | 32 | 8 s | 10,195.76 | — | 4.94 ms | 0 / 81,583 |
| Model-list bypass, repeat | 32 | 20 s | 9,969.73 | — | 5.07 ms | 0 / 199,417 |
| Model-list bypass | 128 | 8 s | 3,224.94 | — | 92.69 ms | 0 / 25,864 |
| Protected SSE, fastest error-free stage | 100 | 8 s | 1,689.30 | 184,134 | 71.27 ms | 0 / 13,625 |
| Protected SSE, repeat | 100 | 20 s | 1,670.00 | 182,030 | 71.38 ms | 0 / 33,483 |
| Protected SSE | 128 | 8 s | 2,089.13 | 227,715 | 71.87 ms | 562 / 17,414 (HTTP 429) |
| Protected SSE | 192 | 8 s | 2,385.09 | 259,975 | 93.86 ms | 14,841 / 34,066 (HTTP 429) |

Throughput includes the time to finish in-flight requests. P95 covers
successful requests.

## Community & License

- **Changelog**: [CHANGELOG.md](CHANGELOG.md)
- **Contributing**: [CONTRIBUTING.md](CONTRIBUTING.md)
- **Security Policy**: [SECURITY.md](SECURITY.md)
- **Code of Conduct**: [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)
- **License**: [Apache License 2.0](LICENSE)
