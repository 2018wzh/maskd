<div align="center">

# maskd

**High-performance, transparent LLM privacy reverse proxy in Rust**

[![CI](https://github.com/2018wzh/maskd/actions/workflows/ci.yml/badge.svg)](https://github.com/2018wzh/maskd/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/2018wzh/maskd)](https://github.com/2018wzh/maskd/releases)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-1.100%2B-orange.svg)](https://www.rust-lang.org)

**English** · [简体中文](README.zh-CN.md)

[Features](#features) · [Quick Start](#quick-start) · [Client Setup](#client--coding-agent-setup) · [Configuration](#configuration) · [CLI & API](#cli--endpoints) · [Architecture](#architecture) · [Benchmarks](#performance-highlights)

</div>

---

`maskd` is a single-binary reverse proxy that protects LLM applications and AI coding agents from leaking sensitive data to external model providers. It detects and reversibly masks PII, API keys, credentials, and sensitive filesystem paths before requests leave your perimeter, then seamlessly restores the original values in real time across streaming SSE, JSON array streams, WebSocket frames, and escaped JSON tool arguments.

## How It Works

```text
  Client / Coding Agent                 maskd (Local or Gateway)                 Upstream LLM Provider
  ─────────────────────                 ────────────────────────                 ─────────────────────
  "Call 13800138000 with                Detect + AES-256-GCM Vault               "Call __MASKD_PHONE_a1b2c3d4e5__
   key sk-proj-9x8y..."       ───────►  Pseudonymize deterministically  ───────►  with key __MASKD_SECRET_7f6e5d4c3b__"

  "Dialing 13800138000                  StreamRestorer (SIMD memchr)             "Dialing __MASKD_PHONE_a1b2c3d4e5__
   with sk-proj-9x8y..."      ◄───────  Restore across split SSE chunks ◄───────  with __MASKD_SECRET_7f6e5d4c3b__..."
```

- **Consistent aliases per session**: Identical entities map to the same placeholder (`__MASKD_<TYPE>_<ID>__`) across multi-turn conversations and tool calls so models preserve full reasoning accuracy.
- **Zero-trust streaming restoration**: Placeholders split across arbitrary SSE chunks, JSON strings, or WebSocket frames are buffered minimally and restored on the fly with anti-injection literal escaping.
- **Fail-closed by default**: Unrecognized routes, oversized compressed payloads (zip-bomb `413` guard), detection timeouts, and storage failures fail closed rather than silently leaking plaintext.

## Features

### Multi-Protocol Wire Fidelity
- **Anthropic Messages**: `/v1/messages`, `/v1/messages/count_tokens`, `thinking` signature dual-replay, `redacted_thinking`, `cache_control`, text `document` scanning, and local no-op telemetry sink (`/api/event_logging/batch`).
- **OpenAI Chat Completions**: `/v1/chat/completions` with streaming `tool_calls`, `reasoning`, `reasoning_content`, and `refusal` support.
- **OpenAI Responses**: HTTP/SSE and WebSocket multiplexing (`/v1/responses`) with `response.created` lineage, `previous_response_id`, `custom_tool_call` / `apply_patch`, and `local_shell_call`.
- **Gemini Native**: `:generateContent`, `:streamGenerateContent` (both `?alt=sse` and streaming JSON arrays), `:countTokens`, `thoughtSignature` dual-replay, and `continuationToken` lineage.
- **Standalone Privacy Utility APIs**: Authenticated, quota-gated `/v1/detect`, `/v1/mask`, and `/v1/unmask` endpoints for custom pipelines.

### Hybrid Deterministic + Process-Isolated ML Detection
- **Deterministic Rules (`spawn_blocking` + `RuleCache`)**:
  - Chinese PII & financial identifiers (`maskd-detect-cn`): mobile numbers, ID cards, bank cards, unified social credit codes, license plates, passports.
  - Global PII & filesystem paths (`maskd-detect-common`): emails, phones, IPs, MACs, URLs, and home-prefix path masking that preserves relative workspace paths.
  - Secret scanner (`maskd-detect-secrets`): Aho-Corasick + DFA + Shannon entropy detection for API keys, tokens, and private keys.
  - Enterprise dictionary (`maskd-detect-dict`): hot-reloadable `daachorse` multi-pattern matcher via `ArcSwap`.
- **Optional Process-Isolated OPF ML Worker (`opf-worker`)**:
  - Wraps [`localai-org/privacy-filter.cpp`](https://github.com/localai-org/privacy-filter.cpp) (`Q8_0` / `F16` GGUF) in an isolated C++17 worker communicating over a 32-byte control channel plus one zero-copy shared window buffer (Unix domain socket + POSIX `/dev/shm` on Linux/macOS/WSL2, named pipe + named shared memory on Windows) with automatic crash respawn.
  - Two-tier `moka` caching (`UnitCache` + `f16` `WindowCache`), algebraic `O(K)` Viterbi decoding, and CPU AVX2 or NVIDIA CUDA (`sm_61` / `sm_89`) acceleration.

### Vault, Security & Operations
- **Encrypted Reversible Vault**: AES-256-GCM envelope encryption with HKDF domain separation, literal-escape anti-injection, and per-entity policies (`pseudonymize`, `redact`, `hash`, `block`, `allow`).
- **Dual Storage Backends**: SQLite WAL with group commit for `local` mode; PostgreSQL 17 with `UNNEST` pipelined commits and restart-persistent `daily_quotas` for `serve` mode.
- **Network & Transport Hardening**: Native Rustls TLS termination, bounded request decompression (`zstd`, `br`, `gzip`, `deflate`), RFC 9110 header sanitization, upstream SNI/IP split (`upstream.resolve`), and trusted reverse-proxy client IP forwarding.
- **Embedded Admin Console & Native Desktop App**: Built-in Material Design 3 Dioxus 0.7 WASM UI (embedded via `rust-embed`) with a Visual Policy & Route Editor (live bidirectional YAML sync), API key management & deletion, live dictionary hot-reload, session revocation, maintenance purge, and redaction sandbox. Native desktop installers (`.msi`/`.exe`, `.dmg`, `.deb`/`.AppImage`) connect directly to local `maskd local` without login, while Web browsers and `serve` mode enforce Argon2id + HttpOnly Cookie/Bearer + CSRF/Origin authentication. Also exposes `/healthz`, `/readyz`, and Prometheus `/metrics`.

---

## Quick Start

### Option 1: Pre-built Release Binaries & Desktop Installers (Linux, macOS, Windows)

Download the archive for your platform from [GitHub Releases](https://github.com/2018wzh/maskd/releases) (`linux-x86_64`, `linux-aarch64`, `macos-aarch64`, or `windows-x86_64`, all bundling the embedded Web Admin Console) as well as native Desktop Console installers (`.msi`/`.exe`, `.dmg`, `.deb`/`.AppImage`).

**Linux / macOS:**
```bash
VERSION=v0.3.0
TARGET=linux-x86_64 # or linux-aarch64, macos-aarch64
curl -fSLO "https://github.com/2018wzh/maskd/releases/download/${VERSION}/maskd-${VERSION}-${TARGET}.tar.gz"
tar -xzf "maskd-${VERSION}-${TARGET}.tar.gz"
cd "maskd-${VERSION}-${TARGET}"

# Run locally in rules-only mode (no model download required)
export MASKD_ADMIN_BOOTSTRAP="dev-admin-password"
./bin/maskd local --config ./configs/local.example.yaml --no-opf
```

To enable the optional OPF neural detector on Linux/macOS, pull verified GGUF weights and point the dynamic linker to `./lib`:

```bash
./bin/maskd model pull --out-dir ./models/privacy-filter --quant q8
export LD_LIBRARY_PATH="$PWD/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"      # Linux
export DYLD_LIBRARY_PATH="$PWD/lib${DYLD_LIBRARY_PATH:+:$DYLD_LIBRARY_PATH}" # macOS
./bin/maskd local --config ./configs/local.example.yaml
```

**Windows (`x86_64`, PowerShell):**
```powershell
$VERSION = "v0.3.0"
Invoke-WebRequest "https://github.com/2018wzh/maskd/releases/download/$VERSION/maskd-$VERSION-windows-x86_64.zip" -OutFile "maskd.zip"
Expand-Archive maskd.zip -DestinationPath .
cd "maskd-$VERSION-windows-x86_64"

$env:MASKD_ADMIN_BOOTSTRAP = "dev-admin-password"
.\bin\maskd.exe local --config .\configs\local.example.yaml --no-opf
```

> **Desktop direct access:** Launch `maskd-desktop` after starting local `maskd local` to manage `http://127.0.0.1:8788` directly without logging in. Browser access (`http://127.0.0.1:8788`) uses `admin` + `MASKD_ADMIN_BOOTSTRAP`.
>
> **Platform note:** Deterministic rules, all 5 LLM protocols, AES-256-GCM Vault, SQLite/PostgreSQL, TLS, the embedded Admin Console, and the native Desktop App run natively on Linux, macOS, and Windows. The process-isolated C++ `opf-worker` is supported on Linux (`/dev/shm` + UDS), macOS (`$TMPDIR` + UDS), and native Windows (named shared memory + named pipe).

### Option 2: Docker & Docker Compose

Production deployments can run `maskd serve` with PostgreSQL 17 using the included Compose stack:

```bash
export MASKD_MASTER_KEY="<32-byte-hex-or-strong-passphrase>"
export MASKD_ADMIN_BOOTSTRAP="<strong-admin-password>"

# CPU (AVX2) stack
docker compose -f deploy/docker-compose.yml up -d

# Or build and run the unified CUDA image (Tesla P4 sm_61 / L4 sm_89)
docker build -f deploy/Dockerfile.cuda -t maskd-opf-cuda:latest .
docker run --rm --gpus all --shm-size=256m \
  -v "$PWD/models/privacy-filter:/models:ro" \
  maskd-opf-cuda:latest bench \
  --model-dir /models \
  --worker-bin /usr/local/bin/opf-worker \
  --gguf privacy-filter-q8.gguf \
  --threads 1 --normal-workers 1 --bulk-workers 0
```

> **Note:** Mount `./models/privacy-filter` at `/models/privacy-filter` (or set `inference.enabled: false` in `configs/serve.docker.yaml` for rules-only mode) and configure native TLS (`tls_cert_file` / `tls_key_file`) or an HTTPS edge proxy before exposing `serve` mode publicly.

### Option 3: Build from Source

Prerequisites: Rust `1.100+` (Edition 2024), CMake `3.16+`, a C++17 compiler, OpenSSL headers (`libssl-dev`), and `git`.

```bash
# 1. Build the C++ OPF worker (CPU AVX2+FMA)
cmake -B worker/opf-worker/build -S worker/opf-worker -DCMAKE_BUILD_TYPE=Release
cmake --build worker/opf-worker/build --target opf-worker -j "$(nproc)"

# 2. Build the release maskd binary
cargo build --release --bin maskd

# 3. Pull OPF weights (optional) and validate example configs
./target/release/maskd model pull --out-dir ./models/privacy-filter --quant q8
./target/release/maskd check-config --config ./configs/local.example.yaml
./target/release/maskd check-config --config ./configs/serve.example.yaml

# 4. Launch local mode
export MASKD_ADMIN_BOOTSTRAP="dev-admin-password"
export LD_LIBRARY_PATH="$PWD/worker/opf-worker/build/third_party/privacy-filter.cpp/ggml/src:$PWD/worker/opf-worker/build/third_party/privacy-filter.cpp/ggml/src/ggml-cpu:$PWD/worker/opf-worker/build/_deps/privacy_filter_cpp-build/ggml/src:$PWD/worker/opf-worker/build/_deps/privacy_filter_cpp-build/ggml/src/ggml-cpu"
./target/release/maskd local --config ./configs/local.example.yaml
```

<details>
<summary>Optional: rebuild the embedded WASM Admin UI or native Desktop installers (Windows / macOS / Linux)</summary>

```bash
# Embedded Web WASM Admin UI
rustup target add wasm32-unknown-unknown
cargo install wasm-bindgen-cli
./scripts/build-ui.sh
cargo build --release --bin maskd

# Native Dioxus 0.7 Desktop App & OS Installers (.msi/.exe, .dmg, .deb/.AppImage)
./scripts/build-desktop.sh     # macOS (.dmg) / Linux (.deb, .AppImage)
# .\scripts\build-desktop.ps1  # Windows (.msi, .exe)
```

</details>

---

## Client & Coding Agent Setup

### Compatibility Matrix

`maskd` uses a **New API–style unified routing layout** by default: all protocol endpoints coexist on the same root base URL (`http://127.0.0.1:8787`), while still supporting per-protocol upstreams on that shared prefix or optional custom prefixes.

| Agent / Client | Transport / Protocol | Verification | Default Local Base URL |
|---|---|---|---|
| **Claude Code** (`2.1.332`) | Anthropic `/v1/messages` SSE, `Read` tool, `thinking` signature replay, telemetry sink | Live verified (Rules & OPF `Q8_0`, 0 leaks) | `http://127.0.0.1:8787` |
| **Codex CLI** (`0.164.0`) | OpenAI Responses WebSocket & HTTP SSE, `zstd`, `apply_patch`, `exec_command` | Live verified (WS & HTTP, 0 leaks) | `http://127.0.0.1:8787/v1` |
| **Gemini Clients / SDKs** | Gemini Native `:generateContent`, `:streamGenerateContent` (SSE & JSON array), `:countTokens` | Integration tested (0 leaks) | `http://127.0.0.1:8787` |
| **OpenCode / Aider / Cline / Roo Code** | OpenAI Chat / Anthropic SSE (`reasoning`, `refusal`, `tool_calls`) | Integration tested (0 leaks) | `http://127.0.0.1:8787/v1` |
| **Cursor IDE** | HTTPS cloud gateway routing (`api2.cursor.sh`) | Requires HTTPS `serve` endpoint | Deploy `maskd serve` with TLS |

### In-Process Hosts (Node-API, no listener)

A host that produces the provider traffic itself — an Electron coding harness, an SDK bridge — can
run the same engine inside its own process instead of pointing a base URL at the proxy. The
`maskd-napi` addon exposes `maskBody` / `openRestorer` / `restoreBody` over `maskd-engine`, so
request masking and streaming restoration need no port, no child process, and no admin console.
The neural detector is available too: the engine drives the same isolated `opf-worker`, reports
readiness (`missing_model`, `missing_worker`, `starting`, `ready`) instead of failing, and keeps
detection rules-only until it can start. The worker speaks POSIX shared memory plus a Unix socket
on Linux/macOS/WSL2 and named shared memory plus a named pipe on Windows; build it with
`scripts/build-opf-worker.ps1` (Windows) or `scripts/build-opf-worker.sh`. See
[docs/napi-integration.md](docs/napi-integration.md).

### Client Configuration Snippets

**Claude Code / Anthropic SDK:**
```bash
export ANTHROPIC_BASE_URL=http://127.0.0.1:8787
```

**Codex CLI (`~/.codex/config.toml`):**
```toml
model = "gpt-5.2-codex"
model_provider = "maskd"

[model_providers.maskd]
name = "maskd Local Privacy Proxy"
base_url = "http://127.0.0.1:8787/v1"
env_key = "OPENAI_API_KEY"
wire_api = "responses"
```

**Gemini Native SDK / CLI:**
```bash
export GEMINI_API_BASE_URL=http://127.0.0.1:8787
```

**OpenAI-Compatible Agents (OpenCode / Aider / Cline / Roo Code):**
```bash
export OPENAI_BASE_URL=http://127.0.0.1:8787/v1
```

**Embedded Admin Console:** open `http://127.0.0.1:8788` (local mode) or `http://127.0.0.1:9090` (serve mode) and sign in with `admin` and `MASKD_ADMIN_BOOTSTRAP`.

---

## Configuration

`maskd` ships with three validated starter configs under [`configs/`](configs/):

| File | Mode | Store | Typical Use Case |
|---|---|---|---|
| [`configs/local.example.yaml`](configs/local.example.yaml) | `local` | SQLite WAL | Single-developer workstation with Claude Code, Codex CLI, Gemini, OpenCode |
| [`configs/serve.example.yaml`](configs/serve.example.yaml) | `serve` | PostgreSQL 17 | Multi-tenant production gateway with key allowlist and daily quotas |
| [`configs/serve.docker.yaml`](configs/serve.docker.yaml) | `serve` | PostgreSQL 17 | Containerized deployment with `deploy/docker-compose.yml` |

Validate any configuration offline before rollout:

```bash
maskd check-config --config /etc/maskd/config.yaml
```

### Upstream SNI / IP Split (`upstream.resolve`)

To connect to a pinned IPv4/IPv6 address while preserving the upstream hostname for HTTP `Host` authority, TLS SNI, and certificate verification:

```yaml
upstream:
  base_url: https://llm.example.com
  resolve:
    llm.example.com: 192.0.2.10
```

- Keys must be lowercase DNS hostnames; values are IPv4 or IPv6 addresses (ports come from the URL).
- Applies across the default upstream and matching route overrides for HTTP, SSE, and WebSocket connections.
- Unlisted hostnames continue to resolve normally through DNS.

### Trusted Client IP Forwarding

Client IP forwarding is **disabled by default**. To forward the resolved client address to upstreams, enable `forward_client_ip` and list the CIDRs of reverse proxies you control:

```yaml
upstream:
  forward_client_ip: true
  trusted_proxies:
    - 192.0.2.10/32
    - 2001:db8:1::/48
```

`maskd` starts from the TCP peer address and walks `X-Forwarded-For` from right to left across trusted proxy CIDRs (or uses the TCP peer directly for direct connections). It writes the resolved client address to `X-Forwarded-For`, `X-Real-IP`, and `Forwarded` on HTTP/SSE requests and OpenAI Responses WebSocket handshakes. Configure your public edge proxy to overwrite client-supplied forwarding headers with the verified client IP before forwarding to `maskd`.

### Per-Entity Policies & Actions

Policies support granular detection toggles, minimum ML confidence thresholds, allowlists, custom dictionaries, and per-category actions (`pseudonymize`, `redact`, `hash`, `block`, `allow`):

```yaml
policies:
  default:
    enable_cn_rules: true
    enable_common_rules: true
    enable_secrets: true
    enable_dict: true
    enable_opf: true
    timeout_ms: 10000
    allowlist: ["example.com", "localhost"]
    dictionary_terms: ["Project-Apollo"]
    entity_actions:
      SECRET: block
      EMAIL: pseudonymize
      PHONE: redact
```

Supported `EntityCategory` tags: `PERSON`, `PHONE`, `EMAIL`, `ADDRESS`, `ID_CARD`, `BANK_CARD`, `CREDIT_CODE`, `PLATE`, `PASSPORT`, `ACCOUNT`, `URL`, `IP`, `MAC`, `PATH`, `DATE`, `SECRET`, `CUSTOM`.

---

## CLI & Endpoints

### CLI Commands

| Command | Description |
|---|---|
| `maskd local [--config <path>] [--upstream <url>] [--enable-opf \| --no-opf]` | Start local transparent proxy (`127.0.0.1:8787`) and Admin UI (`127.0.0.1:8788`) with auto-persisted local master key (`0600`) |
| `maskd serve --config <path>` | Start production gateway requiring `MASKD_MASTER_KEY` (or `session.master_key_file`) |
| `maskd model pull [--out-dir <dir>] [--quant q8\|f16]` | Download and verify pinned OpenAI Privacy Filter tokenizer, calibration, and GGUF weights |
| `maskd check-config --config <path>` | Validate YAML schema, limits, TLS pairs, and `upstream.resolve` hostnames offline |
| `maskd bench [--skip-opf] [--model-dir <dir>] [--worker-bin <path>]` | Run L0–L5 throughput, cache, streaming restoration, and fail-closed verification suite |
| `maskd admin --config <path> add-key --key <k> --subject <s>` | Register an API key selector for `key_allowlist` mode |
| `maskd admin --config <path> delete-key --id <uuid>` | Delete a registered API key selector and evict it from memory immediately |
| `maskd admin --config <path> create-user --username <u> --password <p>` | Create an Admin Console user (`admin`, `operator`, or `viewer`) |
| `maskd admin --config <path> backup --out <path>` | Create a consistent SQLite database backup |

### HTTP Endpoints

| Surface | Endpoint | Description |
|---|---|---|
| **Proxy (Unified Root)** | `/v1/chat/completions`, `/v1/responses` (HTTP & WS), `/v1/messages`, `/v1beta/models/*`, `/v1/models/*` | New API–style coexisting multi-protocol reverse proxy routes on `/` (or any shared custom prefix) |
| **Utility API** | `POST /v1/detect` | Detect sensitive spans without mutating text (`{"text": "...", "policy": "default"}`) |
| **Utility API** | `POST /v1/mask` | Mask text into a session vault (`{"text": "...", "session_id": "..."}`) |
| **Utility API** | `POST /v1/unmask` | Restore masked text from the same session (`{"text": "...", "session_id": "..."}`) |
| **Health** | `GET /healthz`, `GET /readyz` | Liveness and readiness probes (checks store connectivity and OPF worker health) |
| **Admin** | `GET /metrics`, `/admin/v1/*`, `/` | Prometheus metrics, authenticated Admin REST API, and embedded WASM Console |

---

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
  Splicer --> Upstream["Anthropic / OpenAI / Gemini / Gateway"]
  Upstream --> Restorer["memchr StreamRestorer (SSE, JSON Array, WS)"]
  Restorer --> Client
  Admin["Admin Browser"] <--> AdminAPI["maskd-admin-api + Embedded WASM UI + /metrics"]
```

<details>
<summary>Workspace Layout (15 Rust workspace crates + WASM Admin UI + C++ OPF worker)</summary>

```text
maskd/
├── Cargo.toml                     # 15-crate Rust workspace (Edition 2024, MSRV 1.100)
├── crates/
│   ├── maskd-core/                # Config schema, errors, MemoryBudgetSemaphore, EntityAction
│   ├── maskd-crypto/              # AES-256-GCM envelope encryption, HKDF, Argon2id
│   ├── maskd-store/               # SQLite WAL Group Commit & PostgreSQL UNNEST ACID store
│   ├── maskd-vault/               # Alias convergence, literal escape, SIMD StreamRestorer
│   ├── maskd-detect-core/         # NormalizedView, SpanMerger, AsyncDetectorBackend
│   ├── maskd-detect-cn/           # Chinese PII & financial/entity identifiers
│   ├── maskd-detect-common/       # Global PII & home-prefix path masking
│   ├── maskd-detect-secrets/      # Aho-Corasick + DFA + entropy secret scanner
│   ├── maskd-detect-dict/         # daachorse + ArcSwap hot-reload enterprise dictionary
│   ├── maskd-detect-opf/          # Tokenizer, window stitcher, RuleCache, SHM IPC, Viterbi
│   ├── maskd-protocol/            # Byte-span splicer, SSE, OpenAI Chat/Responses/WS, Anthropic, Gemini
│   ├── maskd-proxy/               # Axum reverse proxy, SNI/IP split, client IP, compression, metrics
│   ├── maskd-admin-types/         # Shared API DTOs (native + wasm32)
│   ├── maskd-admin-ui/            # Dioxus 0.7 Material Design 3 WASM SPA (excluded from default workspace)
│   ├── maskd-admin-api/           # Admin REST API, Prometheus /metrics, rust-embed UI assets
│   └── maskd-cli/                 # `maskd` binary (`local`, `serve`, `model`, `check-config`, `bench`, `admin`)
├── worker/opf-worker/             # C++17 noexcept UDS + POSIX SHM inference worker
├── configs/                       # Starter configs (`local.example.yaml`, `serve.example.yaml`, `serve.docker.yaml`)
├── deploy/                        # `Dockerfile.cpu`, `Dockerfile.cuda`, `docker-compose.yml`
├── docs/                          # Detailed documentation and benchmark reports
└── scripts/build-ui.sh            # Optional Dioxus WASM bundle builder
```

</details>

---

## Performance Highlights

Selected measurements from release builds across local workstations, NVIDIA Tesla P4 CUDA, and AWS EC2 `c5.large` (2 vCPUs, 4 GiB RAM):

| Workload | Environment | Throughput | Latency / Notes |
|---|---|---:|---|
| **Zero-copy bypass** (TLS loopback, c=32) | EC2 `c5.large` (2 vCPUs) | `10,196 req/s` | `P95 = 4.94 ms`, 0 errors (`81,583` reqs) |
| **Protected SSE** (2 KiB, 24 events, rules + restore, c=100) | EC2 `c5.large` (2 vCPUs) | `1,689 req/s` (`184k tok/s`) | `P95 = 71.27 ms`, 0 errors (`13,625` reqs) |
| **Protected SSE** (Anthropic 2 KiB, 50 SSE, warm cache, c=32) | Xeon E5-2696 v3 | `717.6 req/s` (`35.9k ev/s`) | `P50 = 44.09 ms`, `P95 = 45.64 ms` |
| **OPF `Q8_0` ML inference** (1,041 tokens cold / hot cache) | Tesla P4 CUDA (`sm_61`) | `3,567 tok/s` cold | `291.8 ms` cold / `13 µs` hot `UnitCache` |
| **OPF `Q8_0` ML inference** (1,041 tokens cold / hot cache) | Xeon E5-2696 v3 AVX2 | `2,255 tok/s` cold | `461.7 ms` cold / `17 µs` hot `UnitCache` |
| **Live public HTTPS soak** (10 min, 295 streams) | EC2 `c5.large` + SQLite | `62.7 tok/s` (`37,760` tok) | `62.0–63.4 MiB` RSS, 0 errors, 0 restarts |

See [docs/benchmarks.md](docs/benchmarks.md) for full methodology, concurrency sweeps, and hardware tables.

---

## Security & Community

- **Security Policy & Production Hardening**: [SECURITY.md](SECURITY.md)
- **Changelog**: [CHANGELOG.md](CHANGELOG.md)
- **Contributing Guide**: [CONTRIBUTING.md](CONTRIBUTING.md)
- **Code of Conduct**: [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)
- **License**: [Apache License 2.0](LICENSE)
