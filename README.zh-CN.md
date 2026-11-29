<div align="center">

# maskd

**高性能、透明的 Rust LLM 隐私反向代理网关**

[![CI](https://github.com/2018wzh/maskd/actions/workflows/ci.yml/badge.svg)](https://github.com/2018wzh/maskd/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/2018wzh/maskd)](https://github.com/2018wzh/maskd/releases)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-1.100%2B-orange.svg)](https://www.rust-lang.org)

[English](README.md) · **简体中文**

[核心特性](#核心特性) · [快速开始](#快速开始) · [客户端接入](#客户端与-ai-编程助手接入) · [配置说明](#配置说明) · [CLI 与端点](#cli-与-http-端点) · [系统架构](#系统架构) · [性能亮点](#性能亮点)

</div>

---

`maskd` 是一款单二进制高性能透明隐私反向代理，专为保护大语言模型应用和 AI 编程助手（Claude Code、Codex CLI、Gemini、OpenCode 等）而设计。它在敏感信息（PII、API Key、凭据、本机路径、企业专有术语）离开安全边界前自动识别并进行可逆假名化脱敏，同时在流式 SSE、JSON 数组流、WebSocket 帧及转义 JSON 工具调用参数中实时无感还原原始明文。

## 工作原理

```text
  客户端 / AI 编程助手                  maskd（本地或企业网关）                  上游 LLM 服务商
  ─────────────────────                 ────────────────────────                 ─────────────────────
  "拨打 13800138000，                   检测引擎 + AES-256-GCM 密文库             "拨打 __MASKD_PHONE_a1b2c3d4e5__，
   密钥 sk-proj-9x8y..."      ───────►  同会话确定性假名化替换          ───────►  密钥 __MASKD_SECRET_7f6e5d4c3b__"

  "正在拨打 13800138000                 StreamRestorer (SIMD memchr)             "正在拨打 __MASKD_PHONE_a1b2c3d4e5__
   使用 sk-proj-9x8y..."      ◄───────  跨任意 SSE 分片流式精准还原     ◄───────  使用 __MASKD_SECRET_7f6e5d4c3b__..."
```

- **同会话一致假名**：相同敏感实体在多轮对话与工具调用中始终映射为同一占位符（`__MASKD_<TYPE>_<ID>__`），在不泄露任何明文的同时完整保留模型推理上下文。
- **零信任流式还原**：即使占位符被拆分在任意 SSE 分片、JSON 字符串或 WebSocket 帧边界，仍以最小缓冲实时还原，并内置防注入字面量转义保护。
- **默认 Fail-Closed 安全关闭**：未知路由、超限压缩炸弹（`413` 拦截）、检测超时与存储异常均默认拒绝放行，绝不静默泄露明文。

## 核心特性

### 全协议线级兼容（New API 同前缀共存风格）
- **Anthropic Messages**：支持 `/v1/messages`、`/v1/messages/count_tokens`、`thinking` 签名双写回放、`redacted_thinking`、`cache_control`、文本 `document` 扫描，以及本地静默遥测接收器（`/api/event_logging/batch`）。
- **OpenAI Chat Completions**：支持 `/v1/chat/completions` 流式 `tool_calls`、`reasoning`、`reasoning_content` 与 `refusal`。
- **OpenAI Responses**：支持 HTTP/SSE 与 WebSocket 多路复用（`/v1/responses`），完整维护 `response.created` 谱系、`previous_response_id`、`custom_tool_call` / `apply_patch` 与 `local_shell_call`。
- **Gemini Native**：支持 `:generateContent`、`:streamGenerateContent`（同时兼容 `?alt=sse` 与流式 JSON 数组）、`:countTokens`、`thoughtSignature` 双写回放与 `continuationToken` 续期。
- **独立隐私工具 API**：提供带鉴权与配额保护的 `/v1/detect`、`/v1/mask`、`/v1/unmask` 端点，便于集成到自定义流水线。

### 确定性规则 + 进程隔离神经模型混合检测
- **确定性规则引擎（`spawn_blocking` + `RuleCache`）**：
  - 中国 PII 与金融标识（`maskd-detect-cn`）：手机号、身份证号、银行卡号（Luhn 校验）、统一社会信用代码、车牌号、护照号。
  - 通用 PII 与本机路径（`maskd-detect-common`）：邮箱、国际电话、IP/MAC、敏感 URL，以及保留工作区相对路径的宿主家目录前缀脱敏。
  - 高熵密钥扫描（`maskd-detect-secrets`）：Aho-Corasick + DFA + 香农熵检测 API Key、JWT、PEM 私钥等凭据。
  - 企业自定义词典（`maskd-detect-dict`）：基于 `daachorse` 与 `ArcSwap` 实现无锁实时热更新。
- **可选进程隔离 OPF 神经隐私模型（`opf-worker`）**：
  - 封装 [`localai-org/privacy-filter.cpp`](https://github.com/localai-org/privacy-filter.cpp)（`Q8_0` / `F16` GGUF）于独立 C++17 进程中，经 32 字节控制帧加一块零拷贝共享窗口缓冲通信（Linux/macOS/WSL2 用 Unix domain socket + POSIX `/dev/shm`，Windows 用命名管道 + 命名共享内存），异常崩溃自动拉起。
  - 两级 `moka` 缓存（`UnitCache` + `f16` `WindowCache`）、`O(K)` 代数 Viterbi 解码，支持 CPU AVX2 与 NVIDIA CUDA（`sm_61` / `sm_89`）加速。

### 密文库、管理控制台与原生桌面端
- **加密可逆密文库**：AES-256-GCM 信封加密 + HKDF 域隔离、防伪造字面量转义，以及 17 类实体细粒度动作策略（`pseudonymize` / `redact` / `hash` / `block` / `allow`）。
- **双存储后端**：`local` 模式采用 SQLite WAL 组提交；`serve` 模式采用 PostgreSQL 17 `UNNEST` 流水线提交。
- **Material Design 3 控制台（Web WASM + 全平台原生桌面端）**：
  - 内置 Dioxus 0.7 Material Design 3 控制台（通过 `rust-embed` 嵌入单二进制），支持浅色/深色主题、实时遥测图表、**可视化策略与路由编辑器（与 YAML 实时双向同步 + 原子热发布）**、API Key 指纹录入与删除、企业词典在线热加载、加密会话撤销、引擎维护清理与脱敏沙盒。
  - 提供 **Windows（`.msi`/`.exe`）、macOS（`.dmg`）、Linux（`.deb`/`.AppImage`）原生桌面安装包**：连接本机 `maskd local` 时**免认证直连开箱即用**；Web 浏览器与 `serve` 生产模式继续强制 Argon2id + HttpOnly Cookie / Bearer + CSRF 严格认证。
- **传输与网络安全加固**：原生 Rustls TLS 终结、有界请求解压（`zstd`/`br`/`gzip`/`deflate`）、RFC 9110 请求头净化、上游 SNI/IP 分离（`upstream.resolve`）、受信任反向代理客户端 IP 透传，以及 `/healthz`、`/readyz` 与 Prometheus `/metrics`。

---

## 快速开始

### 方式一：下载预编译版本与桌面端安装包（Linux / macOS / Windows）

从 [GitHub Releases](https://github.com/2018wzh/maskd/releases) 下载对应平台的代理包（`linux-x86_64`、`linux-aarch64`、`macos-aarch64`、`windows-x86_64`，均已内置 Web 控制台）或原生桌面端安装包（`.msi`/`.exe`、`.dmg`、`.deb`/`.AppImage`）。

**Linux / macOS：**
```bash
VERSION=v0.3.0
TARGET=linux-x86_64 # 或 linux-aarch64, macos-aarch64
curl -fSLO "https://github.com/2018wzh/maskd/releases/download/${VERSION}/maskd-${VERSION}-${TARGET}.tar.gz"
tar -xzf "maskd-${VERSION}-${TARGET}.tar.gz"
cd "maskd-${VERSION}-${TARGET}"

# 纯规则模式本地启动（无需下载模型，即开即用）
export MASKD_ADMIN_BOOTSTRAP="dev-admin-password"
./bin/maskd local --config ./configs/local.example.yaml --no-opf
```

如需在 Linux/macOS 启用可选 OPF 神经隐私模型，可拉取校验过的 GGUF 权重并指定 `./lib` 动态库路径：

```bash
./bin/maskd model pull --out-dir ./models/privacy-filter --quant q8
export LD_LIBRARY_PATH="$PWD/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"      # Linux
export DYLD_LIBRARY_PATH="$PWD/lib${DYLD_LIBRARY_PATH:+:$DYLD_LIBRARY_PATH}" # macOS
./bin/maskd local --config ./configs/local.example.yaml
```

**Windows（`x86_64`，PowerShell）：**
```powershell
$VERSION = "v0.3.0"
Invoke-WebRequest "https://github.com/2018wzh/maskd/releases/download/$VERSION/maskd-$VERSION-windows-x86_64.zip" -OutFile "maskd.zip"
Expand-Archive maskd.zip -DestinationPath .
cd "maskd-$VERSION-windows-x86_64"

$env:MASKD_ADMIN_BOOTSTRAP = "dev-admin-password"
.\bin\maskd.exe local --config .\configs\local.example.yaml --no-opf
```

> **桌面端免认证直连**：启动本机 `maskd local` 后，直接打开对应的桌面端应用（`maskd-desktop`）即可免登录直连 `http://127.0.0.1:8788`；通过浏览器访问 `http://127.0.0.1:8788` 时使用账号 `admin` 与 `MASKD_ADMIN_BOOTSTRAP` 密码登录。
>
> **平台支持说明**：确定性规则、全 5 种 LLM 协议、AES-256-GCM 密文库、SQLite/PostgreSQL、TLS、内置 Web 控制台与原生桌面端均在 Linux、macOS、Windows 原生运行；进程隔离 C++ `opf-worker` 支持 Linux（`/dev/shm` + UDS）、macOS（`$TMPDIR` + UDS）与原生 Windows（命名共享内存 + 命名管道）。

### 方式二：Docker 与 Docker Compose

生产环境推荐使用内置 Compose 编排运行 `maskd serve` + PostgreSQL 17：

```bash
export MASKD_MASTER_KEY="<32字节十六进制或高强度口令>"
export MASKD_ADMIN_BOOTSTRAP="<高强度管理员密码>"

# CPU (AVX2) 生产栈
docker compose -f deploy/docker-compose.yml up -d

# 或构建并运行统一 CUDA 镜像（支持 Tesla P4 sm_61 / L4 sm_89）
docker build -f deploy/Dockerfile.cuda -t maskd-opf-cuda:latest .
docker run --rm --gpus all --shm-size=256m \
  -v "$PWD/models/privacy-filter:/models:ro" \
  maskd-opf-cuda:latest bench \
  --model-dir /models \
  --worker-bin /usr/local/bin/opf-worker \
  --gguf privacy-filter-q8.gguf \
  --threads 1 --normal-workers 1 --bulk-workers 0
```

> **提示**：对外暴露 `serve` 模式前，请挂载 `./models/privacy-filter` 到 `/models/privacy-filter`（或在 `configs/serve.docker.yaml` 中将 `inference.enabled` 设为 `false` 使用纯规则模式），并配置原生 TLS（`tls_cert_file` / `tls_key_file`）或前置 HTTPS 边缘代理。

### 方式三：从源码构建

前置依赖：Rust `1.100+`（Edition 2024）、CMake `3.16+`、C++17 编译器、OpenSSL 开发头文件（`libssl-dev`）与 `git`。

```bash
# 1. 构建 C++ OPF 推理 Worker（可选，CPU AVX2+FMA）
cmake -B worker/opf-worker/build -S worker/opf-worker -DCMAKE_BUILD_TYPE=Release
cmake --build worker/opf-worker/build --target opf-worker -j "$(nproc)"

# 2. 构建 release 版 maskd 二进制
cargo build --release --bin maskd

# 3. 拉取 OPF 权重（可选）并离线校验示例配置
./target/release/maskd model pull --out-dir ./models/privacy-filter --quant q8
./target/release/maskd check-config --config ./configs/local.example.yaml
./target/release/maskd check-config --config ./configs/serve.example.yaml

# 4. 启动本地模式
export MASKD_ADMIN_BOOTSTRAP="dev-admin-password"
export LD_LIBRARY_PATH="$PWD/worker/opf-worker/build/third_party/privacy-filter.cpp/ggml/src:$PWD/worker/opf-worker/build/third_party/privacy-filter.cpp/ggml/src/ggml-cpu:$PWD/worker/opf-worker/build/_deps/privacy_filter_cpp-build/ggml/src:$PWD/worker/opf-worker/build/_deps/privacy_filter_cpp-build/ggml/src/ggml-cpu"
./target/release/maskd local --config ./configs/local.example.yaml
```

<details>
<summary>可选：重新构建内置 WASM 管理台或全平台原生桌面安装包</summary>

```bash
# 构建内置 Web WASM 管理控制台
rustup target add wasm32-unknown-unknown
cargo install wasm-bindgen-cli
./scripts/build-ui.sh
cargo build --release --bin maskd

# 构建原生 Dioxus 0.7 桌面端安装包（.msi/.exe, .dmg, .deb/.AppImage）
./scripts/build-desktop.sh     # macOS (.dmg) / Linux (.deb, .AppImage)
# .\scripts\build-desktop.ps1  # Windows (.msi, .exe)
```

</details>

---

## 客户端与 AI 编程助手接入

### 兼容性矩阵

`maskd` 默认采用 **New API 风格统一根前缀路由**：所有协议端点共存于同一根地址（`http://127.0.0.1:8787`），同时支持在同一前缀下按协议独立指向不同上游与策略。

| 客户端 / 编程助手 | 协议与传输特性 | 验证状态 | 默认本地 Base URL |
|---|---|---|---|
| **Claude Code** (`2.1.332`) | Anthropic `/v1/messages` SSE、`Read` 工具、`thinking` 签名回放、遥测静默接收 | 真实端到端通过（规则与 OPF `Q8_0`，零泄露） | `http://127.0.0.1:8787` |
| **Codex CLI** (`0.164.0`) | OpenAI Responses WebSocket & HTTP SSE、`zstd`、`apply_patch`、`exec_command` | 真实端到端通过（WS 与 HTTP，零泄露） | `http://127.0.0.1:8787/v1` |
| **Gemini 客户端 / SDK** | Gemini Native `:generateContent`、`:streamGenerateContent`（SSE 与 JSON 数组）、`:countTokens` | 集成测试通过（零泄露） | `http://127.0.0.1:8787` |
| **OpenCode / Aider / Cline / Roo Code** | OpenAI Chat / Anthropic SSE（`reasoning`、`refusal`、`tool_calls`） | 集成测试通过（零泄露） | `http://127.0.0.1:8787/v1` |
| **Cursor IDE** | HTTPS 云端网关路由（`api2.cursor.sh`） | 需部署带 TLS 的 `serve` 端点 | 部署 `maskd serve` + TLS |

### 进程内宿主接入（Node-API，无需监听端口）

如果宿主自己产生模型请求（例如 Electron 编程助手、SDK 桥接层），可以把同一套引擎直接跑在宿主
进程里，而不必把 base URL 指向代理。`maskd-napi` 插件通过 `maskd-engine` 暴露 `maskBody` /
`openRestorer` / `restoreBody`：脱敏与流式还原都不需要端口、子进程或管理控制台。神经检测同样可用：
引擎驱动与代理相同的隔离 `opf-worker`，把就绪状态（`missing_model`、`missing_worker`、
`starting`、`ready`、`unsupported_platform`）如实上报而不是让整个引擎失败，在 worker 就绪前
保持规则检测。worker 本身仅支持 POSIX，因此原生 Windows 上为纯规则模式。详见
[docs/napi-integration.md](docs/napi-integration.md)。

### 客户端配置示例

**Claude Code / Anthropic SDK：**
```bash
export ANTHROPIC_BASE_URL=http://127.0.0.1:8787
```

**Codex CLI（`~/.codex/config.toml`）：**
```toml
model = "gpt-5.2-codex"
model_provider = "maskd"

[model_providers.maskd]
name = "maskd Local Privacy Proxy"
base_url = "http://127.0.0.1:8787/v1"
env_key = "OPENAI_API_KEY"
wire_api = "responses"
```

**Gemini Native SDK / CLI：**
```bash
export GEMINI_API_BASE_URL=http://127.0.0.1:8787
```

**OpenAI 兼容客户端（OpenCode / Aider / Cline / Roo Code）：**
```bash
export OPENAI_BASE_URL=http://127.0.0.1:8787/v1
```

**管理控制台**：浏览器访问 `http://127.0.0.1:8788`（`local` 模式）或 `http://127.0.0.1:9090`（`serve` 模式），使用 `admin` 与 `MASKD_ADMIN_BOOTSTRAP` 登录；本机桌面端 `maskd-desktop` 启动后自动直连免登录。

---

## 配置说明

[`configs/`](configs/) 目录内置 3 份经过校验的开箱配置模板：

| 文件 | 模式 | 存储 | 适用场景 |
|---|---|---|---|
| [`configs/local.example.yaml`](configs/local.example.yaml) | `local` | SQLite WAL | 个人开发机搭配 Claude Code、Codex CLI、Gemini、OpenCode |
| [`configs/serve.example.yaml`](configs/serve.example.yaml) | `serve` | PostgreSQL 17 | 多租户企业生产网关（白名单 Key、高并发、RBAC） |
| [`configs/serve.docker.yaml`](configs/serve.docker.yaml) | `serve` | PostgreSQL 17 | 配合 `deploy/docker-compose.yml` 容器化部署 |

上线前可随时离线校验任意 YAML 配置文件：

```bash
maskd check-config --config /etc/maskd/config.yaml
```

### 上游 SNI / IP 分离（`upstream.resolve`）

指定上游域名直连固定 IPv4/IPv6 地址，同时保留原始 HTTP `Host`、TLS SNI 与证书校验：

```yaml
upstream:
  base_url: https://llm.example.com
  resolve:
    llm.example.com: 192.0.2.10
```

### 受信任反向代理客户端 IP 透传

客户端 IP 透传**默认关闭**。如需向上游传递真实客户端地址，请开启 `forward_client_ip` 并配置可信代理网段：

```yaml
upstream:
  forward_client_ip: true
  trusted_proxies:
    - 192.0.2.10/32
    - 2001:db8:1::/48
```

### 实体级策略与处置动作

可通过控制台的「策略 · 可视化编辑」界面在线调整并原子热发布，也可直接编辑 YAML：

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

支持的 17 类实体标签：`PERSON`、`PHONE`、`EMAIL`、`ADDRESS`、`ID_CARD`、`BANK_CARD`、`CREDIT_CODE`、`PLATE`、`PASSPORT`、`ACCOUNT`、`URL`、`IP`、`MAC`、`PATH`、`DATE`、`SECRET`、`CUSTOM`。

---

## CLI 与 HTTP 端点

### CLI 子命令

| 命令 | 说明 |
|---|---|
| `maskd local [--config <path>] [--upstream <url>] [--enable-opf \| --no-opf]` | 启动本地透明代理（`127.0.0.1:8787`）与管理控制台（`127.0.0.1:8788`），自动生成 `0600` 本地主密钥 |
| `maskd serve --config <path>` | 启动生产网关模式，强制要求配置 `MASKD_MASTER_KEY`（或 `session.master_key_file`） |
| `maskd model pull [--out-dir <dir>] [--quant q8\|f16]` | 下载并校验 OpenAI Privacy Filter 分词器、校准参数与 GGUF 权重 |
| `maskd check-config --config <path>` | 离线校验 YAML 架构、路由冲突、内存预算、TLS 证书对及 `upstream.resolve` |
| `maskd bench [--skip-opf] [--model-dir <dir>] [--worker-bin <path>]` | 运行 L0–L5 吞吐量、缓存、流式还原与 Fail-Closed 压测套件 |
| `maskd admin --config <path> add-key --key <k> --subject <s>` | 录入受保护 API Key 单向 HMAC 指纹（用于 `key_allowlist` 模式） |
| `maskd admin --config <path> delete-key --id <uuid>` | 删除指定 API Key 选择器并立即生效 |
| `maskd admin --config <path> create-user --username <u> --password <p>` | 创建管理台用户（`admin` / `operator` / `viewer`） |
| `maskd admin --config <path> backup --out <path>` | 导出一致性 SQLite 备份文件 |

### HTTP 端点

| 入口面 | 端点 | 说明 |
|---|---|---|
| **统一代理根前缀** | `/v1/chat/completions`、`/v1/responses`（HTTP & WS）、`/v1/messages`、`/v1beta/models/*`、`/v1/models/*` | New API 风格多协议同前缀共存反向代理路由 |
| **独立工具 API** | `POST /v1/detect`、`POST /v1/mask`、`POST /v1/unmask` | 独立检测、会话脱敏与可逆还原接口 |
| **健康探针** | `GET /healthz`、`GET /readyz` | 存活与就绪探针（校验存储连通性与 OPF Worker 健康状态） |
| **管理与观测** | `GET /metrics`、`/admin/v1/*`、`/` | Prometheus 指标、鉴权管理 REST API 与内置 MD3 WASM 控制台 |

---

## 系统架构

```mermaid
flowchart LR
  Client["AI 编程助手 / SDK 客户端"] -->|"HTTP/2, TLS, Zstd/Br/Gzip, WS"| Proxy["maskd-proxy (Axum + Fail-Closed 路由)"]
  Proxy -->|"key_allowlist / 受控透传"| Bypass["零拷贝直通"]
  Proxy --> Resolver["会话、配额与协议路由解析"]
  Resolver --> Pipeline["DetectionPipeline (spawn_blocking 规则 + RuleCache || OPF)"]
  Pipeline --> Rules["CN / Common / Secrets / Dict"]
  Pipeline --> OPF["maskd-detect-opf (/dev/shm + moka + Viterbi)"]
  OPF <-->|"UDS + POSIX SHM"| Worker["opf-worker (C++17 CPU AVX2 / CUDA)"]
  Pipeline --> Vault["maskd-vault (AES-256-GCM + EntityAction)"]
  Vault --> Store["maskd-store (SQLite WAL / PostgreSQL 17)"]
  Vault --> Splicer["maskd-protocol 全字段字节跨度拼接"]
  Splicer --> Upstream["Anthropic / OpenAI / Gemini / 统一网关"]
  Upstream --> Restorer["memchr StreamRestorer (SSE / JSON 数组 / WS)"]
  Restorer --> Client
  Admin["Web 控制台 / 原生桌面端"] <--> AdminAPI["maskd-admin-api + 内置 WASM UI + /metrics"]
```

---

## 性能亮点

以下为 Release 版本在本地工作站、NVIDIA Tesla P4 CUDA 与 AWS EC2 `c5.large`（2 vCPU / 4 GiB RAM）上的实测摘要：

| 压测场景 | 测试环境 | 吞吐量 | 延迟与稳定性 |
|---|---|---:|---|
| **零拷贝 Bypass**（TLS 回环，c=32） | EC2 `c5.large` (2 vCPU) | `10,196 req/s` | `P95 = 4.94 ms`，0 错误（`81,583` 请求） |
| **受保护流式 SSE**（2 KiB，24 事件，规则+还原，c=100） | EC2 `c5.large` (2 vCPU) | `1,689 req/s` (`184k tok/s`) | `P95 = 71.27 ms`，0 错误（`13,625` 请求） |
| **受保护流式 SSE**（Anthropic 2 KiB，50 SSE，热缓存，c=32） | Xeon E5-2696 v3 | `717.6 req/s` (`35.9k ev/s`) | `P50 = 44.09 ms`，`P95 = 45.64 ms` |
| **OPF `Q8_0` 神经推理**（1,041 tokens 冷/热缓存） | Tesla P4 CUDA (`sm_61`) | `3,567 tok/s` 冷启动 | `291.8 ms` 冷 / `13 µs` 热 `UnitCache` |
| **OPF `Q8_0` 神经推理**（1,041 tokens 冷/热缓存） | Xeon E5-2696 v3 AVX2 | `2,255 tok/s` 冷启动 | `461.7 ms` 冷 / `17 µs` 热 `UnitCache` |
| **公网 HTTPS 真实长稳压测**（10 分钟，295 流） | EC2 `c5.large` + SQLite | `62.7 tok/s` (`37,760` tok) | `62.0–63.4 MiB` RSS，0 错误，0 重启 |

完整基准测试方法论与硬件明细请参阅 [docs/benchmarks.md](docs/benchmarks.md)。

---

## 安全与社区

- **安全策略与生产加固**：[SECURITY.md](SECURITY.md)
- **更新日志**：[CHANGELOG.md](CHANGELOG.md)
- **贡献指南**：[CONTRIBUTING.md](CONTRIBUTING.md)
- **行为准则**：[CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)
- **开源许可**：[Apache License 2.0](LICENSE)
