# maskd Benchmarks

This document records end-to-end throughput, latency, memory footprint, and ML inference measurements across local hardware, containerized CUDA, and cloud deployments.

## Reproducing Benchmarks

Run the built-in L0–L5 benchmark and fail-closed verification suite directly with `maskd bench`:

```bash
# Rules-only (no OPF worker required)
maskd bench --skip-opf

# With CPU OPF worker (Q8_0)
maskd bench \
  --model-dir ./models/privacy-filter \
  --worker-bin ./worker/opf-worker/build/opf-worker \
  --gguf privacy-filter-q8.gguf \
  --normal-workers 2 \
  --bulk-workers 1

# With unified CUDA container (Tesla P4 sm_61 / L4 sm_89)
docker run --rm --gpus all --shm-size=256m \
  -v "$PWD/models/privacy-filter:/models:ro" \
  maskd-opf-cuda:latest bench \
  --model-dir /models \
  --worker-bin /usr/local/bin/opf-worker \
  --gguf privacy-filter-q8.gguf \
  --threads 1 \
  --normal-workers 1 \
  --bulk-workers 0
```

---

## 1. Local `maskd bench` Suite (L0–L4)

**Environment:**
- **CPU Host:** Intel Xeon E5-2696 v3 @ 2.30 GHz (Haswell-EP AVX2/FMA, 64 GiB RAM)
- **GPU Container:** NVIDIA Tesla P4 (8 GiB VRAM, Pascal `sm_61`)
- **OPF Model:** `privacy-filter-q8.gguf` (`Q8_0`)

| Stage / Metric | Host CPU AVX2 (`2 norm + 1 bulk, 16t`, with RuleCache) | Unified Docker CUDA (`1 norm + 0 bulk, sm_61`, with RuleCache) |
|---|---|---|
| `[L0 Bypass]` (200 reqs) | `708 req/s` (`P50=358µs`, `P95=23,776µs`, `P99=89,971µs`) | `10,144 req/s` (`P50=321µs`, `P95=14,774µs`, `P99=15,015µs`) *(pre-RuleCache)* |
| `[L1 Pure Rules]` 1 KiB (500 iters) | `0.186 ms/req` (`5.3 MiB/s`, `36` hits) | `0.364 ms/req` (`2.7 MiB/s`, `36` hits) *(pre-RuleCache)* |
| `[L1 Pure Rules]` 32 KiB (50 iters) | `0.736 ms/req` (`42.4 MiB/s`, `1,131` hits) | `0.751 ms/req` (`41.6 MiB/s`) |
| `[L1 Pure Rules]` 128 KiB (50 iters) | `2.874 ms/req` (`43.5 MiB/s`, `4,521` hits) | `4.501 ms/req` (`27.8 MiB/s`) |
| `[L2 OPF SHM]` Cold 1,041 tokens | `461.72 ms` (`2,255 tok/s`, `120` spans) | `291.81 ms` (`3,567 tok/s`, `120` spans) |
| `[L2 OPF SHM]` Hot `UnitCache` | `17 µs` (`hits=1`) | `13 µs` |
| `[L4 100 Concurrent SSE Streams]` | `12,000` events in `622.22 ms` (`19,286 events/s`) | `12,000` events in `856.24 ms` (`14,015 events/s`) |

---

## 2. Multi-Protocol HTTP/SSE Proxy Throughput (`maskd serve`)

Measured on the same Xeon E5-2696 v3 / Tesla P4 hardware running `maskd serve` against a local mock upstream.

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

---

## 3. Synthetic TLS Throughput (SNI/IP Split + Client IP Forwarding)

All synthetic TLS workloads below use HTTP/1.1 over TLS on both hops, with SNI/IP split (`upstream.resolve`) and client IP forwarding (`upstream.forward_client_ip`) enabled, rule-based masking with warm `RuleCache`, and SQLite on `tmpfs`. Each protected request is 2,059 bytes and produces 24 SSE text events including a split placeholder verified end-to-end by the client. The complete restored text encodes to 109 output tokens per stream with [`o200k_base`](https://github.com/openai/tiktoken/blob/main/tiktoken_ext/openai_public.py).

Each stage includes a 1-second warmup. Throughput includes in-flight drain time; latency percentiles cover successful requests.

### 3.1 Cloud Deployment Host (EC2 `c5.large`, Rust 1.100.0)

Measured on AWS EC2 `c5.large` (2 vCPUs, Intel Xeon Platinum 8124M) where the `maskd` release instance shared both vCPUs with the loopback HTTPS mock and load generator. Active response stream limit: `100` (default).

| Workload | Concurrency | Send Window | Successful req/s | Output tokens/s | P95 Latency | Errors / Attempts |
|---|---:|---:|---:|---:|---:|---:|
| Model-list bypass, sweep peak | 32 | 8 s | 10,195.76 | — | 4.94 ms | 0 / 81,583 |
| Model-list bypass, repeat | 32 | 20 s | 9,969.73 | — | 5.07 ms | 0 / 199,417 |
| Model-list bypass | 128 | 8 s | 3,224.94 | — | 92.69 ms | 0 / 25,864 |
| Protected SSE, fastest error-free stage | 100 | 8 s | 1,689.30 | 184,134 | 71.27 ms | 0 / 13,625 |
| Protected SSE, repeat | 100 | 20 s | 1,670.00 | 182,030 | 71.38 ms | 0 / 33,483 |
| Protected SSE | 128 | 8 s | 2,089.13 | 227,715 | 71.87 ms | 562 / 17,414 (HTTP 429) |
| Protected SSE | 192 | 8 s | 2,385.09 | 259,975 | 93.86 ms | 14,841 / 34,066 (HTTP 429) |

### 3.2 WSL2 Loopback (AMD Ryzen AI 9 HX 370, Rust 1.100.0, 256-Stream Limit)

Measured on 2 pinned logical CPUs of an AMD Ryzen AI 9 HX 370 under WSL2, with the HTTPS mock and load generator on separate CPUs. Active response stream limit: `256`.

| Workload | Concurrency | Send Window | Successful req/s | Output tokens/s | P95 Latency | Errors / Attempts |
|---|---:|---:|---:|---:|---:|---:|
| Model-list bypass, sweep peak | 128 | 8 s | 6,515.63 | — | 31.60 ms | 0 / 52,256 |
| Model-list bypass, repeat | 128 | 20 s | 5,750.62 | — | 38.03 ms | 0 / 115,192 |
| Protected SSE, sweep peak | 128 | 8 s | 1,535.88 | 167,411 | 127.89 ms | 0 / 12,453 |
| Protected SSE, repeat | 128 | 20 s | 1,688.33 | 184,028 | 108.25 ms | 0 / 33,896 |
| Protected SSE | 256 | 8 s | 1,292.60 | 140,894 | 293.77 ms | 0 / 10,537 |
| Protected SSE | 384 | 8 s | 1,251.35 | 136,398 | 333.14 ms | 20,627 / 30,768 (HTTP 429) |

### 3.3 WSL2 Loopback (Default 100-Stream Limit)

Same hardware topology as 3.2 with the default limit of `100` active response streams (8-second measurement window).

| Workload | Concurrency | Successful req/s | P95 Latency | Errors / Attempts |
|---|---:|---:|---:|---:|
| Model-list bypass, peak | 64 | 8,003.5 | 12.96 ms | 0 / 64,086 |
| Protected SSE, fastest error-free stage | 96 | 1,715.4 | 68.22 ms | 0 / 13,809 |
| Protected SSE | 128 | 1,980.5 | 91.86 ms | 777 / 16,792 (HTTP 429) |
| Protected SSE | 192 | 1,423.4 | 133.75 ms | 31,451 / 42,938 (HTTP 429) |

At concurrency 96, the error-free protected stage delivered ~41,170 SSE events/s. Concurrency above 100 triggered backpressure (`HTTP 429`) as expected from `limits.max_active_response_streams: 100`.

---

## 4. End-to-End Public HTTPS Soak & Load Ramp (Live Upstream)

**Environment & Methodology:**
- **Relay:** AWS EC2 `c5.large` (2 vCPUs, 4 GiB RAM), SQLite store, rule-based masking, SNI/IP split enabled
- **Workload:** OpenAI Chat Completions SSE (`deepseek-v4-flash`, 128-token output cap, thinking disabled), measured from a remote Windows client over public HTTPS
- **Metric:** Output throughput equals the sum of provider-reported `usage.completion_tokens` across successful streams divided by wall time including stream drain

### 10-Minute Soak Stability

- **Duration:** `602.3 s` (including stream drain), 2 workers reusing HTTPS connections
- **Completion:** `295 / 295` streams succeeded with `x-maskd-coverage: checked` (`37,760` completion tokens, `62.7 tokens/s`)
- **Latency (`P50 / P95`):** First visible text `1.599 / 2.187 s`; full stream `2.718 / 4.090 s`
- **Memory & Stability:** `62.0–63.4 MiB` RSS across ten 1-minute samples, `0` restarts

### Concurrency Load Ramp (Public HTTPS)

| Public Route | Concurrency | Successful Streams | Completion Tokens | Output tokens/s | First Text P95 | Full Stream P95 |
|---|---:|---:|---:|---:|---:|---:|
| `maskd` | 1 | 8 / 8 | 1,024 | 46.8 | 2.319 s | 3.227 s |
| `maskd` | 2 | 8 / 8 | 1,024 | 69.5 | 4.128 s | 5.164 s |
| `maskd` | 4 | 8 / 8 | 1,024 | 142.6 | 2.652 s | 4.214 s |
| `maskd` | 8 | 8 / 8 | 1,024 | 230.0 | 2.497 s | 4.449 s |
| `maskd` | 16 | 16 / 16 | 2,048 | 429.3 | 3.599 s | 4.766 s |
| `maskd` | 32 | 32 / 32 | 4,096 | 784.2 | 3.515 s | 4.682 s |
| Direct Upstream (New API) | 32 | 32 / 32 | 4,096 | 658.3 | 3.403 s | 5.204 s |
