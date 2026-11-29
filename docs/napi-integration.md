# In-process integration (napi)

`maskd` normally runs as a reverse proxy: clients point their base URL at it and it rewrites the
wire bytes. Some hosts cannot do that — an Electron coding harness, an SDK bridge, a browser
extension backend — because the traffic is produced by their own HTTP client, they refuse to open a
listener, or they must not start a second process.

For those hosts the repository ships an **in-process engine**:

| Crate | Role |
|---|---|
| [`crates/maskd-engine`](../crates/maskd-engine) | Pure Rust facade: open the vault, mask a request body, restore a response, update the policy, read counters. |
| [`crates/maskd-napi`](../crates/maskd-napi) | Node-API bindings over that facade (its own workspace, `panic = "unwind"`). |

Neither crate reimplements wire handling. Request extraction, JSON byte-span splicing, signed-block
handling, and per-protocol SSE restoration come from `maskd-protocol`; alias convergence, literal
escaping, entity actions, and session key material come from `maskd-vault`. An in-process host
therefore inherits the proxy's exact masking semantics.

## Build

The workspace sets `rust-version = "1.100"` and `panic = "abort"`, which an addon loaded into a
long-lived host cannot use. The addon is its own workspace at `crates/maskd-napi` with
`panic = "unwind"`, so build it separately:

```powershell
./scripts/build-napi.ps1 -OutDir ./native
```

```bash
./scripts/build-napi.sh --out-dir ./native
```

Both scripts resolve the host triple, build with the nightly toolchain by default, and rename the
artifact to Node's `<name>.<platform>-<arch>.node` convention (`maskd_napi.win32-x64.node`).

## API

```ts
const engine = MaskdEngine.open({
  dataDir: 'C:/Users/me/.dsh/maskd',
  policyJson: JSON.stringify({ entity_actions: { SECRET: 'block' } }),
})

const masked = await engine.maskBody('openai_chat', requestBytes, sessionId, /* streamHint */ false)
// masked.body          rewritten request bytes
// masked.spans         replaced spans
// masked.categories    { PHONE: 2 }
// masked.restoreToken  required by the response side

const restorer = engine.openRestorer(masked.restoreToken, 'openai_chat', /* geminiJsonArray */ false)
restorer.push(chunk)   // -> bytes that are safe to forward now
restorer.finish()      // -> holdback flushed at end of stream

// Non-streaming responses go through restoreBody(token, protocol, bytes) instead.
```

Helpers: `classifyRequest(method, path)`, `isGeminiJsonArray(url)`, `protocols()`,
`categoryTag(name)`.

### Restore tokens

`maskBody` returns one token per request and keeps the request's alias map until the response is
consumed. `openRestorer` / `restoreBody` consume it; `releaseRestore` drops it when the upstream
call fails or is aborted. Tokens expire after five minutes and the registry evicts the oldest past
`maxPendingRestores` (default 1024). A host that never consumes or releases tokens leaks memory —
`pendingRestores()` exists to catch exactly that.

## Threading and failure isolation

- Masking and detection run on a dedicated two-thread Tokio runtime, driven from Node's libuv pool
  through `AsyncTask`. The host's JavaScript event loop is never blocked.
- Streaming restoration is bounded per-chunk work and stays synchronous.
- The crate builds with `panic = "unwind"` and converts panics into thrown JavaScript errors, so a
  defect cannot take the host process down.

## Storage layout

`dataDir` receives `core.db` (sessions and vault), `stats.db`, and a `keyring` file created with
`0600`. Keeping the directory stable across restarts preserves alias continuity; deleting it makes
previously issued aliases unrestorable.

## Neural detection (OPF)

The in-process engine can drive the same isolated `opf-worker` the proxy uses, so the
ML detector works without a listener:

```ts
const engine = MaskdEngine.open({
  dataDir,
  inferenceJson: JSON.stringify({
    enabled: true,
    model_dir: `${dataDir}/models/privacy-filter`,
    worker_bin: `${dataDir}/bin/opf-worker`,
    device: 'auto',          // auto | cpu | cuda (cuda needs a worker built with OPF_CUDA=ON)
    normal_workers: 1,
    bulk_workers: 1,
    threads_per_worker: 8,
  }),
})
JSON.parse(engine.opfStatus())   // { state, reason, device, workers, model_dir, missing, ... }
```

`opfStatus()` states and what a host should do with them:

| State | Meaning | Host action |
|---|---|---|
| `disabled` | `inference.enabled` is false | nothing |
| `starting` | worker pool spawned, model still loading | poll `refreshOpfHealth()`, show progress |
| `ready` | the pool answered a probe | show counters |
| `degraded` | loaded but unhealthy (worker died, probe timed out) | show the reason; the pool respawns on demand |
| `missing_model` | required files absent; `missing` lists them | offer a model download |
| `missing_worker` | `worker_bin` not found | point the user at the build script |
| `unsupported_platform` | no shared-memory transport on this target | explain the platform limit |
| `failed` | load error, message verbatim | surface it |

Two rules make this safe for a long-lived host:

- **Opening never fails because of the detector.** A missing model or an unsupported
  platform leaves the engine in rules-only mode and records the reason, so request
  masking keeps working.
- **The policy gate follows the loaded detector.** The engine sets
  `policy.enable_opf = <detector loaded>`. If it set the gate for a detector that is
  not there, every request would fail with `maskd_detect_unavailable`; instead a host
  that turns OPF on without a model simply keeps rules-only detection.

`configureInference(json)` swaps the detector in place: the previous pool is dropped
(workers exit) and a new one spawns off the JavaScript thread. `stats()` then reports
`opfEnabled`, `opfState`, `opfTokens`, `opfForwardTokens`, `opfCacheHits`, `opfErrors`,
and `opfRespawns`.

### Model provisioning

`maskd model pull` remains the CLI path. Hosts may instead download the four files
from the pinned revisions listed in `crates/maskd-cli` (or in the DSH plugin's
`model.js`), then check readiness with `inspectModel(dir, ggufFilename)` — it reports
present/missing names and byte counts without loading the tokenizer.

### Platform transports

The worker's wire protocol is identical everywhere: a fixed-size shared window slot plus
32-byte control frames over a byte stream. Only the primitives differ, and both sides are
abstracted (`worker/opf-worker/src/platform.hpp`, `crates/maskd-detect-opf/src/shm_client.rs`):

| Platform | Window buffer | Control channel |
|---|---|---|
| Linux, macOS, WSL2 | POSIX shared memory (`/dev/shm`, `$TMPDIR`) | Unix domain socket |
| Windows | named shared memory (`Local\maskd_opf_*`) | named pipe (`\\.\pipe\maskd_opf_*`) |

The Windows worker is `opf-worker.exe` plus the GGML runtime DLLs. Build it with
`scripts/build-opf-worker.ps1`; on Linux/macOS use `scripts/build-opf-worker.sh`. The MSVC
build of `privacy-filter.cpp` needs two fixes, applied by the script and recorded in
`worker/opf-worker/patches/msvc-cmake.patch`.

`opfStatus()` reports `unsupported_platform` only for targets that have neither transport
(no current desktop target).

## Limits

- **No HTTP surface.** No proxy listener, admin API, Prometheus endpoint, or PostgreSQL store.
- **No lineage persistence.** `previous_response_id` / continuation-token lineage is not committed.
  A host that replays full conversation history each turn re-masks it, which yields the same aliases.
- **Signed thinking blocks.** Anthropic `thinking` blocks and Gemini `thoughtSignature` parts that
  this engine did not itself commit cannot be replay-verified. The engine drops the block (Anthropic)
  or just the signature (Gemini) and counts `thinkingDropped`, instead of forwarding an unverifiable
  signed block with plaintext.
- **Blocked entities.** A `block` entity action fails the call with `EngineError::Blocked`; the host
  must not dispatch the request.

## Host recipe (what the DSH plugin does)

1. Stamp a one-off nonce header on the outbound request for protected providers, keyed to the
   session, from the host's request-preparation hook.
2. In the host's transport wrapper, read and remove that nonce, classify the path, call `maskBody`,
   and dispatch the rewritten bytes.
3. For `text/event-stream`, pipe the body through a `TransformStream` that calls `push`/`finish`;
   for JSON, call `restoreBody`. Remove `content-length` and `content-encoding` from the rebuilt
   response.
4. Fail open: forward the original bytes on any defect and count it.

## Tests

```bash
cargo +nightly test -p maskd-engine
cd crates/maskd-napi && cargo +nightly build --release && node test/smoke.mjs
```
