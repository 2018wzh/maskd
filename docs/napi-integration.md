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

## Limits

- **Rules only.** `enable_opf` is forced off: the neural detector needs the isolated C++ worker and
  GGUF weights, which an in-process host cannot provide. Chinese PII, global PII, secrets, and
  dictionary rules all run.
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
