/** Node-API bindings for maskd's in-process masking engine. */

export interface EngineOpenOptions {
  /** Directory holding the vault database, stats database, and keyring. */
  dataDir: string
  /** Vault subject used for session isolation; defaults to `dsh`. */
  subjectId?: string
  /** Upstream id used for session isolation; defaults to `dsh`. */
  upstreamId?: string
  /** Partial maskd policy JSON: detection toggles, entity actions, allowlist, dictionary. */
  policyJson?: string
  /** `streamingEscape` (default) or `bufferedValidate`. */
  toolArgsRestoreMode?: 'streamingEscape' | 'bufferedValidate'
  /** Outstanding restore tokens kept before the oldest is evicted. */
  maxPendingRestores?: number
  /** Idle session TTL in seconds. */
  sessionIdleTtlSecs?: number
  /** Absolute session TTL in seconds. */
  sessionAbsTtlSecs?: number
}

export interface MaskedBody {
  /** Rewritten request bytes; identical to the input when nothing matched. */
  body: Buffer
  /** Number of spans replaced. */
  spans: number
  /** Replaced spans per entity tag, for example `{ PHONE: 2 }`. */
  categories: Record<string, number>
  /** Consume with `openRestorer` (streaming) or `restoreBody` (JSON). */
  restoreToken: string
  /** Signed thinking blocks dropped because their replay could not be verified. */
  droppedThinking: number
}

export interface DetectedSpan {
  start: number
  end: number
  category: string
  confidence: number
}

export interface Stats {
  requestsMasked: number
  spansMasked: number
  maskErrors: number
  blocked: number
  thinkingDropped: number
  requestsSkipped: number
  restoreCalls: number
  restoreErrors: number
  restoreBytes: number
  bytesIn: number
  bytesOut: number
  p50MaskUs: number
  p95MaskUs: number
  categories: Record<string, number>
}

export type ProtocolName =
  | 'openai_chat'
  | 'openai_responses'
  | 'anthropic_messages'
  | 'gemini_native'

export declare class MaskdEngine {
  /** Open (or create) engine state under `options.dataDir`. Synchronous, local-state only. */
  static open(options: EngineOpenOptions): MaskdEngine
  /** Mask one provider request body. */
  maskBody(
    protocol: ProtocolName | string,
    body: Buffer | Uint8Array,
    sessionId: string,
    streamHint?: boolean,
  ): Promise<MaskedBody>
  /** Detect sensitive spans in plain text without masking. */
  detect(text: string, sessionId: string): Promise<DetectedSpan[]>
  /** Build the streaming restorer for one masked request's response. */
  openRestorer(restoreToken: string, protocol: ProtocolName | string, isGeminiJsonArray?: boolean): Restorer
  /** Restore a non-streaming JSON response body. */
  restoreBody(restoreToken: string, protocol: ProtocolName | string, body: Buffer | Uint8Array): Buffer
  /** Drop a token whose response will not be restored. */
  releaseRestore(restoreToken: string): void
  /** Outstanding restore tokens; a rising count across settled requests is a leak. */
  pendingRestores(): number
  /** Replace the active policy. */
  updatePolicy(policyJson: string): void
  /** Current counters. */
  stats(): Stats
  /** Mark the handle closed; later calls throw. */
  close(): void
}

export declare class Restorer {
  /** Feed one upstream chunk; returns the bytes safe to forward now. */
  push(chunk: Buffer | Uint8Array): Buffer
  /** Flush the placeholder holdback at end of stream. */
  finish(): Buffer
  /** Bytes held back waiting for a placeholder to complete. */
  bufferedBytes(): number
  /** Release the Rust-side restorer. */
  dispose(): void
}

/** Classify one provider request by HTTP method and path. */
export declare function classifyRequest(method: string, path: string): ProtocolName | null
/** Whether a Gemini streaming URL answers with a JSON array rather than SSE. */
export declare function isGeminiJsonArray(path: string): boolean
/** Supported protocol names. */
export declare function protocols(): string[]
/** Normalize an entity tag (`phone` to `PHONE`). */
export declare function categoryTag(name: string): string | null
/** Absolute path of the loaded addon, for diagnostics. */
export declare const addonPath: string
