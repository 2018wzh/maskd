//! Unified SQL DDL definitions for SQLite (local/embedded) and PostgreSQL (serve/clustered).

pub const SQLITE_CORE_DDL: &str = r#"
CREATE TABLE IF NOT EXISTS key_selectors (
    id TEXT PRIMARY KEY,
    key_id TEXT NOT NULL,
    key_hmac BLOB NOT NULL UNIQUE,
    subject_id TEXT NOT NULL,
    label TEXT NOT NULL,
    enabled INTEGER NOT NULL,
    policy_name TEXT NOT NULL,
    daily_token_quota INTEGER,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS config_revisions (
    revision INTEGER PRIMARY KEY AUTOINCREMENT,
    yaml_body TEXT NOT NULL,
    sha256_hex TEXT NOT NULL,
    published_by TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
    session_id TEXT PRIMARY KEY,
    subject_id TEXT NOT NULL,
    upstream_id TEXT NOT NULL,
    session_hash BLOB NOT NULL,
    generation INTEGER NOT NULL DEFAULT 1,
    wrapped_dek_key_id TEXT NOT NULL,
    wrapped_dek_nonce BLOB NOT NULL,
    wrapped_dek_ct BLOB NOT NULL,
    idle_expires_at TEXT NOT NULL,
    abs_expires_at TEXT NOT NULL,
    revoked INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    last_active_at TEXT NOT NULL,
    UNIQUE(subject_id, upstream_id, session_hash)
);

CREATE TABLE IF NOT EXISTS vault_entries (
    entry_id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL REFERENCES sessions(session_id) ON DELETE CASCADE,
    orig_hmac BLOB NOT NULL,
    alias TEXT NOT NULL,
    entity_type TEXT NOT NULL,
    is_literal_escape INTEGER NOT NULL DEFAULT 0,
    nonce BLOB NOT NULL,
    ciphertext BLOB NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE(session_id, orig_hmac),
    UNIQUE(session_id, alias)
);

CREATE TABLE IF NOT EXISTS requests (
    request_id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL,
    session_generation INTEGER NOT NULL,
    subject_id TEXT NOT NULL,
    protocol TEXT NOT NULL,
    config_revision INTEGER NOT NULL,
    manifest_digest BLOB NOT NULL,
    scanned_text_bytes INTEGER NOT NULL,
    opaque_bytes INTEGER NOT NULL,
    media_bytes INTEGER NOT NULL,
    external_ref_count INTEGER NOT NULL,
    coverage_status TEXT NOT NULL,
    outcome TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS request_entries (
    request_id TEXT NOT NULL,
    entry_id TEXT NOT NULL,
    PRIMARY KEY(request_id, entry_id)
);

CREATE TABLE IF NOT EXISTS upstream_objects (
    object_id TEXT NOT NULL,
    object_kind TEXT NOT NULL,
    subject_id TEXT NOT NULL,
    session_id TEXT NOT NULL,
    session_generation INTEGER NOT NULL,
    upstream_id TEXT NOT NULL,
    parent_object_id TEXT,
    fingerprint BLOB NOT NULL,
    nonce BLOB NOT NULL,
    ciphertext BLOB NOT NULL,
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY(object_kind, object_id, subject_id, upstream_id)
);

CREATE TABLE IF NOT EXISTS object_entries (
    object_kind TEXT NOT NULL,
    object_id TEXT NOT NULL,
    subject_id TEXT NOT NULL,
    upstream_id TEXT NOT NULL,
    entry_id TEXT NOT NULL,
    PRIMARY KEY(object_kind, object_id, subject_id, upstream_id, entry_id)
);

CREATE TABLE IF NOT EXISTS request_leases (
    lease_id TEXT PRIMARY KEY,
    boot_id TEXT NOT NULL,
    session_id TEXT NOT NULL,
    session_generation INTEGER NOT NULL,
    acquired_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS admin_users (
    username TEXT PRIMARY KEY,
    role TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS admin_sessions (
    token_hash BLOB PRIMARY KEY,
    username TEXT NOT NULL,
    role TEXT NOT NULL,
    csrf_token TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    revoked INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS audit_events (
    event_id TEXT PRIMARY KEY,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    target_id TEXT NOT NULL,
    revision INTEGER,
    outcome TEXT NOT NULL,
    metadata_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS maintenance_jobs (
    job_id TEXT PRIMARY KEY,
    job_kind TEXT NOT NULL,
    cursor_state TEXT NOT NULL,
    status TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS daily_quotas (
    subject_id TEXT NOT NULL,
    day_key INTEGER NOT NULL,
    tokens_used INTEGER NOT NULL,
    PRIMARY KEY(subject_id, day_key)
);
"#;

pub const SQLITE_STATS_DDL: &str = r#"
CREATE TABLE IF NOT EXISTS daily_quotas (
    subject_id TEXT NOT NULL,
    day_key INTEGER NOT NULL,
    tokens_used BIGINT NOT NULL,
    PRIMARY KEY(subject_id, day_key)
);

CREATE TABLE IF NOT EXISTS request_stats (
    request_id TEXT PRIMARY KEY,
    protocol TEXT NOT NULL,
    outcome TEXT NOT NULL,
    coverage_status TEXT NOT NULL,
    scanned_text_bytes INTEGER NOT NULL,
    opaque_bytes INTEGER NOT NULL,
    media_bytes INTEGER NOT NULL,
    external_ref_count INTEGER NOT NULL,
    redaction_count INTEGER NOT NULL,
    opf_tokens INTEGER NOT NULL,
    forward_tokens INTEGER NOT NULL,
    total_latency_us INTEGER NOT NULL,
    detect_latency_us INTEGER NOT NULL,
    store_latency_us INTEGER NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_request_stats_created ON request_stats(created_at DESC);
"#;

pub const POSTGRES_DDL: &str = r#"
CREATE TABLE IF NOT EXISTS key_selectors (
    id UUID PRIMARY KEY,
    key_id TEXT NOT NULL,
    key_hmac BYTEA NOT NULL UNIQUE,
    subject_id TEXT NOT NULL,
    label TEXT NOT NULL,
    enabled BOOLEAN NOT NULL,
    policy_name TEXT NOT NULL,
    daily_token_quota BIGINT,
    created_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS config_revisions (
    revision BIGSERIAL PRIMARY KEY,
    yaml_body TEXT NOT NULL,
    sha256_hex TEXT NOT NULL,
    published_by TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS sessions (
    session_id UUID PRIMARY KEY,
    subject_id TEXT NOT NULL,
    upstream_id TEXT NOT NULL,
    session_hash BYTEA NOT NULL,
    generation BIGINT NOT NULL DEFAULT 1,
    wrapped_dek_key_id TEXT NOT NULL,
    wrapped_dek_nonce BYTEA NOT NULL,
    wrapped_dek_ct BYTEA NOT NULL,
    idle_expires_at TIMESTAMPTZ NOT NULL,
    abs_expires_at TIMESTAMPTZ NOT NULL,
    revoked BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL,
    last_active_at TIMESTAMPTZ NOT NULL,
    UNIQUE(subject_id, upstream_id, session_hash)
);

CREATE TABLE IF NOT EXISTS vault_entries (
    entry_id UUID PRIMARY KEY,
    session_id UUID NOT NULL REFERENCES sessions(session_id) ON DELETE CASCADE,
    orig_hmac BYTEA NOT NULL,
    alias TEXT NOT NULL,
    entity_type TEXT NOT NULL,
    is_literal_escape BOOLEAN NOT NULL DEFAULT FALSE,
    nonce BYTEA NOT NULL,
    ciphertext BYTEA NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE(session_id, orig_hmac),
    UNIQUE(session_id, alias)
);

CREATE TABLE IF NOT EXISTS requests (
    request_id UUID PRIMARY KEY,
    session_id UUID NOT NULL,
    session_generation BIGINT NOT NULL,
    subject_id TEXT NOT NULL,
    protocol TEXT NOT NULL,
    config_revision BIGINT NOT NULL,
    manifest_digest BYTEA NOT NULL,
    scanned_text_bytes BIGINT NOT NULL,
    opaque_bytes BIGINT NOT NULL,
    media_bytes BIGINT NOT NULL,
    external_ref_count BIGINT NOT NULL,
    coverage_status TEXT NOT NULL,
    outcome TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS request_entries (
    request_id UUID NOT NULL,
    entry_id UUID NOT NULL,
    PRIMARY KEY(request_id, entry_id)
);

CREATE TABLE IF NOT EXISTS upstream_objects (
    object_id TEXT NOT NULL,
    object_kind TEXT NOT NULL,
    subject_id TEXT NOT NULL,
    session_id UUID NOT NULL,
    session_generation BIGINT NOT NULL,
    upstream_id TEXT NOT NULL,
    parent_object_id TEXT,
    fingerprint BYTEA NOT NULL,
    nonce BYTEA NOT NULL,
    ciphertext BYTEA NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY(object_kind, object_id, subject_id, upstream_id)
);

CREATE TABLE IF NOT EXISTS object_entries (
    object_kind TEXT NOT NULL,
    object_id TEXT NOT NULL,
    subject_id TEXT NOT NULL,
    upstream_id TEXT NOT NULL,
    entry_id UUID NOT NULL,
    PRIMARY KEY(object_kind, object_id, subject_id, upstream_id, entry_id)
);

CREATE TABLE IF NOT EXISTS request_leases (
    lease_id UUID PRIMARY KEY,
    boot_id TEXT NOT NULL,
    session_id UUID NOT NULL,
    session_generation BIGINT NOT NULL,
    acquired_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS admin_users (
    username TEXT PRIMARY KEY,
    role TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    enabled BOOLEAN NOT NULL DEFAULT TRUE
);

CREATE TABLE IF NOT EXISTS admin_sessions (
    token_hash BYTEA PRIMARY KEY,
    username TEXT NOT NULL,
    role TEXT NOT NULL,
    csrf_token TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    revoked BOOLEAN NOT NULL DEFAULT FALSE
);

CREATE TABLE IF NOT EXISTS audit_events (
    event_id UUID PRIMARY KEY,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    target_id TEXT NOT NULL,
    revision BIGINT,
    outcome TEXT NOT NULL,
    metadata_json TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS maintenance_jobs (
    job_id UUID PRIMARY KEY,
    job_kind TEXT NOT NULL,
    cursor_state TEXT NOT NULL,
    status TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS daily_quotas (
    subject_id TEXT NOT NULL,
    day_key INTEGER NOT NULL,
    tokens_used BIGINT NOT NULL,
    PRIMARY KEY(subject_id, day_key)
);

CREATE TABLE IF NOT EXISTS request_stats (
    request_id UUID PRIMARY KEY,
    protocol TEXT NOT NULL,
    outcome TEXT NOT NULL,
    coverage_status TEXT NOT NULL,
    scanned_text_bytes BIGINT NOT NULL,
    opaque_bytes BIGINT NOT NULL,
    media_bytes BIGINT NOT NULL,
    external_ref_count BIGINT NOT NULL,
    redaction_count BIGINT NOT NULL,
    opf_tokens BIGINT NOT NULL,
    forward_tokens BIGINT NOT NULL,
    total_latency_us BIGINT NOT NULL,
    detect_latency_us BIGINT NOT NULL,
    store_latency_us BIGINT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_pg_request_stats_created ON request_stats(created_at DESC);
"#;
