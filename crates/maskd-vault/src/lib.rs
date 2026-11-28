//! Session vault management, deterministic alias allocation, literal-escape anti-injection,
//! four pre-action persistent commit barriers, and L1 byte-budgeted hot caching.

pub mod restorer;

pub use restorer::{
    escape_json_string_interior, AuthorizedAliasEntry, AuthorizedRestoreMap, RestoreCapability,
    RestoreChannelMode, StreamRestorer,
};

use chrono::{Duration as ChronoDuration, Utc};
use maskd_core::{
    CoverageReport, CoverageStatus, DispatchTokenIssuer, EntityAction, EntityCategory,
    ExecutableRestorePolicy, MaskdError, PlaceholderConfig, PreparedDispatchToken, ProtocolKind,
    Result, ScanUnit, Span,
};
use maskd_crypto::{MasterKeyring, SessionKeyMaterial, WrappedDek};
use maskd_store::{
    MaskdStore, NewVaultEntry, RequestCommitInput, SessionDekUpdate, SessionRecord,
    UpstreamObjectRecord, VaultEntryRecord,
};
use moka::sync::Cache as MokaCache;
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::AtomicUsize;
use std::sync::Arc;
use uuid::Uuid;

#[derive(Clone, Debug)]
pub struct DecryptedEntry {
    pub entry_id: Uuid,
    pub orig_hmac: [u8; 32],
    pub alias: String,
    pub entity_type: String,
    pub is_literal_escape: bool,
    pub original_utf8: String,
}

#[derive(Clone)]
struct CachedSessionState {
    session: SessionRecord,
    _key_material: SessionKeyMaterial,
    by_orig_hmac: HashMap<[u8; 32], DecryptedEntry>,
    by_entry_id: HashMap<Uuid, DecryptedEntry>,
}

/// Active session handle bound to a verified subject, upstream, and generation fence.
#[derive(Clone)]
pub struct SessionHandle {
    pub session_id: Uuid,
    pub subject_id: String,
    pub upstream_id: String,
    pub generation: i64,
    pub key_material: SessionKeyMaterial,
}

/// One edited text unit ready for zero-copy byte-span reconstruction.
#[derive(Debug, Clone)]
pub struct MaskedUnitEdit {
    pub unit_id: usize,
    pub replacements: Vec<TextReplacement>,
}

#[derive(Debug, Clone)]
pub struct TextReplacement {
    pub start: usize,
    pub end: usize,
    pub alias: String,
}

/// Bundle returned after Pre-Dispatch Commit Barrier succeeds.
pub struct MaskedRequestBundle {
    pub request_id: Uuid,
    pub session: SessionHandle,
    pub edits: Vec<MaskedUnitEdit>,
    pub restore_map: AuthorizedRestoreMap,
    pub authorized_entry_ids: Vec<Uuid>,
    pub dispatch_token: PreparedDispatchToken,
    pub coverage: CoverageReport,
}

/// Dual-representation signed block persisted for safe client replay (e.g. Anthropic thinking + signature).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedBlockProjection {
    pub upstream_masked_json: String,
    pub client_restored_json: String,
}

#[derive(Clone)]
pub struct VaultService {
    store: MaskdStore,
    keyring: Arc<parking_lot_or_std::RwLock<MasterKeyring>>,
    keyring_file: Option<PathBuf>,
    issuer: DispatchTokenIssuer,
    session_cache: MokaCache<(Uuid, i64), Arc<CachedSessionState>>,
    placeholder_cfg: PlaceholderConfig,
    literal_re: Arc<Regex>,
    max_restored_response_bytes: usize,
    idle_ttl_secs: u64,
    executable_restore: ExecutableRestorePolicy,
    executable_restore_categories: Vec<EntityCategory>,
    allow_shell_restore: bool,
    max_executable_uses_per_alias: usize,
}

mod parking_lot_or_std {
    pub use std::sync::RwLock;
}

impl VaultService {
    pub fn new(
        store: MaskdStore,
        keyring: MasterKeyring,
        issuer: DispatchTokenIssuer,
        vault_cache_bytes: u64,
        placeholder_cfg: PlaceholderConfig,
    ) -> Self {
        let session_cache = MokaCache::builder()
            .max_capacity(vault_cache_bytes.max(1024 * 1024))
            .weigher(|_, v: &Arc<CachedSessionState>| -> u32 {
                let est: usize = v
                    .by_orig_hmac
                    .values()
                    .map(|e| e.original_utf8.len() + e.alias.len() + 128)
                    .sum();
                (est + 256).min(u32::MAX as usize) as u32
            })
            .build();
        let literal_re = Arc::new(build_literal_alias_regex(&placeholder_cfg));
        Self {
            store,
            keyring: Arc::new(parking_lot_or_std::RwLock::new(keyring)),
            keyring_file: None,
            issuer,
            session_cache,
            placeholder_cfg,
            literal_re,
            max_restored_response_bytes: 128 * 1024 * 1024,
            idle_ttl_secs: 24 * 3600,
            executable_restore: ExecutableRestorePolicy::DenyAll,
            executable_restore_categories: Vec::new(),
            allow_shell_restore: false,
            max_executable_uses_per_alias: 16,
        }
    }

    pub fn with_max_restore_bytes(mut self, bytes: usize) -> Self {
        self.max_restored_response_bytes = bytes.max(1024);
        self
    }

    pub fn with_keyring_file(mut self, path: Option<PathBuf>) -> Self {
        self.keyring_file = path;
        self
    }

    pub fn with_idle_ttl_secs(mut self, secs: u64) -> Self {
        self.idle_ttl_secs = secs.max(1);
        self
    }

    pub fn with_executable_restore_policy(
        mut self,
        policy: ExecutableRestorePolicy,
        categories: Vec<EntityCategory>,
        allow_shell_restore: bool,
        max_uses: usize,
    ) -> Self {
        self.executable_restore = policy;
        self.executable_restore_categories = categories;
        self.allow_shell_restore = allow_shell_restore;
        self.max_executable_uses_per_alias = max_uses;
        self
    }

    pub fn store(&self) -> &MaskdStore {
        &self.store
    }

    /// Durably rotate KEK:
    /// 1. Requires a configured durable keyring file so new keys survive restart.
    /// 2. Persists the updated keyring atomically to disk and verifies reload BEFORE activation.
    /// 3. Activates the new KEK in memory.
    /// 4. Transactionally rewraps all active sessions' DEKs onto the new KEK.
    pub async fn rotate_kek(&self, new_key_id: String, new_secret: [u8; 32]) -> Result<u64> {
        let Some(keyring_path) = &self.keyring_file else {
            return Err(MaskdError::BadRequest {
                code: "maskd_durable_keyring_required",
                message: "KEK rotation requires a durable versioned keyring provider (session.keyring_file or session.master_key_file)".into(),
                field_location: Some("session.keyring_file".into()),
            });
        };
        if new_key_id.trim().is_empty() {
            return Err(MaskdError::BadRequest {
                code: "maskd_invalid_kek_id",
                message: "new_key_id must not be empty".into(),
                field_location: Some("new_key_id".into()),
            });
        }

        // Prepare candidate keyring, persist atomically, and verify reload BEFORE activating.
        let (candidate_kr, dataset_uuid) = {
            let kr = self
                .keyring
                .read()
                .map_err(|_| MaskdError::Internal("keyring lock poisoned".into()))?;
            let mut next = kr.clone();
            next.rotate_kek(new_key_id.clone(), new_secret);
            (next, kr.dataset_uuid)
        };
        candidate_kr.save_to_file(keyring_path)?;
        let verified = MasterKeyring::load_from_file(dataset_uuid, keyring_path)?;
        if verified.active_key_id != new_key_id || !verified.has_key(&new_key_id) {
            return Err(MaskdError::ServiceUnavailable {
                code: "maskd_keyring_unavailable",
                message: "persisted keyring reload verification failed before activation".into(),
            });
        }

        {
            let mut kr = self
                .keyring
                .write()
                .map_err(|_| MaskdError::Internal("keyring lock poisoned".into()))?;
            *kr = verified.clone();
        }

        // Rewrap all active non-revoked sessions onto the new KEK transactionally.
        let sessions = self
            .store
            .list_active_sessions_for_rewrap(&new_key_id)
            .await?;
        if sessions.is_empty() {
            return Ok(0);
        }
        let mut updates = Vec::with_capacity(sessions.len());
        for s in sessions {
            let wrapped = WrappedDek {
                key_id: s.wrapped_dek_key_id,
                nonce: s.wrapped_dek_nonce,
                ciphertext: s.wrapped_dek_ct,
            };
            let rewrapped = verified.rewrap_session_dek(&s.subject_id, s.session_id, &wrapped)?;
            updates.push(SessionDekUpdate {
                session_id: s.session_id,
                wrapped_dek_key_id: rewrapped.key_id,
                wrapped_dek_nonce: rewrapped.nonce,
                wrapped_dek_ct: rewrapped.ciphertext,
            });
        }
        let migrated = self.store.rewrap_session_deks(updates).await?;
        Ok(migrated)
    }

    /// Revalidate session revocation, generation fence, and idle/absolute expiry in the durable store,
    /// renewing sliding idle expiry on success (used per WebSocket turn).
    pub async fn validate_and_renew_session(
        &self,
        session: &SessionHandle,
        idle_ttl_secs: u64,
    ) -> Result<()> {
        let res = self
            .store
            .validate_and_renew_session(session.session_id, session.generation, idle_ttl_secs)
            .await;
        if res.is_err() {
            self.session_cache
                .invalidate(&(session.session_id, session.generation));
        }
        res.map(|_| ())
    }

    pub fn selector_fingerprints(&self, raw_api_key: &str) -> Result<Vec<[u8; 32]>> {
        let kr = self
            .keyring
            .read()
            .map_err(|_| MaskdError::Internal("keyring lock poisoned".into()))?;
        Ok(kr
            .selector_fingerprints(raw_api_key)
            .into_iter()
            .map(|(_, h)| h)
            .collect())
    }

    pub fn active_selector_fingerprint(&self, raw_api_key: &str) -> Result<(String, [u8; 32])> {
        let kr = self
            .keyring
            .read()
            .map_err(|_| MaskdError::Internal("keyring lock poisoned".into()))?;
        Ok(kr.active_selector_fingerprint(raw_api_key))
    }

    /// Resolve or create a persistent encrypted session isolated by `(subject_id, upstream_id, session_selector)`.
    pub async fn open_session(
        &self,
        subject_id: &str,
        upstream_id: &str,
        session_selector: &str,
        idle_ttl_secs: u64,
        abs_ttl_secs: u64,
    ) -> Result<SessionHandle> {
        let session_hash: [u8; 32] = {
            let mut h = Sha256::new();
            h.update(b"maskd/v1/session-selector/");
            h.update(session_selector.as_bytes());
            h.finalize().into()
        };

        let now = Utc::now();
        let candidate_id = Uuid::new_v4();
        let (dataset_uuid, wrapped, mat) = {
            let kr = self
                .keyring
                .read()
                .map_err(|_| MaskdError::Internal("keyring lock poisoned".into()))?;
            let mat = SessionKeyMaterial::generate(kr.dataset_uuid, candidate_id);
            let wrapped = kr.wrap_session_dek(subject_id, candidate_id, mat.raw_dek())?;
            (kr.dataset_uuid, wrapped, mat)
        };

        let cand = SessionRecord {
            session_id: candidate_id,
            subject_id: subject_id.to_string(),
            upstream_id: upstream_id.to_string(),
            session_hash,
            generation: 1,
            wrapped_dek_key_id: wrapped.key_id,
            wrapped_dek_nonce: wrapped.nonce,
            wrapped_dek_ct: wrapped.ciphertext,
            idle_expires_at: now + ChronoDuration::seconds(idle_ttl_secs as i64),
            abs_expires_at: now + ChronoDuration::seconds(abs_ttl_secs as i64),
            revoked: false,
            created_at: now,
            last_active_at: now,
        };

        let rec = self.store.get_or_create_session(cand).await?;
        let key_material = if rec.session_id == candidate_id {
            let _ = dataset_uuid;
            mat
        } else {
            let kr = self
                .keyring
                .read()
                .map_err(|_| MaskdError::Internal("keyring lock poisoned".into()))?;
            let w = WrappedDek {
                key_id: rec.wrapped_dek_key_id.clone(),
                nonce: rec.wrapped_dek_nonce,
                ciphertext: rec.wrapped_dek_ct.clone(),
            };
            kr.unwrap_session_dek(&rec.subject_id, rec.session_id, &w)?
        };

        Ok(SessionHandle {
            session_id: rec.session_id,
            subject_id: rec.subject_id,
            upstream_id: rec.upstream_id,
            generation: rec.generation,
            key_material,
        })
    }

    /// Re-open an existing persistent session by `session_id` after verifying owner & TTL.
    pub async fn open_session_by_id(
        &self,
        session_id: Uuid,
        subject_id: &str,
        upstream_id: &str,
    ) -> Result<Option<SessionHandle>> {
        let Some(rec) = self.store.get_session_by_id(session_id).await? else {
            return Ok(None);
        };
        let now = Utc::now();
        if rec.revoked
            || rec.subject_id != subject_id
            || rec.upstream_id != upstream_id
            || now > rec.idle_expires_at
            || now > rec.abs_expires_at
        {
            return Ok(None);
        }
        let kr = self
            .keyring
            .read()
            .map_err(|_| MaskdError::Internal("keyring lock poisoned".into()))?;
        let w = WrappedDek {
            key_id: rec.wrapped_dek_key_id.clone(),
            nonce: rec.wrapped_dek_nonce,
            ciphertext: rec.wrapped_dek_ct.clone(),
        };
        let key_material = kr.unwrap_session_dek(&rec.subject_id, rec.session_id, &w)?;
        Ok(Some(SessionHandle {
            session_id: rec.session_id,
            subject_id: rec.subject_id,
            upstream_id: rec.upstream_id,
            generation: rec.generation,
            key_material,
        }))
    }

    /// Execute literal-escape guarding, deterministic alias assignment, atomic DB pre-dispatch
    /// commit barrier, and return `PreparedDispatchToken` + `AuthorizedRestoreMap`.
    #[allow(clippy::too_many_arguments)]
    pub async fn mask_and_commit(
        &self,
        request_id: Uuid,
        session: &SessionHandle,
        protocol: ProtocolKind,
        config_revision: i64,
        units: &[ScanUnit],
        detected_spans_per_unit: Vec<Vec<Span>>,
        inherited_entry_ids: Vec<Uuid>,
        coverage: CoverageReport,
    ) -> Result<MaskedRequestBundle> {
        static EMPTY_ACTIONS: std::sync::LazyLock<HashMap<EntityCategory, EntityAction>> =
            std::sync::LazyLock::new(HashMap::new);
        self.mask_and_commit_with_actions(
            request_id,
            session,
            protocol,
            config_revision,
            units,
            detected_spans_per_unit,
            inherited_entry_ids,
            coverage,
            &EMPTY_ACTIONS,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn mask_and_commit_with_actions(
        &self,
        request_id: Uuid,
        session: &SessionHandle,
        protocol: ProtocolKind,
        config_revision: i64,
        units: &[ScanUnit],
        detected_spans_per_unit: Vec<Vec<Span>>,
        inherited_entry_ids: Vec<Uuid>,
        mut coverage: CoverageReport,
        entity_actions: &HashMap<EntityCategory, EntityAction>,
    ) -> Result<MaskedRequestBundle> {
        // Load L1 session state or hydrate from store
        let state = self.load_or_hydrate_session_state(session).await?;

        let literal_re = &self.literal_re;
        let mut new_entries_by_hmac: HashMap<[u8; 32], NewVaultEntry> = HashMap::new();
        let mut authorized_existing_ids: HashSet<Uuid> =
            inherited_entry_ids.iter().copied().collect();
        let mut request_aliases: HashMap<String, AuthorizedAliasEntry> = HashMap::new();

        // Populate inherited entries into request restore map with capability separation
        for eid in &inherited_entry_ids {
            if let Some(ent) = state.by_entry_id.get(eid) {
                let cat = entity_category_from_tag(&ent.entity_type);
                request_aliases.insert(
                    ent.alias.clone(),
                    self.build_restore_entry(ent.original_utf8.clone(), cat, ent.is_literal_escape),
                );
            }
        }

        // Track existing aliases in session to detect ultra-rare hash collisions
        let mut known_aliases: HashMap<String, [u8; 32]> = state
            .by_orig_hmac
            .values()
            .map(|e| (e.alias.clone(), e.orig_hmac))
            .collect();

        let mut edits = Vec::with_capacity(units.len());
        let mut redaction_count = 0u64;

        for (unit, spans) in units.iter().zip(detected_spans_per_unit) {
            // Find any existing literal placeholder-like strings in user input to escape safely
            let mut literal_spans = Vec::new();
            for m in literal_re.find_iter(&unit.text) {
                literal_spans.push((m.start(), m.end()));
            }

            // Merge spans with literal-escape spans (literal escapes must not overlap)
            let merged = merge_with_literal_escapes(&spans, &literal_spans);
            let mut replacements = Vec::with_capacity(merged.len());

            for item in merged {
                let orig_slice = &unit.text[item.start..item.end];
                if orig_slice.is_empty() {
                    continue;
                }
                let entity_tag = if item.is_literal {
                    "LIT"
                } else {
                    item.category.as_tag()
                };

                if !item.is_literal {
                    match entity_actions.get(&item.category).copied().unwrap_or_default() {
                        EntityAction::Allow => continue,
                        EntityAction::Block => {
                            return Err(MaskdError::RewriteConflict(format!(
                                "blocked entity category {}",
                                item.category.as_tag()
                            )));
                        }
                        EntityAction::Redact => {
                            redaction_count += 1;
                            replacements.push(TextReplacement {
                                start: item.start,
                                end: item.end,
                                alias: format!("[REDACTED_{entity_tag}]"),
                            });
                            continue;
                        }
                        EntityAction::Hash => {
                            let hid = session.key_material.derive_alias_id(
                                entity_tag,
                                orig_slice.as_bytes(),
                                0,
                                8,
                            );
                            redaction_count += 1;
                            replacements.push(TextReplacement {
                                start: item.start,
                                end: item.end,
                                alias: format!("[{entity_tag}_#{hid}]"),
                            });
                            continue;
                        }
                        EntityAction::Pseudonymize => {}
                    }
                }

                let orig_hmac = session
                    .key_material
                    .original_hmac(entity_tag, orig_slice.as_bytes());

                let alias = if let Some(existing) = state.by_orig_hmac.get(&orig_hmac) {
                    authorized_existing_ids.insert(existing.entry_id);
                    let cat = entity_category_from_tag(&existing.entity_type);
                    request_aliases.insert(
                        existing.alias.clone(),
                        self.build_restore_entry(
                            existing.original_utf8.clone(),
                            cat,
                            existing.is_literal_escape,
                        ),
                    );
                    existing.alias.clone()
                } else if let Some(pending) = new_entries_by_hmac.get(&orig_hmac) {
                    pending.alias.clone()
                } else {
                    // Allocate new deterministic alias with collision probing
                    let mut attempt = 0u32;
                    let alias = loop {
                        let id_part = session.key_material.derive_alias_id(
                            entity_tag,
                            orig_slice.as_bytes(),
                            attempt,
                            self.placeholder_cfg.id_len,
                        );
                        let cand = format!(
                            "{}{}_{}{}",
                            self.placeholder_cfg.prefix,
                            entity_tag,
                            id_part,
                            self.placeholder_cfg.suffix
                        );
                        match known_aliases.get(&cand) {
                            Some(other_hmac) if *other_hmac != orig_hmac => {
                                attempt += 1;
                            }
                            _ => break cand,
                        }
                    };

                    let entry_id = Uuid::new_v4();
                    let (nonce, ciphertext) = session.key_material.encrypt_record(
                        &session.subject_id,
                        "vault_entry",
                        &entry_id.to_string(),
                        orig_slice.as_bytes(),
                    )?;
                    known_aliases.insert(alias.clone(), orig_hmac);
                    request_aliases.insert(
                        alias.clone(),
                        self.build_restore_entry(
                            orig_slice.to_string(),
                            item.category,
                            item.is_literal,
                        ),
                    );
                    new_entries_by_hmac.insert(
                        orig_hmac,
                        NewVaultEntry {
                            entry_id,
                            session_id: session.session_id,
                            orig_hmac,
                            alias: alias.clone(),
                            entity_type: entity_tag.to_string(),
                            is_literal_escape: item.is_literal,
                            nonce,
                            ciphertext,
                        },
                    );
                    alias
                };

                redaction_count += 1;
                replacements.push(TextReplacement {
                    start: item.start,
                    end: item.end,
                    alias,
                });
            }

            edits.push(MaskedUnitEdit {
                unit_id: unit.unit_id,
                replacements,
            });
        }

        coverage.redaction_count = redaction_count;
        let cov_status = coverage.status.unwrap_or(CoverageStatus::Checked);
        coverage.status = Some(cov_status);

        let manifest_digest = compute_manifest_digest(
            request_id,
            session.session_id,
            session.generation,
            units,
            &edits,
        );

        // Pre-Dispatch ACID Commit Barrier (with collision retry if concurrent writer used another alias)
        let commit_input = RequestCommitInput {
            request_id,
            session_id: session.session_id,
            session_generation: session.generation,
            subject_id: session.subject_id.clone(),
            protocol: protocol.as_str().to_string(),
            config_revision,
            manifest_digest,
            scanned_text_bytes: coverage.scanned_text_bytes,
            opaque_bytes: coverage.opaque_bytes,
            media_bytes: coverage.media_bytes,
            external_ref_count: coverage.external_reference_count,
            coverage_status: cov_status.as_str().to_string(),
            new_entries: new_entries_by_hmac.values().cloned().collect(),
            authorized_existing_entry_ids: authorized_existing_ids.iter().copied().collect(),
            renew_idle_ttl_secs: self.idle_ttl_secs,
        };

        let committed = self.store.commit_request_and_entries(commit_input).await?;

        // Reconcile if another concurrent request won the (session_id, orig_hmac) race with a different alias
        let mut winning_map: HashMap<[u8; 32], VaultEntryRecord> = HashMap::new();
        for rec in committed.committed_entries {
            winning_map.insert(rec.orig_hmac, rec);
        }

        // Ensure edits & request_aliases match canonical winning entries
        let mut rewrites_needed: HashMap<String, String> = HashMap::new();
        for (orig_hmac, proposed) in &new_entries_by_hmac {
            if let Some(winner) = winning_map.get(orig_hmac)
                && winner.alias != proposed.alias {
                    let orig_pt = session.key_material.decrypt_record(
                        &session.subject_id,
                        "vault_entry",
                        &winner.entry_id.to_string(),
                        &winner.nonce,
                        &winner.ciphertext,
                    )?;
                    let orig_str = String::from_utf8(orig_pt.to_vec())
                        .map_err(|e| MaskdError::Internal(format!("utf8 entry decode: {e}")))?;
                    request_aliases.remove(&proposed.alias);
                    let cat = entity_category_from_tag(&winner.entity_type);
                    request_aliases.insert(
                        winner.alias.clone(),
                        self.build_restore_entry(orig_str, cat, winner.is_literal_escape),
                    );
                    rewrites_needed.insert(proposed.alias.clone(), winner.alias.clone());
                }
        }
        if !rewrites_needed.is_empty() {
            for edit in &mut edits {
                for rep in &mut edit.replacements {
                    if let Some(win_alias) = rewrites_needed.get(&rep.alias) {
                        rep.alias = win_alias.clone();
                    }
                }
            }
        }

        // Invalidate/refresh L1 session cache when new entries were committed
        if !winning_map.is_empty() {
            self.session_cache
                .invalidate(&(session.session_id, session.generation));
        }

        let dispatch_token = self.issuer.mint(
            request_id,
            session.session_id,
            session.generation as u64,
            cov_status,
            manifest_digest,
        );

        let restore_map = AuthorizedRestoreMap::new_with_capabilities(
            self.placeholder_cfg.prefix.as_bytes().to_vec(),
            self.placeholder_cfg.suffix.as_bytes().to_vec(),
            request_aliases,
            self.max_restored_response_bytes,
        );

        Ok(MaskedRequestBundle {
            request_id,
            session: session.clone(),
            edits,
            restore_map,
            authorized_entry_ids: committed.authorized_entry_ids,
            dispatch_token,
            coverage,
        })
    }

    /// Persist upstream response lineage (`previous_response_id`) BEFORE sending terminal frame to client.
    pub async fn commit_response_lineage(
        &self,
        response_id: &str,
        parent_response_id: Option<&str>,
        session: &SessionHandle,
        authorized_entry_ids: Vec<Uuid>,
        ttl_secs: u64,
    ) -> Result<()> {
        let fp = sha256_bytes(response_id.as_bytes());
        let (nonce, ct) = session.key_material.encrypt_record(
            &session.subject_id,
            "response_lineage",
            response_id,
            response_id.as_bytes(),
        )?;
        self.store
            .commit_upstream_object(UpstreamObjectRecord {
                object_id: response_id.to_string(),
                object_kind: "response_id".to_string(),
                subject_id: session.subject_id.clone(),
                session_id: session.session_id,
                session_generation: session.generation,
                upstream_id: session.upstream_id.clone(),
                parent_object_id: parent_response_id.map(str::to_string),
                fingerprint: fp,
                nonce,
                ciphertext: ct,
                expires_at: Utc::now() + ChronoDuration::seconds(ttl_secs as i64),
                inherited_entry_ids: authorized_entry_ids,
            })
            .await
    }

    /// Look up local `response_id` lineage if owned by the same `(subject_id, upstream_id)`
    /// and verify `object_kind`, expiry, and live owning session generation.
    pub async fn lookup_response_lineage(
        &self,
        response_id: &str,
        subject_id: &str,
        upstream_id: &str,
    ) -> Result<Option<(Uuid, Vec<Uuid>)>> {
        let Some(rec) = self
            .store
            .get_upstream_object("response_id", response_id, subject_id, upstream_id)
            .await?
        else {
            return Ok(None);
        };
        let now = Utc::now();
        if rec.object_kind != "response_id" || now > rec.expires_at {
            return Ok(None);
        }
        let Some(sess) = self.store.get_session_by_id(rec.session_id).await? else {
            return Ok(None);
        };
        if sess.revoked
            || sess.subject_id != subject_id
            || sess.upstream_id != upstream_id
            || sess.generation != rec.session_generation
            || now > sess.idle_expires_at
            || now > sess.abs_expires_at
        {
            return Ok(None);
        }
        Ok(Some((rec.session_id, rec.inherited_entry_ids)))
    }

    /// Persist dual representation of an Anthropic signed thinking block BEFORE forwarding stop event.
    #[allow(clippy::too_many_arguments)]
    pub async fn commit_signed_thinking_block(
        &self,
        signature: &str,
        upstream_masked_json: &str,
        client_restored_json: &str,
        client_typed_fingerprint: [u8; 32],
        session: &SessionHandle,
        inherited_entry_ids: Vec<Uuid>,
        ttl_secs: u64,
    ) -> Result<()> {
        let proj = SignedBlockProjection {
            upstream_masked_json: upstream_masked_json.to_string(),
            client_restored_json: client_restored_json.to_string(),
        };
        let payload = serde_json::to_vec(&proj)
            .map_err(|e| MaskdError::Internal(format!("serialize signed block: {e}")))?;
        let (nonce, ct) = session.key_material.encrypt_record(
            &session.subject_id,
            "anthropic_thinking_sig",
            signature,
            &payload,
        )?;
        self.store
            .commit_upstream_object(UpstreamObjectRecord {
                object_id: signature.to_string(),
                object_kind: "anthropic_thinking_sig".to_string(),
                subject_id: session.subject_id.clone(),
                session_id: session.session_id,
                session_generation: session.generation,
                upstream_id: session.upstream_id.clone(),
                parent_object_id: None,
                fingerprint: client_typed_fingerprint,
                nonce,
                ciphertext: ct,
                expires_at: Utc::now() + ChronoDuration::seconds(ttl_secs as i64),
                inherited_entry_ids,
            })
            .await
    }

    /// Match a client-supplied signed thinking block against stored typed fingerprint; if exact match,
    /// return the upstream masked JSON block and any authorized entry IDs referenced inside it.
    pub async fn resolve_signed_thinking_block(
        &self,
        signature: &str,
        client_typed_fingerprint: &[u8; 32],
        session: &SessionHandle,
    ) -> Result<Option<(String, Vec<Uuid>)>> {
        let Some(rec) = self
            .store
            .get_upstream_object(
                "anthropic_thinking_sig",
                signature,
                &session.subject_id,
                &session.upstream_id,
            )
            .await?
        else {
            return Ok(None);
        };
        if rec.object_kind != "anthropic_thinking_sig"
            || rec.session_id != session.session_id
            || rec.session_generation != session.generation
            || Utc::now() > rec.expires_at
        {
            return Ok(None);
        }
        if &rec.fingerprint != client_typed_fingerprint {
            return Ok(None);
        }
        let pt = session.key_material.decrypt_record(
            &session.subject_id,
            "anthropic_thinking_sig",
            signature,
            &rec.nonce,
            &rec.ciphertext,
        )?;
        let proj: SignedBlockProjection = serde_json::from_slice(&pt)
            .map_err(|e| MaskdError::Internal(format!("decode signed block: {e}")))?;
        Ok(Some((proj.upstream_masked_json, rec.inherited_entry_ids)))
    }

    /// Persist a Gemini `continuationToken` owned by `(subject_id, upstream_id, session)`.
    pub async fn commit_continuation_token(
        &self,
        token: &str,
        session: &SessionHandle,
        authorized_entry_ids: Vec<Uuid>,
        ttl_secs: u64,
    ) -> Result<()> {
        let obj_id = format!("gem_cont:{}", hex::encode(sha256_bytes(token.as_bytes())));
        let fp = sha256_bytes(token.as_bytes());
        let (nonce, ct) = session.key_material.encrypt_record(
            &session.subject_id,
            "gemini_continuation",
            &obj_id,
            token.as_bytes(),
        )?;
        self.store
            .commit_upstream_object(UpstreamObjectRecord {
                object_id: obj_id,
                object_kind: "gemini_continuation".to_string(),
                subject_id: session.subject_id.clone(),
                session_id: session.session_id,
                session_generation: session.generation,
                upstream_id: session.upstream_id.clone(),
                parent_object_id: None,
                fingerprint: fp,
                nonce,
                ciphertext: ct,
                expires_at: Utc::now() + ChronoDuration::seconds(ttl_secs as i64),
                inherited_entry_ids: authorized_entry_ids,
            })
            .await
    }

    /// Look up local Gemini `continuationToken` lineage if owned by the same `(subject_id, upstream_id)`
    /// and verify `object_kind`, expiry, and live owning session generation.
    pub async fn lookup_continuation_token(
        &self,
        token: &str,
        subject_id: &str,
        upstream_id: &str,
    ) -> Result<Option<(Uuid, Vec<Uuid>)>> {
        let obj_id = format!("gem_cont:{}", hex::encode(sha256_bytes(token.as_bytes())));
        let Some(rec) = self
            .store
            .get_upstream_object("gemini_continuation", &obj_id, subject_id, upstream_id)
            .await?
        else {
            return Ok(None);
        };
        let now = Utc::now();
        if rec.object_kind != "gemini_continuation" || now > rec.expires_at {
            return Ok(None);
        }
        let Some(sess) = self.store.get_session_by_id(rec.session_id).await? else {
            return Ok(None);
        };
        if sess.revoked
            || sess.subject_id != subject_id
            || sess.upstream_id != upstream_id
            || sess.generation != rec.session_generation
            || now > sess.idle_expires_at
            || now > sess.abs_expires_at
        {
            return Ok(None);
        }
        Ok(Some((rec.session_id, rec.inherited_entry_ids)))
    }

    /// Persist dual representation of a Gemini `thoughtSignature` part using hashed object key.
    #[allow(clippy::too_many_arguments)]
    pub async fn commit_gemini_signed_part(
        &self,
        signature: &str,
        upstream_masked_json: &str,
        client_restored_json: &str,
        client_typed_fingerprint: [u8; 32],
        session: &SessionHandle,
        inherited_entry_ids: Vec<Uuid>,
        ttl_secs: u64,
    ) -> Result<()> {
        let obj_id = format!("gem_sig:{}", hex::encode(sha256_bytes(signature.as_bytes())));
        let proj = SignedBlockProjection {
            upstream_masked_json: upstream_masked_json.to_string(),
            client_restored_json: client_restored_json.to_string(),
        };
        let payload = serde_json::to_vec(&proj)
            .map_err(|e| MaskdError::Internal(format!("serialize gemini signed part: {e}")))?;
        let (nonce, ct) = session.key_material.encrypt_record(
            &session.subject_id,
            "gemini_thought_sig",
            &obj_id,
            &payload,
        )?;
        self.store
            .commit_upstream_object(UpstreamObjectRecord {
                object_id: obj_id,
                object_kind: "gemini_thought_sig".to_string(),
                subject_id: session.subject_id.clone(),
                session_id: session.session_id,
                session_generation: session.generation,
                upstream_id: session.upstream_id.clone(),
                parent_object_id: None,
                fingerprint: client_typed_fingerprint,
                nonce,
                ciphertext: ct,
                expires_at: Utc::now() + ChronoDuration::seconds(ttl_secs as i64),
                inherited_entry_ids,
            })
            .await
    }

    /// Resolve a client-supplied Gemini `thoughtSignature` part against stored typed fingerprint.
    pub async fn resolve_gemini_signed_part(
        &self,
        signature: &str,
        client_typed_fingerprint: &[u8; 32],
        session: &SessionHandle,
    ) -> Result<Option<(String, Vec<Uuid>)>> {
        let obj_id = format!("gem_sig:{}", hex::encode(sha256_bytes(signature.as_bytes())));
        let Some(rec) = self
            .store
            .get_upstream_object(
                "gemini_thought_sig",
                &obj_id,
                &session.subject_id,
                &session.upstream_id,
            )
            .await?
        else {
            return Ok(None);
        };
        if rec.object_kind != "gemini_thought_sig"
            || rec.session_id != session.session_id
            || rec.session_generation != session.generation
            || Utc::now() > rec.expires_at
        {
            return Ok(None);
        }
        if &rec.fingerprint != client_typed_fingerprint {
            return Ok(None);
        }
        let pt = session.key_material.decrypt_record(
            &session.subject_id,
            "gemini_thought_sig",
            &obj_id,
            &rec.nonce,
            &rec.ciphertext,
        )?;
        let proj: SignedBlockProjection = serde_json::from_slice(&pt)
            .map_err(|e| MaskdError::Internal(format!("decode gemini signed part: {e}")))?;
        Ok(Some((proj.upstream_masked_json, rec.inherited_entry_ids)))
    }

    fn build_restore_entry(
        &self,
        original: String,
        category: EntityCategory,
        is_literal_escape: bool,
    ) -> AuthorizedAliasEntry {
        // Literal escapes represent harmless user text that looked like a placeholder;
        // real sensitive entities require explicit executable restoration capability.
        let (allow_tool, allow_shell) = if is_literal_escape {
            (true, true)
        } else {
            let tool = match self.executable_restore {
                ExecutableRestorePolicy::DenyAll => false,
                ExecutableRestorePolicy::AllowApprovedCategories => {
                    category != EntityCategory::Secret
                        && self.executable_restore_categories.contains(&category)
                }
                ExecutableRestorePolicy::AllowAll => true,
            };
            let shell = tool && self.allow_shell_restore && category != EntityCategory::Secret;
            (tool, shell)
        };
        AuthorizedAliasEntry {
            original,
            category,
            allow_executable_tool: allow_tool,
            allow_executable_shell: allow_shell,
            max_executable_uses: self.max_executable_uses_per_alias,
            executable_uses: Arc::new(AtomicUsize::new(0)),
        }
    }

    async fn load_or_hydrate_session_state(
        &self,
        session: &SessionHandle,
    ) -> Result<Arc<CachedSessionState>> {
        let key = (session.session_id, session.generation);
        let now = Utc::now();
        if let Some(cached) = self.session_cache.get(&key) {
            if now > cached.session.abs_expires_at {
                self.session_cache.invalidate(&key);
                return Err(MaskdError::Unauthorized("session absolute TTL expired".into()));
            }
            if now <= cached.session.idle_expires_at {
                return Ok(cached);
            }
            // Idle expiry elapsed since cache population — fall through to verify against DB.
            self.session_cache.invalidate(&key);
        }

        let db_sess = self
            .store
            .get_session_by_id(session.session_id)
            .await?
            .ok_or_else(|| MaskdError::Unauthorized("session missing".into()))?;
        if db_sess.revoked
            || db_sess.generation != session.generation
            || now > db_sess.idle_expires_at
            || now > db_sess.abs_expires_at
        {
            return Err(MaskdError::Unauthorized(
                "session revoked, expired, or generation invalidated".into(),
            ));
        }

        let raw_entries = self.store.load_session_entries(session.session_id).await?;
        let mut by_orig_hmac = HashMap::with_capacity(raw_entries.len());
        let mut by_entry_id = HashMap::with_capacity(raw_entries.len());

        for rec in raw_entries {
            let pt = session.key_material.decrypt_record(
                &session.subject_id,
                "vault_entry",
                &rec.entry_id.to_string(),
                &rec.nonce,
                &rec.ciphertext,
            )?;
            let original_utf8 = String::from_utf8(pt.to_vec())
                .map_err(|e| MaskdError::Internal(format!("utf8 decode vault entry: {e}")))?;
            let dec = DecryptedEntry {
                entry_id: rec.entry_id,
                orig_hmac: rec.orig_hmac,
                alias: rec.alias,
                entity_type: rec.entity_type,
                is_literal_escape: rec.is_literal_escape,
                original_utf8,
            };
            by_orig_hmac.insert(rec.orig_hmac, dec.clone());
            by_entry_id.insert(rec.entry_id, dec);
        }

        let state = Arc::new(CachedSessionState {
            session: db_sess,
            _key_material: session.key_material.clone(),
            by_orig_hmac,
            by_entry_id,
        });
        self.session_cache.insert(key, Arc::clone(&state));
        Ok(state)
    }
}

fn entity_category_from_tag(tag: &str) -> EntityCategory {
    match tag {
        "PERSON" => EntityCategory::Person,
        "PHONE" => EntityCategory::Phone,
        "EMAIL" => EntityCategory::Email,
        "ADDRESS" => EntityCategory::Address,
        "ID_CARD" => EntityCategory::IdCard,
        "BANK_CARD" => EntityCategory::BankCard,
        "CREDIT_CODE" => EntityCategory::CreditCode,
        "PLATE" => EntityCategory::Plate,
        "PASSPORT" => EntityCategory::Passport,
        "ACCOUNT" => EntityCategory::Account,
        "URL" => EntityCategory::Url,
        "IP" => EntityCategory::Ip,
        "MAC" => EntityCategory::Mac,
        "PATH" => EntityCategory::Path,
        "DATE" => EntityCategory::Date,
        "SECRET" => EntityCategory::Secret,
        _ => EntityCategory::Custom,
    }
}

struct MergeItem {
    start: usize,
    end: usize,
    category: EntityCategory,
    is_literal: bool,
}

fn merge_with_literal_escapes(spans: &[Span], literals: &[(usize, usize)]) -> Vec<MergeItem> {
    if literals.is_empty() {
        return spans
            .iter()
            .map(|s| MergeItem {
                start: s.start,
                end: s.end,
                category: s.category,
                is_literal: false,
            })
            .collect();
    }
    let mut out = Vec::with_capacity(spans.len() + literals.len());
    // Literal-escape spans have highest precedence to prevent spoofing/collision
    for &(ls, le) in literals {
        out.push(MergeItem {
            start: ls,
            end: le,
            category: EntityCategory::Custom,
            is_literal: true,
        });
    }
    for s in spans {
        let overlaps_lit = literals.iter().any(|&(ls, le)| s.start < le && ls < s.end);
        if !overlaps_lit {
            out.push(MergeItem {
                start: s.start,
                end: s.end,
                category: s.category,
                is_literal: false,
            });
        }
    }
    out.sort_by_key(|m| (m.start, m.end));
    out
}

fn compute_manifest_digest(
    request_id: Uuid,
    session_id: Uuid,
    generation: i64,
    units: &[ScanUnit],
    edits: &[MaskedUnitEdit],
) -> [u8; 32] {
    let key = [0xA5u8; 32];
    let mut hasher = blake3::Hasher::new_keyed(&key);
    hasher.update(request_id.as_bytes());
    hasher.update(session_id.as_bytes());
    hasher.update(&generation.to_le_bytes());
    for u in units {
        hasher.update(&(u.unit_id as u64).to_le_bytes());
        hasher.update(&(u.text.len() as u64).to_le_bytes());
    }
    for e in edits {
        hasher.update(&(e.unit_id as u64).to_le_bytes());
        for r in &e.replacements {
            hasher.update(&(r.start as u64).to_le_bytes());
            hasher.update(&(r.end as u64).to_le_bytes());
            hasher.update(r.alias.as_bytes());
        }
    }
    *hasher.finalize().as_bytes()
}

fn build_literal_alias_regex(cfg: &PlaceholderConfig) -> Regex {
    let pat = format!(
        r"{}[A-Z0-9_]+_[a-f0-9]{{4,32}}{}",
        regex::escape(&cfg.prefix),
        regex::escape(&cfg.suffix)
    );
    Regex::new(&pat).unwrap_or_else(|_| {
        Regex::new(r"__MASKD_[A-Z0-9_]+_[a-f0-9]{4,32}__").expect("valid fallback literal regex")
    })
}

pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().into()
}

pub fn apply_edits_to_str(src: &str, replacements: &[TextReplacement]) -> String {
    if replacements.is_empty() {
        return src.to_string();
    }
    let mut out = String::with_capacity(src.len() + 32);
    let mut cursor = 0;
    for r in replacements {
        if r.start > cursor {
            out.push_str(&src[cursor..r.start]);
        }
        out.push_str(&r.alias);
        cursor = r.end;
    }
    if cursor < src.len() {
        out.push_str(&src[cursor..]);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use maskd_core::{
        DetectorEngine, DetectorPriority, DispatchBarrierPair, StoreConfig, StoreKind,
    };

    #[tokio::test]
    async fn concurrent_same_secret_converges_and_restores() {
        let dir = tempfile::tempdir().unwrap();
        let store = MaskdStore::open(&StoreConfig {
            kind: StoreKind::Sqlite,
            sqlite_core_path: dir.path().join("core.db"),
            sqlite_stats_path: dir.path().join("stats.db"),
            postgres_url: None,
            postgres_max_pool_size: 4,
            sqlite_group_commit_ms: 1,
            ..Default::default()
        })
        .await
        .unwrap();

        let ds = Uuid::new_v4();
        let kr = MasterKeyring::from_passphrase_or_hex(ds, "test-master-secret");
        let barrier = DispatchBarrierPair::new_random([7u8; 32]);
        let vault = Arc::new(VaultService::new(
            store,
            kr,
            barrier.issuer(),
            16 * 1024 * 1024,
            PlaceholderConfig::default(),
        ));

        let sess = vault
            .open_session("sub-a", "up-1", "sess-1", 3600, 7200)
            .await
            .unwrap();

        // 32 concurrent requests racing to mask the exact same API key in the same session
        let mut handles = Vec::new();
        for _ in 0..32 {
            let v = Arc::clone(&vault);
            let s = sess.clone();
            handles.push(tokio::spawn(async move {
                let unit = ScanUnit {
                    unit_id: 0,
                    field_context: "messages[0].content".into(),
                    text: Arc::from("my key is sk-proj-secret1234567890"),
                };
                let span = Span {
                    start: 10,
                    end: 34,
                    category: EntityCategory::Secret,
                    confidence: 1.0,
                    priority: DetectorPriority::Secret,
                    engine: DetectorEngine::Secrets,
                };
                v.mask_and_commit(
                    Uuid::new_v4(),
                    &s,
                    ProtocolKind::OpenAiChat,
                    1,
                    &[unit],
                    vec![vec![span]],
                    vec![],
                    CoverageReport {
                        status: Some(CoverageStatus::Checked),
                        scanned_text_bytes: 34,
                        ..Default::default()
                    },
                )
                .await
                .unwrap()
            }));
        }

        let mut aliases = HashSet::new();
        for h in handles {
            let bundle = h.await.unwrap();
            assert!(barrier.verifier().verify(&bundle.dispatch_token));
            let alias = bundle.edits[0].replacements[0].alias.clone();
            let restored = bundle
                .restore_map
                .restore_whole_str(&format!("got {alias}"), RestoreChannelMode::PlainText)
                .unwrap();
            assert_eq!(restored, "got sk-proj-secret1234567890");
            aliases.insert(alias);
        }
        // All 32 concurrent tasks converged to 1 identical stable alias
        assert_eq!(aliases.len(), 1);
    }

    #[tokio::test]
    async fn literal_escape_blocks_spoofed_alias_lookup() {
        let dir = tempfile::tempdir().unwrap();
        let store = MaskdStore::open(&StoreConfig {
            kind: StoreKind::Sqlite,
            sqlite_core_path: dir.path().join("core.db"),
            sqlite_stats_path: dir.path().join("stats.db"),
            postgres_url: None,
            postgres_max_pool_size: 4,
            sqlite_group_commit_ms: 0,
            ..Default::default()
        })
        .await
        .unwrap();

        let kr = MasterKeyring::from_passphrase_or_hex(Uuid::new_v4(), "test-master-secret");
        let barrier = DispatchBarrierPair::new_random([9u8; 32]);
        let vault = VaultService::new(
            store,
            kr,
            barrier.issuer(),
            16 * 1024 * 1024,
            PlaceholderConfig::default(),
        );
        let sess = vault
            .open_session("sub-a", "up-1", "sess-lit", 3600, 7200)
            .await
            .unwrap();

        // Turn 1: mask a real secret
        let b1 = vault
            .mask_and_commit(
                Uuid::new_v4(),
                &sess,
                ProtocolKind::OpenAiChat,
                1,
                &[ScanUnit {
                    unit_id: 0,
                    field_context: "u".into(),
                    text: Arc::from("secret=sk-real-999999"),
                }],
                vec![vec![Span {
                    start: 7,
                    end: 21,
                    category: EntityCategory::Secret,
                    confidence: 1.0,
                    priority: DetectorPriority::Secret,
                    engine: DetectorEngine::Secrets,
                }]],
                vec![],
                CoverageReport::default(),
            )
            .await
            .unwrap();
        let real_alias = b1.edits[0].replacements[0].alias.clone();

        // Turn 2: attacker/user literally types the real_alias string into prompt -> escaped as LIT!
        let text2 = format!("echo {real_alias}");
        let b2 = vault
            .mask_and_commit(
                Uuid::new_v4(),
                &sess,
                ProtocolKind::OpenAiChat,
                1,
                &[ScanUnit {
                    unit_id: 0,
                    field_context: "u".into(),
                    text: Arc::from(text2.clone()),
                }],
                vec![vec![]],
                vec![],
                CoverageReport::default(),
            )
            .await
            .unwrap();
        let masked_sent = apply_edits_to_str(&text2, &b2.edits[0].replacements);
        assert_ne!(masked_sent, text2);
        assert!(masked_sent.contains("__MASKD_LIT_"));
        // Restoring upstream echo gives back user's literal text, NOT the secret!
        let restored = b2
            .restore_map
            .restore_whole_str(&masked_sent, RestoreChannelMode::PlainText)
            .unwrap();
        assert_eq!(restored, text2);
    }

    #[tokio::test]
    async fn session_revocation_blocks_further_commits() {
        let dir = tempfile::tempdir().unwrap();
        let store = MaskdStore::open(&StoreConfig {
            kind: StoreKind::Sqlite,
            sqlite_core_path: dir.path().join("core.db"),
            sqlite_stats_path: dir.path().join("stats.db"),
            postgres_url: None,
            postgres_max_pool_size: 4,
            sqlite_group_commit_ms: 0,
            ..Default::default()
        })
        .await
        .unwrap();

        let kr = MasterKeyring::from_passphrase_or_hex(Uuid::new_v4(), "test-master-secret");
        let barrier = DispatchBarrierPair::new_random([9u8; 32]);
        let vault = VaultService::new(
            store.clone(),
            kr,
            barrier.issuer(),
            16 * 1024 * 1024,
            PlaceholderConfig::default(),
        );
        let sess = vault
            .open_session("sub-a", "up-1", "sess-rev", 3600, 7200)
            .await
            .unwrap();

        let new_gen = store.revoke_session(sess.session_id).await.unwrap();
        assert_eq!(new_gen, 2);

        let err = vault
            .mask_and_commit(
                Uuid::new_v4(),
                &sess,
                ProtocolKind::OpenAiChat,
                1,
                &[],
                vec![],
                vec![],
                CoverageReport::default(),
            )
            .await;
        assert!(err.is_err());
    }
}
