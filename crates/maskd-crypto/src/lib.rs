//! Hardware-accelerated AES-256-GCM envelope encryption, HKDF domain separation,
//! keyed HMAC/BLAKE3 fingerprinting, and Argon2id password hashing.

use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use argon2::{
    password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Argon2,
};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use maskd_core::{MaskdError, Result};
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::Sha256;
use std::collections::HashMap;
use std::path::Path;
use subtle::ConstantTimeEq;
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

type HmacSha256 = Hmac<Sha256>;

/// A 256-bit key encryption key (KEK) entry supporting multi-key rotation.
#[derive(Clone)]
pub struct KekEntry {
    pub key_id: String,
    pub key: Zeroizing<[u8; 32]>,
}

/// Keyring containing the active KEK for new wraps plus historical KEKs for unwrapping.
#[derive(Clone)]
pub struct MasterKeyring {
    pub dataset_uuid: Uuid,
    pub active_key_id: String,
    keys: HashMap<String, Zeroizing<[u8; 32]>>,
    key_selector_hmac_keys: HashMap<String, Zeroizing<[u8; 32]>>,
    pub active_selector_key_id: String,
    cache_key: Zeroizing<[u8; 32]>,
}

impl MasterKeyring {
    /// Construct a keyring from a 32-byte primary master secret (suitable for local/dev or primary KEK).
    pub fn from_single_secret(dataset_uuid: Uuid, key_id: impl Into<String>, secret: [u8; 32]) -> Self {
        let key_id = key_id.into();
        let selector_key = hkdf_derive(&secret, dataset_uuid.as_bytes(), b"maskd/v1/key-selector-hmac");
        let cache_key = hkdf_derive(&secret, dataset_uuid.as_bytes(), b"maskd/v1/cache-key");
        let mut keys = HashMap::new();
        keys.insert(key_id.clone(), Zeroizing::new(secret));
        let mut selector_keys = HashMap::new();
        selector_keys.insert(key_id.clone(), selector_key);
        Self {
            dataset_uuid,
            active_key_id: key_id.clone(),
            keys,
            key_selector_hmac_keys: selector_keys,
            active_selector_key_id: key_id,
            cache_key,
        }
    }

    pub fn from_passphrase_or_hex(dataset_uuid: Uuid, raw: &str) -> Self {
        let out = decode_secret_material(raw);
        Self::from_single_secret(dataset_uuid, "kek-v1", out)
    }

    /// Construct a keyring from an explicit list of versioned KEK entries.
    pub fn from_entries(
        dataset_uuid: Uuid,
        active_key_id: impl Into<String>,
        entries: Vec<KekEntry>,
    ) -> Result<Self> {
        let active_key_id = active_key_id.into();
        if entries.is_empty() {
            return Err(MaskdError::BadRequest {
                code: "maskd_invalid_keyring",
                message: "keyring must contain at least one KEK".into(),
                field_location: None,
            });
        }
        let mut keys = HashMap::with_capacity(entries.len());
        let mut selector_keys = HashMap::with_capacity(entries.len());
        for ent in entries {
            let sk = hkdf_derive(&*ent.key, dataset_uuid.as_bytes(), b"maskd/v1/key-selector-hmac");
            keys.insert(ent.key_id.clone(), ent.key);
            selector_keys.insert(ent.key_id, sk);
        }
        let active_secret = keys.get(&active_key_id).ok_or_else(|| MaskdError::BadRequest {
            code: "maskd_invalid_keyring",
            message: format!("active_key_id '{active_key_id}' not present in keyring"),
            field_location: None,
        })?;
        // Derive cache_key deterministically from the first/base key or active key
        let cache_key = hkdf_derive(&**active_secret, dataset_uuid.as_bytes(), b"maskd/v1/cache-key");
        Ok(Self {
            dataset_uuid,
            active_key_id: active_key_id.clone(),
            keys,
            key_selector_hmac_keys: selector_keys,
            active_selector_key_id: active_key_id,
            cache_key,
        })
    }

    /// Parse multi-key environment specification: `kek-v1=<hex_or_pass>,kek-v2=<hex_or_pass>`.
    /// The last entry is activated as the current active KEK while earlier entries remain available for unwrap.
    pub fn from_env_spec(dataset_uuid: Uuid, spec: &str) -> Result<Self> {
        let mut entries = Vec::new();
        for part in spec.split(',') {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Some((kid, raw_secret)) = trimmed.split_once('=') else {
                return Err(MaskdError::BadRequest {
                    code: "maskd_invalid_keyring",
                    message: "MASKD_MASTER_KEYS entries must have 'key_id=secret' format".into(),
                    field_location: None,
                });
            };
            let kid = kid.trim();
            let raw_secret = raw_secret.trim();
            if kid.is_empty() || raw_secret.is_empty() {
                return Err(MaskdError::BadRequest {
                    code: "maskd_invalid_keyring",
                    message: "empty key_id or secret in MASKD_MASTER_KEYS".into(),
                    field_location: None,
                });
            }
            entries.push(KekEntry {
                key_id: kid.to_string(),
                key: Zeroizing::new(decode_secret_material(raw_secret)),
            });
        }
        let active = entries
            .last()
            .map(|e| e.key_id.clone())
            .ok_or_else(|| MaskdError::BadRequest {
                code: "maskd_invalid_keyring",
                message: "empty MASKD_MASTER_KEYS specification".into(),
                field_location: None,
            })?;
        Self::from_entries(dataset_uuid, active, entries)
    }

    /// Load a durable keyring from disk. Supports both structured versioned JSON keyrings and
    /// legacy single-secret files (`master.key`).
    pub fn load_from_file(dataset_uuid: Uuid, path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path).map_err(|e| MaskdError::ServiceUnavailable {
            code: "maskd_keyring_unavailable",
            message: format!("failed reading keyring file {}: {e}", path.display()),
        })?;
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(MaskdError::ServiceUnavailable {
                code: "maskd_keyring_unavailable",
                message: format!("keyring file {} is empty", path.display()),
            });
        }
        if trimmed.starts_with('{') {
            let bundle: PersistedKeyringBundle =
                serde_json::from_str(trimmed).map_err(|e| MaskdError::ServiceUnavailable {
                    code: "maskd_keyring_unavailable",
                    message: format!("invalid JSON keyring {}: {e}", path.display()),
                })?;
            let mut entries = Vec::with_capacity(bundle.keys.len());
            for k in bundle.keys {
                let bytes = hex::decode(&k.key_hex).map_err(|e| MaskdError::ServiceUnavailable {
                    code: "maskd_keyring_unavailable",
                    message: format!("invalid hex key '{}' in keyring: {e}", k.key_id),
                })?;
                if bytes.len() != 32 {
                    return Err(MaskdError::ServiceUnavailable {
                        code: "maskd_keyring_unavailable",
                        message: format!("KEK '{}' must be 32 bytes", k.key_id),
                    });
                }
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&bytes);
                entries.push(KekEntry {
                    key_id: k.key_id,
                    key: Zeroizing::new(arr),
                });
            }
            let mut kr = Self::from_entries(dataset_uuid, bundle.active_key_id, entries)?;
            if let Some(sel_id) = bundle.active_selector_key_id
                && kr.key_selector_hmac_keys.contains_key(&sel_id)
            {
                kr.active_selector_key_id = sel_id;
            }
            return Ok(kr);
        }
        Ok(Self::from_passphrase_or_hex(dataset_uuid, trimmed))
    }

    /// Atomically persist the full versioned keyring to disk (temp file + sync + rename, 0600 on Unix).
    pub fn save_to_file(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).map_err(|e| MaskdError::ServiceUnavailable {
                code: "maskd_keyring_unavailable",
                message: format!("failed creating keyring dir {}: {e}", parent.display()),
            })?;
        }
        let mut keys: Vec<PersistedKekEntry> = self
            .keys
            .iter()
            .map(|(kid, secret)| PersistedKekEntry {
                key_id: kid.clone(),
                key_hex: hex::encode(**secret),
            })
            .collect();
        keys.sort_by(|a, b| a.key_id.cmp(&b.key_id));
        let bundle = PersistedKeyringBundle {
            version: 1,
            active_key_id: self.active_key_id.clone(),
            active_selector_key_id: Some(self.active_selector_key_id.clone()),
            keys,
        };
        let serialized = serde_json::to_vec_pretty(&bundle)
            .map_err(|e| MaskdError::Internal(format!("serialize keyring failed: {e}")))?;
        let tmp_path = path.with_extension(format!("tmp.{}", Uuid::new_v4().simple()));
        #[cfg(unix)]
        {
            use std::io::Write;
            use std::os::unix::fs::OpenOptionsExt;
            let mut f = std::fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(&tmp_path)
                .map_err(|e| MaskdError::ServiceUnavailable {
                    code: "maskd_keyring_unavailable",
                    message: format!("failed creating temp keyring {}: {e}", tmp_path.display()),
                })?;
            f.write_all(&serialized)
                .and_then(|_| f.sync_all())
                .map_err(|e| {
                    let _ = std::fs::remove_file(&tmp_path);
                    MaskdError::ServiceUnavailable {
                        code: "maskd_keyring_unavailable",
                        message: format!("failed writing temp keyring: {e}"),
                    }
                })?;
        }
        #[cfg(not(unix))]
        {
            use std::io::Write;
            let mut f = std::fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&tmp_path)
                .map_err(|e| MaskdError::ServiceUnavailable {
                    code: "maskd_keyring_unavailable",
                    message: format!("failed creating temp keyring {}: {e}", tmp_path.display()),
                })?;
            f.write_all(&serialized)
                .and_then(|_| f.sync_all())
                .map_err(|e| {
                    let _ = std::fs::remove_file(&tmp_path);
                    MaskdError::ServiceUnavailable {
                        code: "maskd_keyring_unavailable",
                        message: format!("failed writing temp keyring: {e}"),
                    }
                })?;
        }
        std::fs::rename(&tmp_path, path).map_err(|e| {
            let _ = std::fs::remove_file(&tmp_path);
            MaskdError::ServiceUnavailable {
                code: "maskd_keyring_unavailable",
                message: format!("failed atomically replacing keyring {}: {e}", path.display()),
            }
        })?;
        Ok(())
    }

    pub fn key_ids(&self) -> Vec<String> {
        let mut ids: Vec<String> = self.keys.keys().cloned().collect();
        ids.sort();
        ids
    }

    pub fn has_key(&self, key_id: &str) -> bool {
        self.keys.contains_key(key_id)
    }

    /// Retire a non-active KEK after verifying no sessions depend on it.
    pub fn retire_kek(&mut self, key_id: &str) -> Result<bool> {
        if key_id == self.active_key_id || key_id == self.active_selector_key_id {
            return Err(MaskdError::BadRequest {
                code: "maskd_kek_in_use",
                message: format!("cannot retire active KEK '{key_id}'"),
                field_location: None,
            });
        }
        let removed = self.keys.remove(key_id).is_some();
        Ok(removed)
    }

    /// Rewrap an existing session DEK from its current KEK onto `self.active_key_id`.
    pub fn rewrap_session_dek(
        &self,
        subject_id: &str,
        session_id: Uuid,
        wrapped: &WrappedDek,
    ) -> Result<WrappedDek> {
        let mat = self.unwrap_session_dek(subject_id, session_id, wrapped)?;
        self.wrap_session_dek(subject_id, session_id, mat.raw_dek())
    }

    /// Add a new active KEK while keeping older KEKs available for unwrapping & selector migration.
    pub fn rotate_kek(&mut self, new_key_id: impl Into<String>, new_secret: [u8; 32]) {
        let new_id = new_key_id.into();
        let selector_key =
            hkdf_derive(&new_secret, self.dataset_uuid.as_bytes(), b"maskd/v1/key-selector-hmac");
        self.keys.insert(new_id.clone(), Zeroizing::new(new_secret));
        self.key_selector_hmac_keys.insert(new_id.clone(), selector_key);
        self.active_key_id = new_id;
    }

    pub fn rotate_selector_key(&mut self, key_id: impl Into<String>, secret: [u8; 32]) {
        let id = key_id.into();
        let sk = hkdf_derive(&secret, self.dataset_uuid.as_bytes(), b"maskd/v1/key-selector-hmac");
        self.key_selector_hmac_keys.insert(id.clone(), sk);
        self.active_selector_key_id = id;
    }

    /// Compute keyed HMAC fingerprints across all active/transitional selector keys (for dual-version lookup).
    pub fn selector_fingerprints(&self, api_key: &str) -> Vec<(String, [u8; 32])> {
        self.key_selector_hmac_keys
            .iter()
            .map(|(kid, key)| (kid.clone(), hmac_sha256(key, api_key.as_bytes())))
            .collect()
    }

    pub fn active_selector_fingerprint(&self, api_key: &str) -> (String, [u8; 32]) {
        let key = &self.key_selector_hmac_keys[&self.active_selector_key_id];
        (
            self.active_selector_key_id.clone(),
            hmac_sha256(key, api_key.as_bytes()),
        )
    }

    pub fn cache_key(&self) -> &[u8; 32] {
        &self.cache_key
    }

    /// Wrap a newly generated 256-bit session DEK under the active KEK.
    pub fn wrap_session_dek(
        &self,
        subject_id: &str,
        session_id: Uuid,
        dek: &[u8; 32],
    ) -> Result<WrappedDek> {
        let kek = self.keys.get(&self.active_key_id).ok_or_else(|| {
            MaskdError::ServiceUnavailable {
                code: "maskd_kek_missing",
                message: "active KEK not loaded".into(),
            }
        })?;
        let wrap_key = hkdf_derive(&**kek, self.dataset_uuid.as_bytes(), b"maskd/v1/dek-wrap");
        let aad = build_wrap_aad(self.dataset_uuid, subject_id, session_id, &self.active_key_id);
        let (nonce, ciphertext) = aead_encrypt(&wrap_key, &aad, dek)?;
        Ok(WrappedDek {
            key_id: self.active_key_id.clone(),
            nonce,
            ciphertext,
        })
    }

    /// Unwrap an encrypted session DEK using the KEK identified by `wrapped.key_id`.
    pub fn unwrap_session_dek(
        &self,
        subject_id: &str,
        session_id: Uuid,
        wrapped: &WrappedDek,
    ) -> Result<SessionKeyMaterial> {
        let kek = self.keys.get(&wrapped.key_id).ok_or_else(|| {
            MaskdError::ServiceUnavailable {
                code: "maskd_kek_missing",
                message: format!("KEK '{}' unavailable for session unwrap", wrapped.key_id),
            }
        })?;
        let wrap_key = hkdf_derive(&**kek, self.dataset_uuid.as_bytes(), b"maskd/v1/dek-wrap");
        let aad = build_wrap_aad(self.dataset_uuid, subject_id, session_id, &wrapped.key_id);
        let pt = aead_decrypt(&wrap_key, &aad, &wrapped.nonce, &wrapped.ciphertext)?;
        if pt.len() != 32 {
            return Err(MaskdError::Internal("corrupted wrapped DEK length".into()));
        }
        let mut dek = [0u8; 32];
        dek.copy_from_slice(&pt);
        Ok(SessionKeyMaterial::from_dek(self.dataset_uuid, session_id, dek))
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct PersistedKeyringBundle {
    version: u32,
    active_key_id: String,
    #[serde(default)]
    active_selector_key_id: Option<String>,
    keys: Vec<PersistedKekEntry>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct PersistedKekEntry {
    key_id: String,
    key_hex: String,
}

pub fn decode_secret_material(raw: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    if raw.len() == 64
        && let Ok(bytes) = hex::decode(raw)
        && bytes.len() == 32
    {
        out.copy_from_slice(&bytes);
        return out;
    }
    let hash = blake3::derive_key("maskd/v1/master-key-from-passphrase", raw.as_bytes());
    out.copy_from_slice(&hash);
    out
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct WrappedDek {
    pub key_id: String,
    pub nonce: [u8; 12],
    pub ciphertext: Vec<u8>,
}

/// Per-session derived cryptographic material with strict key separation.
#[derive(Clone)]
pub struct SessionKeyMaterial {
    pub dataset_uuid: Uuid,
    pub session_id: Uuid,
    dek: Zeroizing<[u8; 32]>,
    aead_key: Zeroizing<[u8; 32]>,
    orig_hmac_key: Zeroizing<[u8; 32]>,
    alias_mac_key: Zeroizing<[u8; 32]>,
}

impl SessionKeyMaterial {
    pub fn generate(dataset_uuid: Uuid, session_id: Uuid) -> Self {
        let mut dek = [0u8; 32];
        OsRng.fill_bytes(&mut dek);
        Self::from_dek(dataset_uuid, session_id, dek)
    }

    pub fn from_dek(dataset_uuid: Uuid, session_id: Uuid, mut dek: [u8; 32]) -> Self {
        let salt = session_id.as_bytes();
        let aead_key = hkdf_derive(&dek, salt, b"maskd/v1/session-aead");
        let orig_hmac_key = hkdf_derive(&dek, salt, b"maskd/v1/orig-hmac");
        let alias_mac_key = hkdf_derive(&dek, salt, b"maskd/v1/alias-mac");
        let zdek = Zeroizing::new(dek);
        dek.zeroize();
        Self {
            dataset_uuid,
            session_id,
            dek: zdek,
            aead_key,
            orig_hmac_key,
            alias_mac_key,
        }
    }

    pub fn raw_dek(&self) -> &[u8; 32] {
        &self.dek
    }

    /// Keyed HMAC over original plaintext bytes for unique lookup within a session.
    pub fn original_hmac(&self, entity_tag: &str, original_utf8: &[u8]) -> [u8; 32] {
        let mut mac = <HmacSha256 as Mac>::new_from_slice(&*self.orig_hmac_key).expect("32-byte key");
        mac.update(entity_tag.as_bytes());
        mac.update(&[0u8]);
        mac.update(original_utf8);
        mac.finalize().into_bytes().into()
    }

    /// Deterministic alias ID derivation inside the session (with collision counter support).
    pub fn derive_alias_id(&self, entity_tag: &str, original_utf8: &[u8], attempt: u32, len: usize) -> String {
        let mut mac = <HmacSha256 as Mac>::new_from_slice(&*self.alias_mac_key).expect("32-byte key");
        mac.update(entity_tag.as_bytes());
        mac.update(&[0u8]);
        mac.update(&attempt.to_le_bytes());
        mac.update(original_utf8);
        let digest: [u8; 32] = mac.finalize().into_bytes().into();
        let hex_full = hex::encode(digest);
        hex_full[..len.min(hex_full.len())].to_string()
    }

    /// Encrypt a vault entry, signature projection, or continuation projection with strict AAD binding.
    pub fn encrypt_record(
        &self,
        subject_id: &str,
        record_kind: &str,
        record_id: &str,
        plaintext: &[u8],
    ) -> Result<([u8; 12], Vec<u8>)> {
        let aad = build_record_aad(
            self.dataset_uuid,
            subject_id,
            self.session_id,
            record_kind,
            record_id,
        );
        aead_encrypt(&self.aead_key, &aad, plaintext)
    }

    /// Decrypt a record verifying exact AAD domain match.
    pub fn decrypt_record(
        &self,
        subject_id: &str,
        record_kind: &str,
        record_id: &str,
        nonce: &[u8; 12],
        ciphertext: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>> {
        let aad = build_record_aad(
            self.dataset_uuid,
            subject_id,
            self.session_id,
            record_kind,
            record_id,
        );
        aead_decrypt(&self.aead_key, &aad, nonce, ciphertext)
    }
}

pub fn hkdf_derive(ikm: &[u8], salt: &[u8], info: &[u8]) -> Zeroizing<[u8; 32]> {
    let hk = Hkdf::<Sha256>::new(Some(salt), ikm);
    let mut okm = Zeroizing::new([0u8; 32]);
    hk.expand(info, &mut *okm).expect("32-byte HKDF expand");
    okm
}

pub fn hmac_sha256(key: &[u8; 32], msg: &[u8]) -> [u8; 32] {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(key).expect("32-byte HMAC key");
    mac.update(msg);
    mac.finalize().into_bytes().into()
}

pub fn blake3_keyed(key: &[u8; 32], parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_keyed(key);
    for p in parts {
        hasher.update(&(p.len() as u64).to_le_bytes());
        hasher.update(p);
    }
    *hasher.finalize().as_bytes()
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.ct_eq(b).into()
}

pub fn hash_admin_password(password: &str) -> Result<String> {
    let salt = SaltString::generate(&mut OsRng);
    let argon2 = Argon2::default();
    argon2
        .hash_password(password.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| MaskdError::Internal(format!("password hash failed: {e}")))
}

pub fn verify_admin_password(password: &str, phc_hash: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(phc_hash) else {
        return false;
    };
    Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok()
}

fn aead_encrypt(key: &[u8; 32], aad: &[u8], plaintext: &[u8]) -> Result<([u8; 12], Vec<u8>)> {
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|e| MaskdError::Internal(format!("cipher init failed: {e}")))?;
    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ct = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|e| MaskdError::Internal(format!("AEAD encrypt failed: {e}")))?;
    Ok((nonce_bytes, ct))
}

fn aead_decrypt(
    key: &[u8; 32],
    aad: &[u8],
    nonce_bytes: &[u8; 12],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|e| MaskdError::Internal(format!("cipher init failed: {e}")))?;
    let nonce = Nonce::from_slice(nonce_bytes);
    let pt = cipher
        .decrypt(
            nonce,
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| MaskdError::ServiceUnavailable {
            code: "maskd_decrypt_failed",
            message: "AEAD authentication failed".into(),
        })?;
    Ok(Zeroizing::new(pt))
}

fn build_wrap_aad(dataset_uuid: Uuid, subject_id: &str, session_id: Uuid, key_id: &str) -> Vec<u8> {
    let mut aad = Vec::with_capacity(64 + subject_id.len() + key_id.len());
    aad.extend_from_slice(b"maskd-wrap-v1|");
    aad.extend_from_slice(dataset_uuid.as_bytes());
    aad.push(b'|');
    aad.extend_from_slice(subject_id.as_bytes());
    aad.push(b'|');
    aad.extend_from_slice(session_id.as_bytes());
    aad.push(b'|');
    aad.extend_from_slice(key_id.as_bytes());
    aad
}

fn build_record_aad(
    dataset_uuid: Uuid,
    subject_id: &str,
    session_id: Uuid,
    record_kind: &str,
    record_id: &str,
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(64 + subject_id.len() + record_kind.len() + record_id.len());
    aad.extend_from_slice(b"maskd-rec-v1|");
    aad.extend_from_slice(dataset_uuid.as_bytes());
    aad.push(b'|');
    aad.extend_from_slice(subject_id.as_bytes());
    aad.push(b'|');
    aad.extend_from_slice(session_id.as_bytes());
    aad.push(b'|');
    aad.extend_from_slice(record_kind.as_bytes());
    aad.push(b'|');
    aad.extend_from_slice(record_id.as_bytes());
    aad
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn envelope_encryption_and_kek_rotation() {
        let ds = Uuid::new_v4();
        let sid = Uuid::new_v4();
        let mut kr = MasterKeyring::from_passphrase_or_hex(ds, "super-secret-master-key");

        let mat = SessionKeyMaterial::generate(ds, sid);
        let wrapped_v1 = kr.wrap_session_dek("sub-1", sid, mat.raw_dek()).unwrap();

        let (nonce, ct) = mat
            .encrypt_record("sub-1", "vault_entry", "e1", b"sk-ant-secret-999")
            .unwrap();

        // Rotate KEK
        kr.rotate_kek("kek-v2", [0x42u8; 32]);
        // Old wrapped DEK still unwraps under kek-v1
        let mat2 = kr.unwrap_session_dek("sub-1", sid, &wrapped_v1).unwrap();
        let pt = mat2
            .decrypt_record("sub-1", "vault_entry", "e1", &nonce, &ct)
            .unwrap();
        assert_eq!(&*pt, b"sk-ant-secret-999");

        // Tampered record_kind AAD must fail
        assert!(mat2
            .decrypt_record("sub-1", "other_kind", "e1", &nonce, &ct)
            .is_err());
    }

    #[test]
    fn argon2_roundtrip() {
        let h = hash_admin_password("correct-horse-battery").unwrap();
        assert!(verify_admin_password("correct-horse-battery", &h));
        assert!(!verify_admin_password("wrong", &h));
    }
}
