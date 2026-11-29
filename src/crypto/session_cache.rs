use std::collections::HashMap;
use std::fmt;

use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::model::EncryptedBlob;

use super::envelope::{Cek, KdfHeader};
use super::file_format::ProtectionMode;

/// The authenticated unlock envelope a cached key belongs to.
///
/// Binding to the Profile ID alone would be wrong: Save As copies preserve the ID, and a
/// protection or master-password change rewrites the KDF header and wrapped CEK. The saved
/// envelope is part of the file header and authenticated by the payload/wrapped-key checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnlockEnvelope {
    pub profile_id: Uuid,
    pub protection: ProtectionMode,
    pub kdf: KdfHeader,
    pub wrapped_cek: EncryptedBlob,
}

impl UnlockEnvelope {
    /// Build an envelope for a session-cache Profile.
    #[must_use]
    pub fn new(
        profile_id: Uuid,
        protection: ProtectionMode,
        kdf: Option<&KdfHeader>,
        wrapped_cek: Option<&EncryptedBlob>,
    ) -> Option<Self> {
        if protection != ProtectionMode::SessionCache {
            return None;
        }
        Some(Self {
            profile_id,
            protection,
            kdf: kdf?.clone(),
            wrapped_cek: wrapped_cek?.clone(),
        })
    }

    fn fingerprint(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(self.profile_id.as_bytes());
        hasher.update([match self.protection {
            ProtectionMode::PromptOnOpen => 1,
            ProtectionMode::RememberLocalKey => 2,
            ProtectionMode::SessionCache => 3,
            ProtectionMode::Unprotected => 4,
        }]);
        hasher.update(self.kdf.algorithm.as_bytes());
        hasher.update([0]);
        hasher.update(self.kdf.salt_b64.as_bytes());
        hasher.update(self.kdf.params.m_cost_kib.to_be_bytes());
        hasher.update(self.kdf.params.t_cost.to_be_bytes());
        hasher.update(self.kdf.params.p_cost.to_be_bytes());
        hasher.update(self.wrapped_cek.nonce_b64.as_bytes());
        hasher.update([0]);
        hasher.update(self.wrapped_cek.ciphertext_b64.as_bytes());
        hasher.finalize().into()
    }
}

/// In-memory-only cache of session-cache Profile CEKs, keyed by unlock envelope.
///
/// Entries survive Profile close for the lifetime of the cache (usually the application run)
/// and are never written to disk. Every cached value is a [`Cek`], which zeroizes on drop.
/// Instances are deliberately separate so tests and future windows cannot share an unlock.
struct CacheEntry {
    profile_id: Uuid,
    cek: Cek,
}

#[derive(Default)]
pub struct SessionUnlockCache {
    entries: HashMap<[u8; 32], CacheEntry>,
}

impl SessionUnlockCache {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Add or replace the CEK for one session-cache envelope.
    pub fn insert(&mut self, envelope: UnlockEnvelope, cek: &Cek) {
        if envelope.protection != ProtectionMode::SessionCache {
            return;
        }
        self.entries.insert(
            envelope.fingerprint(),
            CacheEntry {
                profile_id: envelope.profile_id,
                cek: cek.clone(),
            },
        );
    }

    /// Find the CEK for an exact envelope match.
    #[must_use]
    pub fn get(&self, envelope: &UnlockEnvelope) -> Option<&Cek> {
        self.entries
            .get(&envelope.fingerprint())
            .map(|entry| &entry.cek)
    }

    /// Forget one exact envelope. A changed header or mode therefore cannot reuse an old key.
    pub fn remove(&mut self, envelope: &UnlockEnvelope) {
        self.entries.remove(&envelope.fingerprint());
    }

    /// Forget every envelope for a Profile after its protection or master password changes.
    pub fn invalidate_profile(&mut self, profile_id: Uuid) {
        self.entries
            .retain(|_, entry| entry.profile_id != profile_id);
    }

    /// Drop all cached keys. Also performed on drop at process shutdown.
    pub fn clear(&mut self) {
        self.entries.clear();
    }

    #[must_use]
    #[allow(dead_code)]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[must_use]
    #[allow(dead_code)]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

impl Drop for SessionUnlockCache {
    fn drop(&mut self) {
        self.entries.clear();
    }
}

impl fmt::Debug for SessionUnlockCache {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionUnlockCache")
            .field("entries", &self.entries.len())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::envelope::{Argon2Params, KdfHeader, wrap_cek};
    use crate::crypto::envelope::derive_kek;

    fn envelope(profile_id: Uuid, password: &str) -> (UnlockEnvelope, Cek) {
        let cek = Cek::generate();
        let kdf = KdfHeader::new_random(Argon2Params {
            m_cost_kib: 8 * 1024,
            t_cost: 1,
            p_cost: 1,
        });
        let kek = derive_kek(password, &kdf).unwrap();
        let wrapped = wrap_cek(&kek, &cek).unwrap();
        (
            UnlockEnvelope::new(
                profile_id,
                ProtectionMode::SessionCache,
                Some(&kdf),
                Some(&wrapped),
            )
            .unwrap(),
            cek,
        )
    }

    #[test]
    fn entries_are_found_only_by_exact_envelope_and_can_be_invalidated() {
        let id = Uuid::new_v4();
        let (first, cek) = envelope(id, "first");
        let (second, _) = envelope(id, "second");
        let mut cache = SessionUnlockCache::new();
        cache.insert(first.clone(), &cek);
        assert_eq!(cache.get(&first).unwrap().as_bytes(), cek.as_bytes());
        assert!(cache.get(&second).is_none(), "a different password is a different envelope");
        assert!(!format!("{cache:?}").contains("Cek"));
        assert_eq!(cache.len(), 1);

        cache.invalidate_profile(id);
        assert!(cache.get(&first).is_none());
        assert!(cache.is_empty());
    }

    #[test]
    fn only_session_cache_envelopes_are_admitted() {
        let id = Uuid::new_v4();
        let cek = Cek::generate();
        let kdf = KdfHeader::new_random(Argon2Params::default());
        let wrapped = wrap_cek(&derive_kek("pw", &kdf).unwrap(), &cek).unwrap();
        assert!(
            UnlockEnvelope::new(
                id,
                ProtectionMode::PromptOnOpen,
                Some(&kdf),
                Some(&wrapped)
            )
            .is_none()
        );
        assert!(
            UnlockEnvelope::new(
                id,
                ProtectionMode::SessionCache,
                Some(&kdf),
                Some(&wrapped)
            )
            .is_some()
        );
    }
}