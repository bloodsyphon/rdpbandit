use std::collections::HashSet;
use std::path::{Path, PathBuf};

use uuid::Uuid;

use crate::crypto::OpenProfile;
use crate::crypto::file_format::{TrustPersistence, TrustPersistenceError};
use crate::model::TrustedCert;

/// Why an opened Profile cannot be admitted to the workspace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdmissionError {
    /// The same file path is already open; this diagnostic is clearer than an identity clash.
    AlreadyOpenPath,
    /// A different file carries a Profile ID that is already present in the workspace.
    DuplicateIdentity {
        existing_name: String,
        existing_path: Option<PathBuf>,
    },
}

impl AdmissionError {
    #[must_use]
    pub fn title(&self) -> &'static str {
        match self {
            Self::AlreadyOpenPath => "Already Open",
            Self::DuplicateIdentity { .. } => "Duplicate Profile",
        }
    }

    #[must_use]
    pub fn message(&self) -> String {
        match self {
            Self::AlreadyOpenPath => {
                "This profile file is already open in the server tree.".to_owned()
            }
            Self::DuplicateIdentity {
                existing_name,
                existing_path,
            } => {
                let from = existing_path
                    .as_ref()
                    .map(|path| format!(" from {}", path.display()))
                    .unwrap_or_default();
                format!(
                    "This file is a copy of the Profile “{existing_name}” that is already open{from}.\n\nBoth files describe the same Profile. Close the open Profile before opening this one."
                )
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrustOutcome {
    /// Trust applies to this connection only; no file was touched.
    SessionOnly,
    /// A trust-only record was written without saving unrelated edits.
    Persisted,
    /// The record was already on disk.
    AlreadyStored,
    /// An unsaved Profile needs an explicit Save before permanent trust can be claimed.
    NeedsProfileSave,
    /// Nothing was persisted; the reason is safe to show to the operator.
    NotSaved { reason: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SaveOutcome {
    Saved,
    Cancelled,
    Failed,
    Missing,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloseChoice {
    Save,
    Discard,
    Cancel,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloseOutcome {
    Close,
    KeepOpen,
    SaveFirst,
    Missing,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SaveIntent {
    Save,
    SaveAs,
    Close,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Effect {
    PickSavePath,
    Write,
    PromptClose,
    RemoveProfile,
    ContinueSaveAll,
    CloseWindow,
    Stop,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Transition {
    pub effects: Vec<Effect>,
    pub outcome: Option<SaveOutcome>,
}

fn transition(effects: &[Effect], outcome: Option<SaveOutcome>) -> Transition {
    Transition { effects: effects.to_vec(), outcome }
}

/// Production and tests use this same policy boundary for lifecycle ordering.
pub fn save_requested(has_path: bool, intent: SaveIntent) -> Transition {
    if intent == SaveIntent::SaveAs || !has_path {
        transition(&[Effect::PickSavePath], None)
    } else {
        transition(&[Effect::Write], None)
    }
}

pub fn save_finished(outcome: SaveOutcome, intent: SaveIntent) -> Transition {
    match (outcome, intent) {
        (SaveOutcome::Saved, SaveIntent::Close) => transition(&[Effect::RemoveProfile], Some(outcome)),
        (SaveOutcome::Saved, _) => transition(&[], Some(outcome)),
        (other, SaveIntent::Close) => transition(&[Effect::Stop], Some(other)),
        (other, _) => transition(&[], Some(other)),
    }
}

pub fn save_all_finished(done: bool, outcome: SaveOutcome) -> Transition {
    match (done, outcome) {
        (false, SaveOutcome::Saved) => transition(&[Effect::ContinueSaveAll], Some(outcome)),
        (true, SaveOutcome::Saved) => transition(&[Effect::CloseWindow], Some(outcome)),
        (_, other) => transition(&[Effect::Stop], Some(other)),
    }
}

#[derive(Default)]
pub struct CloseGuard {
    pending: HashSet<Uuid>,
}

impl CloseGuard {
    pub fn begin(&mut self, profile_id: Uuid) -> bool {
        self.pending.insert(profile_id)
    }

    pub fn finish(&mut self, profile_id: Uuid) {
        self.pending.remove(&profile_id);
    }
}

pub fn close_requested(exists: bool, dirty: bool) -> Transition {
    match close_decision(exists, dirty, None) {
        CloseOutcome::Missing => transition(&[Effect::Stop], None),
        CloseOutcome::Close => transition(&[Effect::RemoveProfile], None),
        CloseOutcome::SaveFirst => transition(&[Effect::PromptClose], None),
        CloseOutcome::KeepOpen => transition(&[Effect::Stop], None),
    }
}

pub fn close_chosen(exists: bool, choice: CloseChoice) -> Transition {
    if !exists { return transition(&[Effect::Stop], Some(SaveOutcome::Missing)); }
    match close_decision(true, true, Some(choice)) {
        CloseOutcome::Close => transition(&[Effect::RemoveProfile], None),
        CloseOutcome::SaveFirst => transition(&[Effect::Write], None),
        _ => transition(&[Effect::Stop], Some(SaveOutcome::Cancelled)),
    }
}

/// The single admission rule for open Profiles.
///
/// The path check runs first so an attempted re-open of the same file keeps its clearer
/// diagnostic. A different path carrying the same Profile ID is a duplicate: Save As copies
/// preserve identity, and two open copies would make Server actions ambiguous.
pub fn check_admission(
    profiles: &[OpenProfile],
    profile_id: Uuid,
    path: Option<&Path>,
) -> Result<(), AdmissionError> {
    if let Some(candidate) = path
        && profiles.iter().any(|profile| {
            profile
                .path
                .as_ref()
                .is_some_and(|existing| paths_are_same(existing, candidate))
        })
    {
        return Err(AdmissionError::AlreadyOpenPath);
    }
    if let Some(existing) = profiles.iter().find(|profile| profile.profile_id == profile_id) {
        return Err(AdmissionError::DuplicateIdentity {
            existing_name: existing.payload.name.clone(),
            existing_path: existing.path.clone(),
        });
    }
    Ok(())
}

fn paths_are_same(left: &Path, right: &Path) -> bool {
    let left = std::fs::canonicalize(left).unwrap_or_else(|_| left.to_path_buf());
    let right = std::fs::canonicalize(right).unwrap_or_else(|_| right.to_path_buf());
    left == right
}

/// Apply a certificate-trust decision to a Profile without saving unrelated edits.
///
/// `TrustOnce` never touches the file. For a saved Profile, `TrustForever` writes only the
/// committed payload plus the new trust record; for an unsaved Profile the caller must offer
/// an explicit Save.
pub fn record_certificate_trust(
    profile: &mut OpenProfile,
    cert: &TrustedCert,
    persist: bool,
) -> TrustOutcome {
    if !persist {
        return TrustOutcome::SessionOnly;
    }
    match profile.persist_trust_only(cert) {
        Ok(TrustPersistence::Persisted) => TrustOutcome::Persisted,
        Ok(TrustPersistence::AlreadyStored) => TrustOutcome::AlreadyStored,
        Err(TrustPersistenceError::NoProfileFile) => TrustOutcome::NeedsProfileSave,
        Err(TrustPersistenceError::ExternalModification) => TrustOutcome::NotSaved {
            reason: "The Profile file changed on disk after it was opened, so permanent trust was not saved. Trust applies to this session only.".to_owned(),
        },
        Err(TrustPersistenceError::NoCommittedBaseline) => TrustOutcome::NotSaved {
            reason: "The Profile has no committed on-disk baseline, so permanent trust was not saved. Trust applies to this session only.".to_owned(),
        },
        Err(TrustPersistenceError::WriteFailed(error)) => TrustOutcome::NotSaved {
            reason: format!(
                "The Profile could not be written, so permanent trust was not saved. Trust applies to this session only.\n\n{error:#}"
            ),
        },
    }
}

/// Persist through OpenProfile, preserving its path/dirty ownership on failure.
pub fn save(profile: Option<&mut OpenProfile>, path: &Path) -> SaveOutcome {
    match profile {
        None => SaveOutcome::Missing,
        Some(profile) => match profile.save_to_path(path) {
            Ok(()) => SaveOutcome::Saved,
            Err(_) => SaveOutcome::Failed,
        },
    }
}

pub fn close_decision(exists: bool, dirty: bool, choice: Option<CloseChoice>) -> CloseOutcome {
    if !exists {
        return CloseOutcome::Missing;
    }
    if !dirty {
        return CloseOutcome::Close;
    }
    match choice {
        None | Some(CloseChoice::Save) => CloseOutcome::SaveFirst,
        Some(CloseChoice::Discard) => CloseOutcome::Close,
        Some(CloseChoice::Cancel) => CloseOutcome::KeepOpen,
    }
}

/// Return the next dirty Profile in stable open order, excluding completed saves.
pub fn next_dirty(ids: &[Uuid], dirty: impl Fn(Uuid) -> bool) -> Option<Uuid> {
    ids.iter().copied().find(|id| dirty(*id))
}

pub fn clears_active_server(owned_server_ids: &[Uuid], active_server_id: Option<Uuid>) -> bool {
    active_server_id.is_some_and(|active| owned_server_ids.contains(&active))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn close_decision_preserves_cancel_and_save_ordering() {
        assert_eq!(close_decision(false, true, None), CloseOutcome::Missing);
        assert_eq!(close_decision(true, false, None), CloseOutcome::Close);
        assert_eq!(close_decision(true, true, Some(CloseChoice::Cancel)), CloseOutcome::KeepOpen);
        assert_eq!(close_decision(true, true, Some(CloseChoice::Discard)), CloseOutcome::Close);
        assert_eq!(close_decision(true, true, Some(CloseChoice::Save)), CloseOutcome::SaveFirst);
    }

    fn test_dir() -> std::path::PathBuf {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("target/test-artifacts/profile-lifecycle-tests")
            .join(Uuid::new_v4().to_string());
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn real_profile_save_updates_path_and_dirty_only_after_write() {
        use crate::crypto::ProtectionMode;

        let dir = test_dir();
        let path = dir.join("saved-profile.json");
        let mut profile = OpenProfile::create_new("Lifecycle", ProtectionMode::Unprotected, None).unwrap();
        assert!(profile.dirty);
        assert_eq!(profile.path, None);

        assert_eq!(save(Some(&mut profile), &path), SaveOutcome::Saved);
        assert!(!profile.dirty);
        assert_eq!(profile.path.as_deref(), Some(path.as_path()));
        assert!(path.is_file());

        profile.dirty = true;
        let old_path = profile.path.clone();
        let failed_path = dir.clone();
        assert_eq!(save(Some(&mut profile), &failed_path), SaveOutcome::Failed);
        assert!(profile.dirty);
        assert_eq!(profile.path, old_path);
        assert_eq!(save(None, &failed_path), SaveOutcome::Missing);

        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn operation_transitions_keep_save_cancel_close_and_shutdown_ordering() {
        assert_eq!(save_requested(true, SaveIntent::Save).effects, vec![Effect::Write]);
        assert_eq!(save_requested(true, SaveIntent::SaveAs).effects, vec![Effect::PickSavePath]);
        assert_eq!(save_finished(SaveOutcome::Cancelled, SaveIntent::Close).effects, vec![Effect::Stop]);
        assert_eq!(save_finished(SaveOutcome::Saved, SaveIntent::Close).effects, vec![Effect::RemoveProfile]);
        assert_eq!(close_requested(false, true).effects, vec![Effect::Stop]);
        assert_eq!(close_requested(true, false).effects, vec![Effect::RemoveProfile]);
        assert_eq!(close_chosen(true, CloseChoice::Cancel).effects, vec![Effect::Stop]);
        assert_eq!(close_chosen(false, CloseChoice::Discard).outcome, Some(SaveOutcome::Missing));
        assert_eq!(save_all_finished(false, SaveOutcome::Cancelled).effects, vec![Effect::Stop]);
    }

    #[test]
    fn save_all_sequences_only_advance_on_success_and_close_at_end() {
        let ids = [Uuid::from_u128(1), Uuid::from_u128(2), Uuid::from_u128(3)];
        let mut pending = vec![ids[0], ids[1]];
        let mut visited = Vec::new();
        while let Some(id) = pending.first().copied() {
            visited.push(id);
            pending.remove(0);
            let transition = save_all_finished(pending.is_empty(), SaveOutcome::Saved);
            if !transition.effects.contains(&Effect::ContinueSaveAll) {
                assert!(transition.effects.contains(&Effect::CloseWindow));
                break;
            }
        }
        assert_eq!(visited, vec![ids[0], ids[1]]);

        for failure in [SaveOutcome::Cancelled, SaveOutcome::Failed, SaveOutcome::Missing] {
            let mut pending = vec![ids[0], ids[1], ids[2]];
            let mut visited = Vec::new();
            let first = pending.remove(0);
            visited.push(first);
            let advance = save_all_finished(false, SaveOutcome::Saved);
            assert_eq!(advance.effects, vec![Effect::ContinueSaveAll]);
            let second = pending.remove(0);
            visited.push(second);
            let stop = save_all_finished(false, failure);
            assert_eq!(stop.effects, vec![Effect::Stop]);
            assert_eq!(visited, vec![ids[0], ids[1]]);
            assert_eq!(pending, vec![ids[2]]);
            assert!(!stop.effects.contains(&Effect::CloseWindow));
        }

        for outcome in [SaveOutcome::Cancelled, SaveOutcome::Failed, SaveOutcome::Missing] {
            assert_eq!(save_all_finished(false, outcome).effects, vec![Effect::Stop]);
            assert_eq!(save_all_finished(true, outcome).effects, vec![Effect::Stop]);
        }
    }

    #[test]
    fn cleanup_distinguishes_active_and_background_profiles() {
        let owned = [Uuid::from_u128(10), Uuid::from_u128(11)];
        assert!(clears_active_server(&owned, Some(owned[0])));
        assert!(!clears_active_server(&owned, Some(Uuid::from_u128(12))));
        assert!(!clears_active_server(&owned, None));
    }

    #[test]
    fn repeated_close_and_disappearing_target_are_guarded() {
        let id = Uuid::from_u128(1);
        let mut guard = CloseGuard::default();
        assert!(guard.begin(id));
        assert!(!guard.begin(id));
        assert_eq!(close_chosen(false, CloseChoice::Save).outcome, Some(SaveOutcome::Missing));
        guard.finish(id);
        assert!(guard.begin(id));
    }

    #[test]
    fn dirty_profiles_advance_deterministically() {
        let ids = [Uuid::from_u128(1), Uuid::from_u128(2), Uuid::from_u128(3)];
        assert_eq!(next_dirty(&ids, |id| id != ids[1]), Some(ids[0]));
        assert_eq!(next_dirty(&ids[1..], |_| false), None);
    }

    #[test]
    fn admission_rejects_the_same_path_and_same_identity_until_the_first_closes() {
        use crate::crypto::file_format::{
            open_profile_with_password_and_keys_dir, read_profile_header,
            save_profile_with_keys_dir, try_open_profile_with_keys_dir,
        };
        use crate::crypto::{OpenOutcome, ProtectionMode};
        use crate::model::ServerNode;

        let dir = test_dir();
        let keys = dir.join("keys");
        let mut original = OpenProfile::create_new(
            "Lab",
            ProtectionMode::PromptOnOpen,
            Some("AdmissionMaster"),
        )
        .unwrap();
        original
            .payload
            .servers
            .push(ServerNode::new("Original", "original.invalid", 3389));
        let first_path = dir.join("first.rdpprof");
        let copy_path = dir.join("copy.rdpprof");
        save_profile_with_keys_dir(&original, &first_path, &keys).unwrap();
        let first_bytes = std::fs::read(&first_path).unwrap();

        // Save As preserves identity while the two files diverge in Server settings.
        original.payload.servers[0].server.host = "copy.invalid".to_owned();
        save_profile_with_keys_dir(&original, &copy_path, &keys).unwrap();
        assert_eq!(
            read_profile_header(&first_path).unwrap().profile_id,
            read_profile_header(&copy_path).unwrap().profile_id
        );

        let first = match try_open_profile_with_keys_dir(&first_path, &keys).unwrap() {
            OpenOutcome::NeedsPassword { .. } => open_profile_with_password_and_keys_dir(
                &first_path,
                "AdmissionMaster",
                &keys,
            )
            .unwrap(),
            OpenOutcome::Opened(profile) => profile,
        };
        let second = open_profile_with_password_and_keys_dir(&copy_path, "AdmissionMaster", &keys)
            .unwrap();
        assert_eq!(first.profile_id, second.profile_id);
        assert_ne!(first.payload.servers[0].server.host, second.payload.servers[0].server.host);

        let open = vec![first.clone()];
        assert_eq!(
            check_admission(&open, second.profile_id, Some(&copy_path)),
            Err(AdmissionError::DuplicateIdentity {
                existing_name: "Lab".to_owned(),
                existing_path: Some(first_path.clone()),
            })
        );
        assert_eq!(
            check_admission(&open, first.profile_id, Some(&first_path)),
            Err(AdmissionError::AlreadyOpenPath),
            "the same file keeps its clearer diagnostic"
        );
        assert_eq!(std::fs::read(&first_path).unwrap(), first_bytes, "the first file is untouched");
        assert_eq!(first.payload.servers[0].server.host, "original.invalid");

        // Closing the first Profile frees the identity; the copy then uses its own contents.
        assert!(check_admission(&[], second.profile_id, Some(&copy_path)).is_ok());
        assert_eq!(second.payload.servers[0].server.host, "copy.invalid");

        // Distinct identities still open together.
        let distinct =
            OpenProfile::create_new("Other", ProtectionMode::Unprotected, None).unwrap();
        let mut both = vec![second.clone()];
        assert!(check_admission(&both, distinct.profile_id, None).is_ok());
        both.push(distinct);
        assert_eq!(both.len(), 2);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn startup_restore_skips_duplicate_identities_and_continues_with_distinct_profiles() {
        use crate::crypto::file_format::{
            read_profile_header, save_profile_with_keys_dir, try_open_profile_with_keys_dir,
        };
        use crate::crypto::{OpenOutcome, ProtectionMode};
        use crate::model::ServerNode;

        let dir = test_dir();
        let keys = dir.join("keys");
        let mut first = OpenProfile::create_new("First", ProtectionMode::Unprotected, None).unwrap();
        first
            .payload
            .servers
            .push(ServerNode::new("One", "one.invalid", 3389));
        let first_path = dir.join("first.rdpprof");
        save_profile_with_keys_dir(&first, &first_path, &keys).unwrap();
        let copy_path = dir.join("copy.rdpprof");
        save_profile_with_keys_dir(&first, &copy_path, &keys).unwrap();

        let distinct =
            OpenProfile::create_new("Distinct", ProtectionMode::Unprotected, None).unwrap();
        let distinct_path = dir.join("distinct.rdpprof");
        save_profile_with_keys_dir(&distinct, &distinct_path, &keys).unwrap();

        let mut open = Vec::new();
        let mut skipped = 0;
        for path in [&first_path, &copy_path, &distinct_path] {
            let header = read_profile_header(path).unwrap();
            if check_admission(&open, header.profile_id, Some(path)).is_err() {
                skipped += 1;
                continue;
            }
            if let OpenOutcome::Opened(profile) =
                try_open_profile_with_keys_dir(path, &keys).unwrap()
            {
                open.push(profile);
            }
        }
        assert_eq!(open.len(), 2, "the duplicate copy never becomes visible");
        assert_eq!(skipped, 1);
        assert_eq!(open[0].payload.name, "First");
        assert_eq!(open[1].payload.name, "Distinct");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn trust_once_leaves_the_file_alone_and_unsaved_trust_needs_an_explicit_save() {
        use crate::crypto::file_format::{
            save_profile_with_keys_dir, try_open_profile_with_keys_dir,
        };
        use crate::crypto::{OpenOutcome, ProtectionMode};
        use crate::model::{ServerNode, TrustedCert};

        fn synthetic_cert() -> TrustedCert {
            TrustedCert {
                host: "trust.invalid".to_owned(),
                port: 3389,
                sha256_fingerprint: "11:22:33:44".to_owned(),
                subject: "CN=trust".to_owned(),
                trusted_at_utc: "2026-02-03T04:05:06Z".to_owned(),
            }
        }

        let dir = test_dir();
        let keys = dir.join("keys");
        let mut source =
            OpenProfile::create_new("TrustLab", ProtectionMode::Unprotected, None).unwrap();
        source
            .payload
            .servers
            .push(ServerNode::new("Web", "web.invalid", 3389));
        let path = dir.join("trust.rdpprof");
        save_profile_with_keys_dir(&source, &path, &keys).unwrap();
        let mut profile = match try_open_profile_with_keys_dir(&path, &keys).unwrap() {
            OpenOutcome::Opened(profile) => profile,
            OpenOutcome::NeedsPassword { .. } => panic!("unprotected Profile opens directly"),
        };
        let before = std::fs::read(&path).unwrap();
        let cert = synthetic_cert();

        assert_eq!(
            record_certificate_trust(&mut profile, &cert, false),
            TrustOutcome::SessionOnly
        );
        assert_eq!(std::fs::read(&path).unwrap(), before, "Trust Once writes nothing");
        assert!(!profile.payload.is_certificate_trusted(
            &cert.host,
            cert.port,
            &cert.sha256_fingerprint
        ));
        assert!(!profile.dirty, "Trust Once does not dirty the working Profile");

        assert_eq!(
            record_certificate_trust(&mut profile, &cert, true),
            TrustOutcome::Persisted
        );
        assert_ne!(std::fs::read(&path).unwrap(), before);
        assert!(profile.payload.is_certificate_trusted(
            &cert.host,
            cert.port,
            &cert.sha256_fingerprint
        ));
        assert!(!profile.dirty, "a trust-only write does not claim pending edits were saved");

        let mut unsaved =
            OpenProfile::create_new("Unsaved", ProtectionMode::Unprotected, None).unwrap();
        assert_eq!(
            record_certificate_trust(&mut unsaved, &cert, true),
            TrustOutcome::NeedsProfileSave
        );
        assert!(unsaved.path.is_none(), "no file is created behind the operator's back");
        assert!(!unsaved.payload.is_certificate_trusted(
            &cert.host,
            cert.port,
            &cert.sha256_fingerprint
        ));

        // External modification is reported, not overwritten.
        let externally_modified = format!("{}\n", std::fs::read_to_string(&path).unwrap());
        std::fs::write(&path, &externally_modified).unwrap();
        let mut external_cert = synthetic_cert();
        external_cert.sha256_fingerprint = "99:88:77:66".to_owned();
        assert!(matches!(
            record_certificate_trust(&mut profile, &external_cert, true),
            TrustOutcome::NotSaved { .. }
        ));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), externally_modified);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
