use std::collections::HashSet;
use std::path::Path;

use uuid::Uuid;

use crate::crypto::OpenProfile;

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
}
