use std::cell::RefCell;
use std::rc::Rc;

use uuid::Uuid;

use crate::crypto::OpenProfile;
use crate::model::{NodeId, NodeKind};
use crate::rdp::SessionManager;

use super::rdp_canvas::RdpCanvas;
use super::tree_view::ServerTreeView;

/// Currently selected node in the left server tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SelectedNode {
    pub profile_id: Uuid,
    pub node_id: NodeId,
    pub kind: NodeKind,
}

/// Orders asynchronous local clipboard reads so a late result cannot overwrite a newer one.
///
/// A user copy supersedes every in-flight read, including an older copy. Re-checking the
/// existing clipboard does not cancel an in-flight user copy; it only shares that copy's
/// generation, so its own result is discarded if a newer user copy starts first.
#[derive(Debug, Default)]
pub struct ClipboardReadGeneration {
    generation: u64,
}

impl ClipboardReadGeneration {
    /// Start a read for newly copied local content and return its token.
    pub fn begin_change(&mut self) -> u64 {
        self.generation = self.generation.wrapping_add(1);
        self.generation
    }

    /// Read the clipboard again without superseding an in-flight user copy.
    #[must_use]
    pub fn begin_recheck(&self) -> u64 {
        self.generation
    }

    /// Discard every in-flight local read after the clipboard was replaced by remote content.
    pub fn invalidate_pending(&mut self) {
        self.generation = self.generation.wrapping_add(1);
    }

    /// Whether a read that started with `generation` may still publish its result.
    #[must_use]
    pub fn is_current(&self, generation: u64) -> bool {
        generation == self.generation
    }
}

/// Central UI state shared across GTK main-thread callbacks.
pub struct AppState {
    pub window: gtk4::ApplicationWindow,
    pub tree_scroll: gtk4::ScrolledWindow,
    pub status_label: gtk4::Label,
    pub profiles: Vec<OpenProfile>,
    pub session_mgr: SessionManager,
    pub selected: Option<SelectedNode>,
    pub active_server_id: Option<NodeId>,
    pub clipboard_reads: ClipboardReadGeneration,
    pub tree_view: ServerTreeView,
    pub canvas: RdpCanvas,
}

pub type SharedState = Rc<RefCell<AppState>>;

impl AppState {
    #[must_use]
    pub fn find_profile(&self, profile_id: Uuid) -> Option<&OpenProfile> {
        self.profiles.iter().find(|p| p.profile_id == profile_id)
    }

    pub fn find_profile_mut(&mut self, profile_id: Uuid) -> Option<&mut OpenProfile> {
        self.profiles
            .iter_mut()
            .find(|p| p.profile_id == profile_id)
    }

    #[must_use]
    pub fn active_profile_id(&self) -> Option<Uuid> {
        self.selected
            .map(|s| s.profile_id)
            .or_else(|| self.profiles.first().map(|p| p.profile_id))
    }
}

#[cfg(test)]
mod tests {
    use super::ClipboardReadGeneration;

    #[test]
    fn a_newer_copy_supersedes_every_in_flight_read() {
        let mut reads = ClipboardReadGeneration::default();
        let first = reads.begin_change();
        assert!(reads.is_current(first));
        let second = reads.begin_change();
        assert!(!reads.is_current(first), "the older copy must be discarded");
        assert!(reads.is_current(second));
    }

    #[test]
    fn a_recheck_does_not_cancel_an_in_flight_copy() {
        let mut reads = ClipboardReadGeneration::default();
        let copy = reads.begin_change();
        let recheck = reads.begin_recheck();
        assert_eq!(copy, recheck);
        assert!(reads.is_current(copy));
    }

    #[test]
    fn a_remote_update_discards_an_in_flight_local_read() {
        let mut reads = ClipboardReadGeneration::default();
        let local_copy = reads.begin_change();
        let recheck = reads.begin_recheck();
        reads.invalidate_pending();
        assert!(!reads.is_current(local_copy));
        assert!(!reads.is_current(recheck));
        let after_remote = reads.begin_change();
        assert!(reads.is_current(after_remote));
    }

    #[test]
    fn a_newer_copy_discards_an_in_flight_recheck() {
        let mut reads = ClipboardReadGeneration::default();
        let first_copy = reads.begin_change();
        let recheck = reads.begin_recheck();
        assert!(reads.is_current(recheck));
        let second_copy = reads.begin_change();
        assert_ne!(first_copy, second_copy);
        assert!(!reads.is_current(recheck));
        assert!(reads.is_current(second_copy));
    }
}