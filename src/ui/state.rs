use std::cell::RefCell;
use std::path::PathBuf;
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

/// Central UI state shared across GTK main-thread callbacks.
pub struct AppState {
    pub window: gtk4::ApplicationWindow,
    pub tree_scroll: gtk4::ScrolledWindow,
    pub status_label: gtk4::Label,
    pub profiles: Vec<OpenProfile>,
    pub session_mgr: SessionManager,
    pub selected: Option<SelectedNode>,
    pub active_server_id: Option<NodeId>,
    pub last_remote_clipboard: String,
    pub last_remote_clipboard_files: Vec<PathBuf>,
    pub last_sent_local_clipboard: String,
    pub last_sent_local_files: Vec<PathBuf>,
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
