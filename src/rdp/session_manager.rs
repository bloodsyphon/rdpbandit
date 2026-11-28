use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;

use tokio::runtime::Runtime;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use crate::model::NodeId;

use super::client::{
    FrameBuffer, PointerShape, SessionCommand, SessionEvent, SessionLaunchParams, SessionStatus,
    run_session,
};

struct ActiveSessionEntry {
    session_id: u64,
    cmd_tx: mpsc::UnboundedSender<SessionCommand>,
    handle: JoinHandle<()>,
    status: SessionStatus,
    latest_frame: Option<Arc<FrameBuffer>>,
    pointer_shape: PointerShape,
}

/// Manages concurrent background RDP sessions so switching servers in the UI tree is instant
/// and never disconnects active background connections.
pub struct SessionManager {
    runtime: Arc<Runtime>,
    event_tx: async_channel::Sender<SessionEvent>,
    sessions: HashMap<NodeId, ActiveSessionEntry>,
    next_session_id: u64,
}

impl SessionManager {
    #[must_use]
    pub fn new(runtime: Arc<Runtime>, event_tx: async_channel::Sender<SessionEvent>) -> Self {
        Self {
            runtime,
            event_tx,
            sessions: HashMap::new(),
            next_session_id: 1,
        }
    }

    /// Launch a new session for `params.server_id` (no-op if already active/connecting).
    pub fn connect(&mut self, params: SessionLaunchParams) {
        self.launch(params, false);
    }

    /// Terminate any active/connecting session for `params.server_id` and start a fresh one.
    pub fn reconnect(&mut self, params: SessionLaunchParams) {
        self.launch(params, true);
    }

    fn launch(&mut self, params: SessionLaunchParams, force_restart: bool) {
        let server_id = params.server_id;
        if !force_restart
            && let Some(existing) = self.sessions.get(&server_id)
            && matches!(
                existing.status,
                SessionStatus::Connecting | SessionStatus::Connected { .. }
            )
        {
            return;
        }
        if let Some(old) = self.sessions.remove(&server_id) {
            let _ = old.cmd_tx.send(SessionCommand::Disconnect);
            old.handle.abort();
        }

        let session_id = self.next_session_id;
        self.next_session_id = self.next_session_id.saturating_add(1);

        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
        let cmd_tx_internal = cmd_tx.clone();
        let event_tx = self.event_tx.clone();
        let handle = self.runtime.spawn(async move {
            run_session(session_id, params, cmd_rx, cmd_tx_internal, event_tx).await;
        });

        self.sessions.insert(
            server_id,
            ActiveSessionEntry {
                session_id,
                cmd_tx,
                handle,
                status: SessionStatus::Connecting,
                latest_frame: None,
                pointer_shape: PointerShape::Default,
            },
        );
    }

    /// Gracefully ask a session to disconnect.
    pub fn disconnect(&mut self, server_id: NodeId) {
        if let Some(entry) = self.sessions.get(&server_id) {
            let _ = entry.cmd_tx.send(SessionCommand::Disconnect);
        }
    }

    /// Send a command to an active session if connected/connecting.
    pub fn send_command(&self, server_id: NodeId, cmd: SessionCommand) {
        if let Some(entry) = self.sessions.get(&server_id) {
            let _ = entry.cmd_tx.send(cmd);
        }
    }

    /// Broadcast updated local clipboard text to all currently connected sessions.
    pub fn broadcast_clipboard(&self, text: &str) {
        for entry in self.sessions.values() {
            if matches!(entry.status, SessionStatus::Connected { .. }) {
                let _ = entry
                    .cmd_tx
                    .send(SessionCommand::LocalClipboardChanged(text.to_owned()));
            }
        }
    }

    /// Broadcast copied local files/folders to all currently connected sessions.
    pub fn broadcast_clipboard_files(&self, paths: &[PathBuf]) {
        for entry in self.sessions.values() {
            if matches!(entry.status, SessionStatus::Connected { .. }) {
                let _ = entry
                    .cmd_tx
                    .send(SessionCommand::LocalClipboardFiles(paths.to_vec()));
            }
        }
    }

    /// Returns `true` if `session_id` matches the currently tracked session for `server_id`.
    #[must_use]
    pub fn is_current_session(&self, server_id: NodeId, session_id: u64) -> bool {
        self.sessions
            .get(&server_id)
            .is_some_and(|e| e.session_id == session_id)
    }

    /// Update cached state when an event arrives on the UI thread.
    /// Returns `false` if the event belongs to a superseded/stopped session.
    pub fn on_state_changed(
        &mut self,
        server_id: NodeId,
        session_id: u64,
        state: SessionStatus,
    ) -> bool {
        if let Some(entry) = self.sessions.get_mut(&server_id)
            && entry.session_id == session_id
        {
            entry.status = state.clone();
            if matches!(state, SessionStatus::Disconnected) {
                entry.latest_frame = None;
            }
            true
        } else {
            false
        }
    }

    /// Store the latest framebuffer so switching back to this server displays immediately.
    /// Returns `false` if the event belongs to a superseded/stopped session.
    pub fn on_frame(&mut self, server_id: NodeId, session_id: u64, frame: Arc<FrameBuffer>) -> bool {
        if let Some(entry) = self.sessions.get_mut(&server_id)
            && entry.session_id == session_id
        {
            entry.latest_frame = Some(frame);
            true
        } else {
            false
        }
    }

    /// Returns `false` if the event belongs to a superseded/stopped session.
    pub fn on_pointer_changed(
        &mut self,
        server_id: NodeId,
        session_id: u64,
        shape: PointerShape,
    ) -> bool {
        if let Some(entry) = self.sessions.get_mut(&server_id)
            && entry.session_id == session_id
        {
            entry.pointer_shape = shape;
            true
        } else {
            false
        }
    }

    #[must_use]
    pub fn status(&self, server_id: NodeId) -> SessionStatus {
        self.sessions
            .get(&server_id)
            .map_or(SessionStatus::Disconnected, |e| e.status.clone())
    }

    #[must_use]
    pub fn latest_frame(&self, server_id: NodeId) -> Option<Arc<FrameBuffer>> {
        self.sessions
            .get(&server_id)
            .and_then(|e| e.latest_frame.clone())
    }

    #[must_use]
    pub fn pointer_shape(&self, server_id: NodeId) -> PointerShape {
        self.sessions
            .get(&server_id)
            .map_or(PointerShape::Default, |e| e.pointer_shape)
    }

    /// Disconnect all active sessions cleanly during shutdown.
    pub fn disconnect_all(&mut self) {
        for entry in self.sessions.values() {
            let _ = entry.cmd_tx.send(SessionCommand::Disconnect);
        }
    }
}
