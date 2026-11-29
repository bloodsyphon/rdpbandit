use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;

use tokio::runtime::Runtime;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use crate::model::NodeId;

use super::attempt::CancelToken;
use super::channels::ClipboardOfferState;
use super::client::{
    FrameBuffer, PointerShape, SessionCommand, SessionEvent, SessionLaunchParams, SessionStatus,
    run_session,
};
use super::frames::FrameSlot;

/// Identity of one connection generation that may receive local clipboard offers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClipboardTarget {
    pub server_id: NodeId,
    pub session_id: u64,
}

/// Recipient captured before an asynchronous local clipboard read starts.
///
/// `activation_epoch` changes whenever the foreground Server changes or a connection is
/// re-established, so a read that finishes late is discarded instead of being delivered to
/// whichever Server happens to be selected at completion time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClipboardReadTicket {
    target: ClipboardTarget,
    activation_epoch: u64,
}

/// Why a local clipboard read started.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClipboardOfferSource {
    /// The user copied in another application; a fresh local copy is always eligible.
    LocalCopy,
    /// This application wrote remote content to the local clipboard; never echo it.
    RemoteWrite,
    /// The window became active again; only re-offer content already sent to the same connection.
    Revalidate,
}

/// Result of one attempt to route a local clipboard offer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClipboardRouteOutcome {
    /// The offer was sent to the foreground connection.
    Sent,
    /// The same content was already offered to the same connection generation.
    Duplicate,
    /// No foreground connection is connected.
    NoActiveConnection,
    /// The foreground connection has clipboard redirection disabled.
    ClipboardDisabled,
    /// The captured connection or activation generation is no longer current.
    StaleRead,
    /// Content originated from a remote session and must not be relayed.
    RemoteEcho,
    /// A revalidation found no earlier offer to the same connection.
    NotRevalidated,
    /// Nothing was copied (empty text or file list).
    Empty,
}

/// What a disconnect request did to the tracked connection generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DisconnectOutcome {
    /// Nothing was active or pending for this Server.
    Idle,
    /// A pending attempt was cancelled; Connecting is cleared immediately.
    Cancelled { session_id: u64 },
    /// A connected session was asked to shut down gracefully.
    Graceful { session_id: u64 },
}

impl DisconnectOutcome {
    /// Whether a pending attempt was cancelled (so its prompt may be dismissed).
    pub fn cancels_pending(self) -> bool {
        matches!(self, Self::Cancelled { .. })
    }

    #[must_use]
    pub fn session_id(self) -> Option<u64> {
        match self {
            Self::Idle => None,
            Self::Cancelled { session_id } | Self::Graceful { session_id } => Some(session_id),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ClipboardPayload {
    Text(String),
    Files(Vec<PathBuf>),
}

impl ClipboardPayload {
    fn is_empty(&self) -> bool {
        match self {
            Self::Text(text) => text.is_empty(),
            Self::Files(paths) => paths.is_empty(),
        }
    }
}

struct ActiveSessionEntry {
    session_id: u64,
    cmd_tx: mpsc::UnboundedSender<SessionCommand>,
    cancel: CancelToken,
    handle: JoinHandle<()>,
    status: SessionStatus,
    cancelled: bool,
    latest_frame: Option<Arc<FrameBuffer>>,
    frames: Arc<FrameSlot>,
    pointer_shape: PointerShape,
    clipboard_enabled: bool,
    clipboard_offered: bool,
    clipboard_offer: Arc<ClipboardOfferState>,
}

/// Manages concurrent background RDP sessions so switching servers in the UI tree is instant
/// and never disconnects active background connections.
pub struct SessionManager {
    runtime: Arc<Runtime>,
    event_tx: async_channel::Sender<SessionEvent>,
    sessions: HashMap<NodeId, ActiveSessionEntry>,
    next_session_id: u64,
    clipboard_active_server: Option<NodeId>,
    clipboard_epoch: u64,
    last_local_offer: Option<(ClipboardTarget, ClipboardPayload)>,
    last_remote_payload: Option<ClipboardPayload>,
}

impl SessionManager {
    #[must_use]
    pub fn new(runtime: Arc<Runtime>, event_tx: async_channel::Sender<SessionEvent>) -> Self {
        Self {
            runtime,
            event_tx,
            sessions: HashMap::new(),
            next_session_id: 1,
            clipboard_active_server: None,
            clipboard_epoch: 0,
            last_local_offer: None,
            last_remote_payload: None,
        }
    }

    /// Launch a new session for `params.server_id` (no-op if already active/connecting).
    /// Returns `true` when a new generation was actually started.
    pub fn connect(&mut self, params: SessionLaunchParams) -> bool {
        self.launch(params, false)
    }

    /// Terminate any active/connecting session for `params.server_id` and start a fresh one.
    pub fn reconnect(&mut self, params: SessionLaunchParams) -> bool {
        self.launch(params, true)
    }

    fn launch(&mut self, params: SessionLaunchParams, force_restart: bool) -> bool {
        let runtime = Arc::clone(&self.runtime);
        let (_, launched) = self.launch_with(
            params,
            force_restart,
            move |session_id,
                  params,
                  cmd_rx,
                  cmd_tx,
                  event_tx,
                  frames,
                  cancel,
                  clipboard_offer| {
                runtime.spawn(async move {
                    run_session(
                        session_id, params, cmd_rx, cmd_tx, event_tx, frames, cancel, clipboard_offer,
                    )
                    .await;
                })
            },
        );
        launched
    }

    /// Launch an attempt through an injectable runner so lifecycle tests can use a controlled
    /// stand-in instead of opening a real RDP connection.
    fn launch_with(
        &mut self,
        params: SessionLaunchParams,
        force_restart: bool,
        spawn: impl FnOnce(
            u64,
            SessionLaunchParams,
            mpsc::UnboundedReceiver<SessionCommand>,
            mpsc::UnboundedSender<SessionCommand>,
            async_channel::Sender<SessionEvent>,
            Arc<FrameSlot>,
            CancelToken,
            Arc<ClipboardOfferState>,
        ) -> JoinHandle<()>,
    ) -> (u64, bool) {
        let server_id = params.server_id;
        if !force_restart
            && let Some(existing) = self.sessions.get(&server_id)
            && matches!(
                existing.status,
                SessionStatus::Connecting | SessionStatus::Connected { .. }
            )
        {
            return (existing.session_id, false);
        }
        if let Some(old) = self.sessions.remove(&server_id) {
            old.clipboard_offer.revoke();
            old.cancel.cancel();
            old.frames.close();
            let _ = old.cmd_tx.send(SessionCommand::Disconnect);
            old.handle.abort();
        }

        // A replacement connection must never answer reads captured from the old one.
        self.invalidate_connection_generation(server_id);

        let session_id = self.next_session_id;
        self.next_session_id = self.next_session_id.saturating_add(1);
        let clipboard_enabled = params.settings.resources.clipboard;
        let cancel = CancelToken::new();
        let frames = Arc::new(FrameSlot::new());
        let clipboard_offer = Arc::new(ClipboardOfferState::default());

        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
        let cmd_tx_internal = cmd_tx.clone();
        let event_tx = self.event_tx.clone();
        let handle = spawn(
            session_id,
            params,
            cmd_rx,
            cmd_tx_internal,
            event_tx,
            Arc::clone(&frames),
            cancel.clone(),
            Arc::clone(&clipboard_offer),
        );

        self.sessions.insert(
            server_id,
            ActiveSessionEntry {
                session_id,
                cmd_tx,
                cancel,
                handle,
                status: SessionStatus::Connecting,
                cancelled: false,
                latest_frame: None,
                frames,
                pointer_shape: PointerShape::Default,
                clipboard_enabled,
                clipboard_offered: false,
                clipboard_offer,
            },
        );
        (session_id, true)
    }

    /// Cancel a pending attempt, or gracefully disconnect a connected session.
    ///
    /// Cancellation clears the cached Connecting state immediately, so the UI does not wait
    /// for a stalled peer before allowing a retry.
    pub fn disconnect(&mut self, server_id: NodeId) -> DisconnectOutcome {
        let outcome = if let Some(entry) = self.sessions.get_mut(&server_id) {
            if entry.clipboard_offered {
                let _ = entry.cmd_tx.send(SessionCommand::RevokeLocalClipboardOffer);
                entry.clipboard_offer.revoke();
                entry.clipboard_offered = false;
            }
            match &entry.status {
                SessionStatus::Connecting => {
                    entry.cancelled = true;
                    entry.cancel.cancel();
                    entry.status = SessionStatus::Disconnected;
                    entry.latest_frame = None;
                    entry.frames.close();
                    DisconnectOutcome::Cancelled {
                        session_id: entry.session_id,
                    }
                }
                SessionStatus::Connected { .. } => {
                    let _ = entry.cmd_tx.send(SessionCommand::Disconnect);
                    DisconnectOutcome::Graceful {
                        session_id: entry.session_id,
                    }
                }
                SessionStatus::Disconnected | SessionStatus::Error(_) => DisconnectOutcome::Idle,
            }
        } else {
            DisconnectOutcome::Idle
        };
        self.forget_local_offer(server_id);
        outcome
    }

    /// Send a command to an active session if connected/connecting.
    pub fn send_command(&self, server_id: NodeId, cmd: SessionCommand) {
        if let Some(entry) = self.sessions.get(&server_id) {
            let _ = entry.cmd_tx.send(cmd);
        }
    }

    /// Record the Server whose connection currently owns local clipboard sharing.
    ///
    /// Switching away revokes the previous connection's offer; no content is forwarded to
    /// the newly selected Server. Calling this repeatedly with the same value is a no-op so
    /// canvas refreshes cannot invalidate an in-flight read.
    pub fn set_clipboard_active(&mut self, active: Option<NodeId>) {
        if self.clipboard_active_server == active {
            return;
        }
        self.clipboard_active_server = active;
        self.clipboard_epoch = self.clipboard_epoch.wrapping_add(1);
        self.last_local_offer = None;

        let mut revocations = Vec::new();
        for (&server_id, entry) in &mut self.sessions {
            if entry.clipboard_offered && Some(server_id) != active {
                entry.clipboard_offer.revoke();
                entry.clipboard_offered = false;
                revocations.push(entry.cmd_tx.clone());
            }
        }
        for tx in revocations {
            let _ = tx.send(SessionCommand::RevokeLocalClipboardOffer);
        }
    }

    /// Capture the only eligible recipient before starting an asynchronous clipboard read.
    ///
    /// Returns `None` when the foreground Server is not connected or has clipboard
    /// redirection disabled, even if another background connection would be eligible.
    #[must_use]
    pub fn begin_local_clipboard_read(
        &mut self,
        active: Option<NodeId>,
    ) -> Option<ClipboardReadTicket> {
        self.set_clipboard_active(active);
        let server_id = active?;
        let entry = self.sessions.get(&server_id)?;
        if !matches!(entry.status, SessionStatus::Connected { .. }) || !entry.clipboard_enabled {
            return None;
        }
        Some(ClipboardReadTicket {
            target: ClipboardTarget {
                server_id,
                session_id: entry.session_id,
            },
            activation_epoch: self.clipboard_epoch,
        })
    }

    /// Route a local text offer captured by `begin_local_clipboard_read`.
    pub fn offer_local_clipboard_text(
        &mut self,
        active: Option<NodeId>,
        ticket: ClipboardReadTicket,
        source: ClipboardOfferSource,
        text: &str,
    ) -> ClipboardRouteOutcome {
        self.offer_local_clipboard_payload(
            active,
            ticket,
            source,
            ClipboardPayload::Text(text.to_owned()),
        )
    }

    /// Route a local file/folder offer captured by `begin_local_clipboard_read`.
    pub fn offer_local_clipboard_files(
        &mut self,
        active: Option<NodeId>,
        ticket: ClipboardReadTicket,
        source: ClipboardOfferSource,
        paths: &[PathBuf],
    ) -> ClipboardRouteOutcome {
        self.offer_local_clipboard_payload(
            active,
            ticket,
            source,
            ClipboardPayload::Files(paths.to_vec()),
        )
    }

    fn offer_local_clipboard_payload(
        &mut self,
        active: Option<NodeId>,
        ticket: ClipboardReadTicket,
        source: ClipboardOfferSource,
        payload: ClipboardPayload,
    ) -> ClipboardRouteOutcome {
        self.set_clipboard_active(active);
        if source == ClipboardOfferSource::RemoteWrite {
            return ClipboardRouteOutcome::RemoteEcho;
        }
        if payload.is_empty() {
            return ClipboardRouteOutcome::Empty;
        }
        if let Err(outcome) = self.clipboard_offer_eligible(active, ticket) {
            return outcome;
        }
        if source == ClipboardOfferSource::Revalidate {
            if self.last_remote_payload.as_ref() == Some(&payload) {
                return ClipboardRouteOutcome::RemoteEcho;
            }
            if self
                .last_local_offer
                .as_ref()
                .is_none_or(|(target, _)| *target != ticket.target)
            {
                return ClipboardRouteOutcome::NotRevalidated;
            }
        }
        if self
            .last_local_offer
            .as_ref()
            .is_some_and(|(target, last)| *target == ticket.target && *last == payload)
        {
            return ClipboardRouteOutcome::Duplicate;
        }

        let Some(entry) = self.sessions.get_mut(&ticket.target.server_id) else {
            return ClipboardRouteOutcome::StaleRead;
        };
        let reservation = entry.clipboard_offer.reserve();
        let cmd = match &payload {
            ClipboardPayload::Text(text) => SessionCommand::LocalClipboardChanged(reservation, text.clone()),
            ClipboardPayload::Files(paths) => SessionCommand::LocalClipboardFiles(reservation, paths.clone()),
        };
        if entry.cmd_tx.send(cmd).is_err() {
            return ClipboardRouteOutcome::NoActiveConnection;
        }
        entry.clipboard_offered = true;
        self.last_local_offer = Some((ticket.target, payload));
        ClipboardRouteOutcome::Sent
    }

    fn clipboard_offer_eligible(
        &self,
        active: Option<NodeId>,
        ticket: ClipboardReadTicket,
    ) -> Result<(), ClipboardRouteOutcome> {
        if active != Some(ticket.target.server_id)
            || self.clipboard_active_server != active
            || ticket.activation_epoch != self.clipboard_epoch
        {
            return Err(ClipboardRouteOutcome::StaleRead);
        }
        let Some(entry) = self.sessions.get(&ticket.target.server_id) else {
            return Err(ClipboardRouteOutcome::StaleRead);
        };
        if entry.session_id != ticket.target.session_id {
            return Err(ClipboardRouteOutcome::StaleRead);
        }
        if !matches!(entry.status, SessionStatus::Connected { .. }) {
            return Err(ClipboardRouteOutcome::NoActiveConnection);
        }
        if !entry.clipboard_enabled {
            return Err(ClipboardRouteOutcome::ClipboardDisabled);
        }
        Ok(())
    }

    /// Accept a remote clipboard update only from the foreground, clipboard-enabled
    /// connection. The payload is remembered so it cannot be echoed to another Server.
    pub fn accept_remote_clipboard_text(
        &mut self,
        active: Option<NodeId>,
        server_id: NodeId,
        session_id: u64,
        text: &str,
    ) -> bool {
        self.accept_remote_clipboard_payload(
            active,
            server_id,
            session_id,
            ClipboardPayload::Text(text.to_owned()),
        )
    }

    /// Accept a remote file/folder clipboard update under the same rules as text.
    pub fn accept_remote_clipboard_files(
        &mut self,
        active: Option<NodeId>,
        server_id: NodeId,
        session_id: u64,
        paths: &[PathBuf],
    ) -> bool {
        self.accept_remote_clipboard_payload(
            active,
            server_id,
            session_id,
            ClipboardPayload::Files(paths.to_vec()),
        )
    }

    fn accept_remote_clipboard_payload(
        &mut self,
        active: Option<NodeId>,
        server_id: NodeId,
        session_id: u64,
        payload: ClipboardPayload,
    ) -> bool {
        self.set_clipboard_active(active);
        if payload.is_empty()
            || active != Some(server_id)
            || self.clipboard_active_server != active
        {
            return false;
        }
        let Some(entry) = self.sessions.get(&server_id) else {
            return false;
        };
        if entry.session_id != session_id
            || !entry.clipboard_enabled
            || !matches!(entry.status, SessionStatus::Connected { .. })
        {
            return false;
        }
        self.last_remote_payload = Some(payload);
        // The local clipboard now holds remote content; do not treat an unchanged local
        // offer as something that still needs to be re-sent.
        self.last_local_offer = None;
        true
    }

    fn invalidate_connection_generation(&mut self, server_id: NodeId) {
        if self.clipboard_active_server != Some(server_id) {
            return;
        }
        self.clipboard_epoch = self.clipboard_epoch.wrapping_add(1);
        self.forget_local_offer(server_id);
    }

    fn forget_local_offer(&mut self, server_id: NodeId) {
        if self
            .last_local_offer
            .as_ref()
            .is_some_and(|(target, _)| target.server_id == server_id)
        {
            self.last_local_offer = None;
        }
    }

    /// Returns `true` if `session_id` matches the currently tracked session for `server_id`.
    #[must_use]
    pub fn is_current_session(&self, server_id: NodeId, session_id: u64) -> bool {
        self.sessions
            .get(&server_id)
            .is_some_and(|e| e.session_id == session_id)
    }

    /// Whether `session_id` is still the live, uncancelled setup attempt for this Server.
    #[must_use]
    pub fn is_attempt_pending(&self, server_id: NodeId, session_id: u64) -> bool {
        self.sessions.get(&server_id).is_some_and(|entry| {
            entry.session_id == session_id
                && !entry.cancelled
                && matches!(entry.status, SessionStatus::Connecting)
        })
    }

    /// Whether this Server's current generation was cancelled (including a late activation).
    #[must_use]
    pub fn is_cancelled(&self, server_id: NodeId) -> bool {
        self.sessions
            .get(&server_id)
            .is_some_and(|entry| entry.cancelled)
    }

    /// Update cached state when an event arrives on the UI thread.
    /// Returns `false` if the event belongs to a superseded/stopped session.
    pub fn on_state_changed(
        &mut self,
        server_id: NodeId,
        session_id: u64,
        state: SessionStatus,
    ) -> bool {
        let mut revoke_tx = None;
        let is_current = if let Some(entry) = self.sessions.get_mut(&server_id)
            && entry.session_id == session_id
        {
            if entry.cancelled {
                // A cancelled generation must never publish Connected, even if its worker lost
                // the race after activation. Ask it to close gracefully and keep Disconnected.
                if matches!(state, SessionStatus::Connected { .. }) {
                    let _ = entry.cmd_tx.send(SessionCommand::Disconnect);
                }
                entry.status = SessionStatus::Disconnected;
                entry.latest_frame = None;
                entry.frames.close();
                if entry.clipboard_offered {
                    entry.clipboard_offer.revoke();
                    entry.clipboard_offered = false;
                    revoke_tx = Some(entry.cmd_tx.clone());
                }
                !matches!(state, SessionStatus::Error(_))
            } else {
                entry.status = state.clone();
                if matches!(state, SessionStatus::Disconnected | SessionStatus::Error(_)) {
                    entry.latest_frame = None;
                    entry.frames.close();
                }
                if matches!(state, SessionStatus::Disconnected | SessionStatus::Error(_))
                    && entry.clipboard_offered
                {
                    entry.clipboard_offer.revoke();
                    entry.clipboard_offered = false;
                    revoke_tx = Some(entry.cmd_tx.clone());
                }
                true
            }
        } else {
            false
        };
        if !is_current {
            return false;
        }
        if let Some(tx) = revoke_tx {
            let _ = tx.send(SessionCommand::RevokeLocalClipboardOffer);
        }
        if matches!(state, SessionStatus::Connected { .. }) {
            // A (re)established connection invalidates reads captured against its previous
            // generation, including an in-place size reconnect that keeps the session id.
            self.invalidate_connection_generation(server_id);
        }
        if matches!(state, SessionStatus::Disconnected | SessionStatus::Error(_)) {
            if self
                .last_local_offer
                .as_ref()
                .is_some_and(|(target, _)| *target == ClipboardTarget { server_id, session_id })
            {
                self.last_local_offer = None;
            }
        }
        true
    }

    /// Take the newest pending frame for a live generation and cache it for background display.
    ///
    /// Returns `None` for a superseded, cancelled, or disconnected generation, so late wake
    /// notifications cannot paint or retain an obsolete frame.
    pub fn take_frame(
        &mut self,
        server_id: NodeId,
        session_id: u64,
    ) -> Option<Arc<FrameBuffer>> {
        let entry = self.sessions.get_mut(&server_id)?;
        if entry.session_id != session_id || entry.cancelled || entry.frames.is_closed() {
            return None;
        }
        let frame = entry.frames.take()?;
        entry.latest_frame = Some(Arc::clone(&frame));
        Some(frame)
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
            && !entry.cancelled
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
        for entry in self.sessions.values_mut() {
            entry.clipboard_offer.revoke();
            entry.clipboard_offered = false;
            if matches!(entry.status, SessionStatus::Connecting) {
                entry.cancelled = true;
                entry.cancel.cancel();
                entry.status = SessionStatus::Disconnected;
                entry.latest_frame = None;
                entry.frames.close();
            } else {
                let _ = entry.cmd_tx.send(SessionCommand::Disconnect);
            }
        }
        self.last_local_offer = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    struct Harness {
        manager: SessionManager,
        runtime: Arc<Runtime>,
        event_rx: async_channel::Receiver<SessionEvent>,
    }

    impl Harness {
        fn new() -> Self {
            let runtime = Arc::new(
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .expect("test runtime"),
            );
            let (event_tx, event_rx) = async_channel::unbounded();
            let manager = SessionManager::new(Arc::clone(&runtime), event_tx);
            Self {
                manager,
                runtime,
                event_rx,
            }
        }

        /// Start an attempt through the injectable runner with a worker that never opens a
        /// network connection. Tests drive its events and generations directly.
        fn launch_stub(
            &mut self,
            server_id: NodeId,
            force_restart: bool,
        ) -> (u64, mpsc::UnboundedReceiver<SessionCommand>) {
            let runtime = Arc::clone(&self.runtime);
            let receiver = std::rc::Rc::new(std::cell::RefCell::new(None));
            let receiver_in_runner = std::rc::Rc::clone(&receiver);
            let (session_id, _) = self.manager.launch_with(
                stub_params(server_id),
                force_restart,
                move |_, _, cmd_rx, _, _, _, _, _| {
                    *receiver_in_runner.borrow_mut() = Some(cmd_rx);
                    runtime.spawn(std::future::pending::<()>())
                },
            );
            (
                session_id,
                receiver
                    .borrow_mut()
                    .take()
                    .expect("stub runner captured the command receiver"),
            )
        }

        fn session(
            &mut self,
            server_id: NodeId,
            session_id: u64,
            clipboard_enabled: bool,
            status: SessionStatus,
        ) -> mpsc::UnboundedReceiver<SessionCommand> {
            let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
            let handle = self.runtime.spawn(async {});
            self.manager.sessions.insert(
                server_id,
                ActiveSessionEntry {
                    session_id,
                    cmd_tx,
                    cancel: CancelToken::new(),
                    handle,
                    status,
                    cancelled: false,
                    latest_frame: None,
                    frames: Arc::new(FrameSlot::new()),
                    pointer_shape: PointerShape::Default,
                    clipboard_enabled,
                    clipboard_offered: false,
                    clipboard_offer: Arc::new(ClipboardOfferState::default()),
                },
            );
            cmd_rx
        }
    }

    fn connected() -> SessionStatus {
        SessionStatus::Connected {
            width: 1024,
            height: 768,
        }
    }

    fn stub_params(server_id: NodeId) -> SessionLaunchParams {
        SessionLaunchParams {
            profile_id: Uuid::new_v4(),
            server_id,
            host: "stub.invalid".to_owned(),
            port: 3389,
            initial_width: 1024,
            initial_height: 768,
            settings: crate::model::EffectiveSettings::default(),
            decrypted_password: zeroize::Zeroizing::new(String::new()),
            trusted_fingerprints: Vec::new(),
        }
    }

    fn commands(rx: &mut mpsc::UnboundedReceiver<SessionCommand>) -> Vec<SessionCommand> {
        let mut commands = Vec::new();
        while let Ok(cmd) = rx.try_recv() {
            commands.push(cmd);
        }
        commands
    }

    fn has_text(commands: &[SessionCommand], expected: &str) -> bool {
        commands.iter().any(|cmd| {
            matches!(cmd, SessionCommand::LocalClipboardChanged(_, text) if text == expected)
        })
    }

    fn has_files(commands: &[SessionCommand], expected: &[PathBuf]) -> bool {
        commands.iter().any(|cmd| {
            matches!(cmd, SessionCommand::LocalClipboardFiles(_, paths) if paths == expected)
        })
    }

    fn has_revocation(commands: &[SessionCommand]) -> bool {
        commands
            .iter()
            .any(|cmd| matches!(cmd, SessionCommand::RevokeLocalClipboardOffer))
    }

    #[test]
    fn local_offer_goes_only_to_the_active_connection_and_dedupe_is_target_scoped() {
        let mut harness = Harness::new();
        let server_a = Uuid::new_v4();
        let server_b = Uuid::new_v4();
        let mut rx_a = harness.session(server_a, 10, true, connected());
        let mut rx_b = harness.session(server_b, 20, true, connected());

        let ticket_a = harness
            .manager
            .begin_local_clipboard_read(Some(server_a))
            .expect("active clipboard-enabled recipient");
        assert_eq!(
            harness.manager.offer_local_clipboard_text(
                Some(server_a),
                ticket_a,
                ClipboardOfferSource::LocalCopy,
                "shared text",
            ),
            ClipboardRouteOutcome::Sent
        );
        let sent_to_a = commands(&mut rx_a);
        assert!(has_text(&sent_to_a, "shared text"));
        assert!(rx_b.try_recv().is_err(), "background Server must get nothing");

        // Repeating the same content for the same connection is suppressed there.
        let repeat_a = harness
            .manager
            .begin_local_clipboard_read(Some(server_a))
            .expect("recipient");
        assert_eq!(
            harness.manager.offer_local_clipboard_text(
                Some(server_a),
                repeat_a,
                ClipboardOfferSource::LocalCopy,
                "shared text",
            ),
            ClipboardRouteOutcome::Duplicate
        );
        assert!(rx_a.try_recv().is_err());

        // Switching revokes A, and the same text is a necessary fresh offer for B.
        harness.manager.set_clipboard_active(Some(server_b));
        let revoked_a = commands(&mut rx_a);
        assert!(has_revocation(&revoked_a));
        let ticket_b = harness
            .manager
            .begin_local_clipboard_read(Some(server_b))
            .expect("recipient");
        assert_eq!(
            harness.manager.offer_local_clipboard_text(
                Some(server_b),
                ticket_b,
                ClipboardOfferSource::LocalCopy,
                "shared text",
            ),
            ClipboardRouteOutcome::Sent
        );
        assert!(has_text(&commands(&mut rx_b), "shared text"));
        assert!(rx_a.try_recv().is_err());
    }

    #[test]
    fn no_offer_without_an_active_connection_or_when_active_redirection_is_disabled() {
        let mut harness = Harness::new();
        let disabled_active = Uuid::new_v4();
        let enabled_background = Uuid::new_v4();
        let mut rx_disabled = harness.session(disabled_active, 30, false, connected());
        let mut rx_background = harness.session(enabled_background, 40, true, connected());

        assert!(
            harness
                .manager
                .begin_local_clipboard_read(Some(disabled_active))
                .is_none(),
            "disabled active Server cannot receive a local offer"
        );
        assert!(
            harness
                .manager
                .begin_local_clipboard_read(Some(Uuid::new_v4()))
                .is_none(),
            "an unknown selection is not a connection"
        );
        assert!(
            harness.manager.begin_local_clipboard_read(None).is_none(),
            "no selection cannot receive a local offer"
        );

        // A background connection being clipboard-enabled does not make it a recipient
        // while the foreground selection is disconnected or ineligible.
        assert!(rx_disabled.try_recv().is_err());
        assert!(rx_background.try_recv().is_err());

        let connecting = Uuid::new_v4();
        let mut rx_connecting = harness.session(connecting, 50, true, SessionStatus::Connecting);
        assert!(
            harness
                .manager
                .begin_local_clipboard_read(Some(connecting))
                .is_none()
        );
        assert!(rx_connecting.try_recv().is_err());
    }

    #[test]
    fn late_reads_from_before_a_switch_or_reconnect_reach_neither_connection() {
        let mut harness = Harness::new();
        let server_a = Uuid::new_v4();
        let server_b = Uuid::new_v4();
        let mut rx_a = harness.session(server_a, 60, true, connected());
        let mut rx_b = harness.session(server_b, 61, true, connected());

        let stale_ticket = harness
            .manager
            .begin_local_clipboard_read(Some(server_a))
            .expect("recipient");
        let first_offer = harness
            .manager
            .begin_local_clipboard_read(Some(server_a))
            .expect("recipient");
        assert_eq!(
            harness.manager.offer_local_clipboard_text(
                Some(server_a),
                first_offer,
                ClipboardOfferSource::LocalCopy,
                "first local copy",
            ),
            ClipboardRouteOutcome::Sent
        );
        assert!(has_text(&commands(&mut rx_a), "first local copy"));
        harness.manager.set_clipboard_active(Some(server_b));
        assert_eq!(
            harness.manager.offer_local_clipboard_text(
                Some(server_b),
                stale_ticket,
                ClipboardOfferSource::LocalCopy,
                "late after switch",
            ),
            ClipboardRouteOutcome::StaleRead
        );
        let switched_a = commands(&mut rx_a);
        assert!(has_revocation(&switched_a), "the old offer must be revoked");
        assert!(!has_text(&switched_a, "late after switch"));
        assert!(!has_text(&commands(&mut rx_b), "late after switch"));

        // Replacing the active connection advances its generation even though the Server id
        // and the selected foreground Server stay the same.
        harness.manager.set_clipboard_active(Some(server_a));
        harness.manager.sessions.remove(&server_a);
        let mut rx_a_new = harness.session(server_a, 62, true, connected());
        harness.manager.invalidate_connection_generation(server_a);
        let stale_reconnect_ticket = harness
            .manager
            .begin_local_clipboard_read(Some(server_a))
            .expect("new connection is eligible");
        assert_eq!(
            harness.manager.offer_local_clipboard_text(
                Some(server_a),
                ClipboardReadTicket {
                    target: ClipboardTarget {
                        server_id: server_a,
                        session_id: 60,
                    },
                    activation_epoch: stale_reconnect_ticket.activation_epoch,
                },
                ClipboardOfferSource::LocalCopy,
                "late after reconnect",
            ),
            ClipboardRouteOutcome::StaleRead
        );
        assert!(!has_text(&commands(&mut rx_a_new), "late after reconnect"));
        let fresh = harness
            .manager
            .begin_local_clipboard_read(Some(server_a))
            .expect("recipient");
        assert_eq!(
            harness.manager.offer_local_clipboard_text(
                Some(server_a),
                fresh,
                ClipboardOfferSource::LocalCopy,
                "after reconnect",
            ),
            ClipboardRouteOutcome::Sent
        );
        assert!(has_text(&commands(&mut rx_a_new), "after reconnect"));
    }

    #[test]
    fn background_offers_are_revoked_and_remote_updates_are_filtered() {
        let mut harness = Harness::new();
        let server_a = Uuid::new_v4();
        let server_b = Uuid::new_v4();
        let files = vec![PathBuf::from("/tmp/rdpbandit-synthetic/secret.txt")];
        let mut rx_a = harness.session(server_a, 70, true, connected());
        let mut rx_b = harness.session(server_b, 71, true, connected());

        let ticket = harness
            .manager
            .begin_local_clipboard_read(Some(server_a))
            .expect("recipient");
        assert_eq!(
            harness.manager.offer_local_clipboard_files(
                Some(server_a),
                ticket,
                ClipboardOfferSource::LocalCopy,
                &files,
            ),
            ClipboardRouteOutcome::Sent
        );
        let offered = commands(&mut rx_a);
        let [SessionCommand::LocalClipboardFiles(reservation, paths)] = offered.as_slice() else {
            panic!("expected one file offer");
        };
        assert_eq!(paths, &files);
        let offer_state = Arc::clone(&harness.manager.sessions[&server_a].clipboard_offer);
        assert!(offer_state.activate_reserved(*reservation));
        assert!(offer_state.is_active());

        harness.manager.set_clipboard_active(Some(server_b));
        assert!(!offer_state.is_active(), "backend reads are blocked before the command is drained");
        assert!(!offer_state.activate_reserved(*reservation), "a stale offer cannot reactivate sharing");
        assert!(has_revocation(&commands(&mut rx_a)));
        assert!(
            !harness.manager.accept_remote_clipboard_text(
                Some(server_b),
                server_a,
                70,
                "background secret",
            ),
            "a background connection cannot replace the local clipboard"
        );
        assert!(harness.manager.accept_remote_clipboard_text(
            Some(server_b),
            server_b,
            71,
            "foreground secret",
        ));
        assert!(!harness.manager.accept_remote_clipboard_text(
            Some(server_b),
            server_a,
            71,
            "mismatched server",
        ));
        assert!(rx_a.try_recv().is_err());
        assert!(rx_b.try_recv().is_err());
    }

    #[test]
    fn remote_origin_is_not_echoed_or_relayed_but_a_fresh_local_copy_is() {
        let mut harness = Harness::new();
        let server_a = Uuid::new_v4();
        let server_b = Uuid::new_v4();
        let mut rx_a = harness.session(server_a, 80, true, connected());
        let mut rx_b = harness.session(server_b, 81, true, connected());
        let remote_files = vec![PathBuf::from("/tmp/rdpbandit-synthetic/remote.txt")];

        harness.manager.set_clipboard_active(Some(server_a));
        assert!(harness.manager.accept_remote_clipboard_text(
            Some(server_a),
            server_a,
            80,
            "remote text",
        ));

        harness.manager.set_clipboard_active(Some(server_b));
        let revalidate_text = harness
            .manager
            .begin_local_clipboard_read(Some(server_b))
            .expect("recipient");
        assert_eq!(
            harness.manager.offer_local_clipboard_text(
                Some(server_b),
                revalidate_text,
                ClipboardOfferSource::Revalidate,
                "remote text",
            ),
            ClipboardRouteOutcome::RemoteEcho
        );
        let write_echo = harness
            .manager
            .begin_local_clipboard_read(Some(server_b))
            .expect("recipient");
        assert_eq!(
            harness.manager.offer_local_clipboard_text(
                Some(server_b),
                write_echo,
                ClipboardOfferSource::RemoteWrite,
                "remote text",
            ),
            ClipboardRouteOutcome::RemoteEcho
        );
        assert!(rx_b.try_recv().is_err(), "remote text must not be relayed");

        // A genuine local copy on the current Server starts sharing again. Copying the same
        // text from another application is a fresh offer, not an echo.
        let local_text = harness
            .manager
            .begin_local_clipboard_read(Some(server_b))
            .expect("recipient");
        assert_eq!(
            harness.manager.offer_local_clipboard_text(
                Some(server_b),
                local_text,
                ClipboardOfferSource::LocalCopy,
                "remote text",
            ),
            ClipboardRouteOutcome::Sent
        );
        assert!(has_text(&commands(&mut rx_b), "remote text"));

        // The same rules hold for files, which the remote overwrites on the local clipboard.
        assert!(harness.manager.accept_remote_clipboard_files(
            Some(server_b),
            server_b,
            81,
            &remote_files,
        ));
        let revalidate_files = harness
            .manager
            .begin_local_clipboard_read(Some(server_b))
            .expect("recipient");
        assert_eq!(
            harness.manager.offer_local_clipboard_files(
                Some(server_b),
                revalidate_files,
                ClipboardOfferSource::Revalidate,
                &remote_files,
            ),
            ClipboardRouteOutcome::RemoteEcho
        );
        let local_files_ticket = harness
            .manager
            .begin_local_clipboard_read(Some(server_b))
            .expect("recipient");
        assert_eq!(
            harness.manager.offer_local_clipboard_files(
                Some(server_b),
                local_files_ticket,
                ClipboardOfferSource::LocalCopy,
                &remote_files,
            ),
            ClipboardRouteOutcome::Sent
        );
        assert!(has_files(&commands(&mut rx_b), &remote_files));
        assert!(rx_a.try_recv().is_err());
    }

    #[test]
    fn revalidation_only_repeats_the_previous_offer_for_the_same_connection() {
        let mut harness = Harness::new();
        let server_a = Uuid::new_v4();
        let mut rx_a = harness.session(server_a, 90, true, connected());

        // First revalidation has no previous offer to repeat.
        let no_previous = harness
            .manager
            .begin_local_clipboard_read(Some(server_a))
            .expect("recipient");
        assert_eq!(
            harness.manager.offer_local_clipboard_text(
                Some(server_a),
                no_previous,
                ClipboardOfferSource::Revalidate,
                "pending local copy",
            ),
            ClipboardRouteOutcome::NotRevalidated
        );
        assert!(rx_a.try_recv().is_err());

        let offered = harness
            .manager
            .begin_local_clipboard_read(Some(server_a))
            .expect("recipient");
        assert_eq!(
            harness.manager.offer_local_clipboard_text(
                Some(server_a),
                offered,
                ClipboardOfferSource::LocalCopy,
                "pending local copy",
            ),
            ClipboardRouteOutcome::Sent
        );
        assert!(has_text(&commands(&mut rx_a), "pending local copy"));

        let revalidate = harness
            .manager
            .begin_local_clipboard_read(Some(server_a))
            .expect("recipient");
        assert_eq!(
            harness.manager.offer_local_clipboard_text(
                Some(server_a),
                revalidate,
                ClipboardOfferSource::Revalidate,
                "pending local copy",
            ),
            ClipboardRouteOutcome::Duplicate
        );
        assert!(rx_a.try_recv().is_err());
    }

    #[test]
    fn remote_updates_require_clipboard_redirection_and_a_current_connection() {
        let mut harness = Harness::new();
        let disabled = Uuid::new_v4();
        let enabled = Uuid::new_v4();
        harness.session(disabled, 100, false, connected());
        harness.session(enabled, 101, true, connected());

        assert!(!harness.manager.accept_remote_clipboard_text(
            Some(disabled),
            disabled,
            100,
            "disabled",
        ));
        assert!(harness.manager.accept_remote_clipboard_text(
            Some(enabled),
            enabled,
            101,
            "enabled",
        ));
        assert!(!harness.manager.accept_remote_clipboard_text(
            Some(enabled),
            enabled,
            100,
            "stale session",
        ));
        assert!(!harness.manager.accept_remote_clipboard_text(
            None,
            enabled,
            101,
            "no foreground server",
        ));
        assert!(!harness.manager.accept_remote_clipboard_text(
            Some(enabled),
            Uuid::new_v4(),
            101,
            "unknown server",
        ));
    }

    #[test]
    fn cancelling_a_pending_attempt_is_prompt_and_rejects_late_connected() {
        let mut harness = Harness::new();
        let server = Uuid::new_v4();
        let (session_id, mut commands) = harness.launch_stub(server, false);
        let (cancel, frames) = {
            let entry = &harness.manager.sessions[&server];
            (entry.cancel.clone(), Arc::clone(&entry.frames))
        };
        assert_eq!(harness.manager.status(server), SessionStatus::Connecting);
        assert!(harness.manager.is_attempt_pending(server, session_id));

        assert_eq!(
            harness.manager.disconnect(server),
            DisconnectOutcome::Cancelled { session_id }
        );
        assert_eq!(harness.manager.status(server), SessionStatus::Disconnected);
        assert!(cancel.is_cancelled());
        assert!(frames.is_closed());
        assert!(!harness.manager.is_attempt_pending(server, session_id));
        // Cancellation is not queued on the active-session command channel.
        assert!(commands.try_recv().is_err());
        assert_eq!(
            frames.publish_from(2, 1, &[7; 8]),
            crate::rdp::frames::FramePublish::Rejected
        );

        // The generation is still current, but the cancellation flag is what stops a stale
        // certificate decision or trust record from touching the Profile.
        assert!(harness.manager.is_current_session(server, session_id));
        assert!(harness.manager.is_cancelled(server));

        // A worker that lost the activation race cannot publish Connected afterwards.
        assert!(harness
            .manager
            .on_state_changed(server, session_id, connected()));
        assert_eq!(harness.manager.status(server), SessionStatus::Disconnected);
        assert!(harness.manager.latest_frame(server).is_none());
    }

    #[test]
    fn retry_creates_a_fresh_generation_and_other_servers_keep_their_attempts() {
        let mut harness = Harness::new();
        let first = Uuid::new_v4();
        let other = Uuid::new_v4();
        let stale_session = harness.launch_stub(first, false).0;
        let other_session = harness.launch_stub(other, false).0;
        let stale_cancel = harness.manager.sessions[&first].cancel.clone();
        let stale_frames = Arc::clone(&harness.manager.sessions[&first].frames);
        let other_cancel = harness.manager.sessions[&other].cancel.clone();

        harness.manager.disconnect(first);
        assert!(stale_cancel.is_cancelled());
        assert!(!other_cancel.is_cancelled());
        assert_eq!(harness.manager.status(other), SessionStatus::Connecting);
        assert_eq!(harness.manager.sessions[&other].session_id, other_session);

        let fresh_session = harness.launch_stub(first, true).0;
        assert!(fresh_session > stale_session);
        {
            let entry = &harness.manager.sessions[&first];
            assert_eq!(entry.session_id, fresh_session);
            assert!(!entry.cancelled);
            assert!(!entry.cancel.is_cancelled());
            assert!(!entry.frames.is_closed());
            assert_eq!(entry.status, SessionStatus::Connecting);
        }
        // The replaced generation released its frame slot and rejects late updates.
        assert!(stale_frames.is_closed());
        assert_eq!(
            stale_frames.publish_from(2, 1, &[9; 8]),
            crate::rdp::frames::FramePublish::Rejected
        );
    }

    #[test]
    fn disconnect_of_a_connected_session_still_requests_graceful_shutdown() {
        let mut harness = Harness::new();
        let server = Uuid::new_v4();
        let (session_id, mut commands) = harness.launch_stub(server, false);
        assert!(harness
            .manager
            .on_state_changed(server, session_id, connected()));
        let cancel = harness.manager.sessions[&server].cancel.clone();

        assert_eq!(
            harness.manager.disconnect(server),
            DisconnectOutcome::Graceful { session_id }
        );
        assert!(!cancel.is_cancelled());
        assert!(matches!(
            commands.try_recv(),
            Ok(SessionCommand::Disconnect)
        ));
        assert_eq!(harness.manager.status(server), connected());
    }

    #[test]
    fn paused_consumer_is_bounded_by_session_count_and_sees_each_newest_frame() {
        let mut harness = Harness::new();
        let servers: Vec<NodeId> = (0..3).map(|_| Uuid::new_v4()).collect();
        let mut sessions = Vec::new();
        for &server in &servers {
            sessions.push(harness.launch_stub(server, false).0);
        }

        let mut wakes = 0;
        for (index, (&server, &session_id)) in servers.iter().zip(&sessions).enumerate() {
            let frames = Arc::clone(&harness.manager.sessions[&server].frames);
            for value in 0..32_u8 {
                let pixels = [value; 2 * 1 * 4];
                if frames.publish_from(2, 1, &pixels) == crate::rdp::frames::FramePublish::Wake {
                    wakes += 1;
                    harness
                        .manager
                        .event_tx
                        .try_send(SessionEvent::FrameReady {
                            server_id: server,
                            session_id,
                        })
                        .expect("unbounded event seam");
                }
            }
            assert_eq!(
                wakes,
                index + 1,
                "one wake per flooded session, not one per frame"
            );
        }
        assert_eq!(wakes, servers.len());

        for _ in 0..servers.len() {
            assert!(matches!(
                harness.event_rx.try_recv(),
                Ok(SessionEvent::FrameReady { .. })
            ));
        }
        assert!(harness.event_rx.try_recv().is_err());

        for (&server, &session_id) in servers.iter().zip(&sessions) {
            assert_eq!(
                harness
                    .manager
                    .take_frame(server, session_id)
                    .expect("latest frame per session")
                    .rgba[0],
                31
            );
        }
    }

    #[test]
    fn frame_updates_are_coalesced_delivered_and_released() {
        let mut harness = Harness::new();
        let active = Uuid::new_v4();
        let background = Uuid::new_v4();
        let active_session = harness.launch_stub(active, false).0;
        let background_session = harness.launch_stub(background, false).0;
        assert!(harness
            .manager
            .on_state_changed(active, active_session, connected()));
        assert!(harness
            .manager
            .on_state_changed(background, background_session, connected()));
        let frames = Arc::clone(&harness.manager.sessions[&active].frames);

        let mut wakes = 0;
        for value in 0..64_u8 {
            let pixels = [value; 2 * 1 * 4];
            if frames.publish_from(2, 1, &pixels) == crate::rdp::frames::FramePublish::Wake {
                wakes += 1;
                harness
                    .manager
                    .event_tx
                    .try_send(SessionEvent::FrameReady {
                        server_id: active,
                        session_id: active_session,
                    })
                    .expect("unbounded event seam");
            }
        }
        assert_eq!(wakes, 1, "a flooded slot wakes the UI once");

        // The single frame notification precedes control events; a burst cannot enqueue a
        // long series of obsolete frames ahead of them.
        harness
            .manager
            .event_tx
            .try_send(SessionEvent::StateChanged {
                server_id: active,
                session_id: active_session,
                state: connected(),
            })
            .expect("control event");
        assert!(matches!(
            harness.event_rx.try_recv(),
            Ok(SessionEvent::FrameReady { .. })
        ));
        assert!(matches!(
            harness.event_rx.try_recv(),
            Ok(SessionEvent::StateChanged { .. })
        ));
        assert!(harness.event_rx.try_recv().is_err());

        // Resuming the consumer sees the newest frame and keeps it for background display.
        let newest = harness
            .manager
            .take_frame(active, active_session)
            .expect("newest pending frame");
        assert_eq!(newest.rgba[0], 63);
        assert_eq!(
            harness.manager.latest_frame(active).expect("cached frame").rgba[0],
            63
        );
        assert!(harness.manager.latest_frame(background).is_none());

        // A background session keeps its own newest frame while another is displayed.
        let background_frames = Arc::clone(&harness.manager.sessions[&background].frames);
        assert_eq!(
            background_frames.publish_from(2, 1, &[17; 8]),
            crate::rdp::frames::FramePublish::Wake
        );
        assert!(
            harness
                .manager
                .take_frame(background, background_session)
                .is_some()
        );
        assert_eq!(
            harness
                .manager
                .latest_frame(background)
                .expect("background cache")
                .rgba[0],
            17
        );
        assert_eq!(
            harness
                .manager
                .latest_frame(active)
                .expect("foreground cache")
                .rgba[0],
            63
        );

        // A frame arriving while the UI renders rearms the slot instead of being lost.
        let pixels = [5_u8; 8];
        assert_eq!(
            frames.publish_from(2, 1, &pixels),
            crate::rdp::frames::FramePublish::Wake
        );

        // Stale generations and disconnects reject or release frames.
        assert!(
            harness
                .manager
                .take_frame(active, active_session + 1)
                .is_none()
        );
        assert_eq!(
            harness.manager.disconnect(active),
            DisconnectOutcome::Graceful {
                session_id: active_session
            }
        );
        assert!(harness.manager.on_state_changed(
            active,
            active_session,
            SessionStatus::Disconnected
        ));
        assert!(harness.manager.latest_frame(active).is_none());
        assert!(frames.is_closed());
        assert_eq!(
            frames.publish_from(2, 1, &pixels),
            crate::rdp::frames::FramePublish::Rejected
        );
    }
}
