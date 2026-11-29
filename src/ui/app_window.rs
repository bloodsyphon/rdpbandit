use std::cell::{Cell, RefCell};
use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::Arc;

use gtk4::gdk;
use gtk4::gio;
use gtk4::glib;
use gtk4::glib::variant::ToVariant;
use gtk4::prelude::*;
use tokio::runtime::Runtime;
use uuid::Uuid;

use crate::branding;
use crate::crypto::file_format::{
    open_profile_with_password_deferred_local_key, read_profile_header, try_open_profile_with_cache,
};
use crate::crypto::{CredentialError, OpenOutcome, OpenProfile, SessionUnlockCache};
use crate::model::{
    EffectiveSettings, GroupNode, MoveOutcome, NodeId, NodeKind, NodeSettings, ServerIdentity,
    ServerNode, TrustedCert, resolve_effective_settings,
};
use crate::rdp::client::SessionLaunchParams;
use crate::rdp::session_manager::ClipboardOfferSource;
use crate::rdp::{CertDecision, SessionCommand, SessionEvent, SessionManager, SessionStatus};

use super::appearance;
use super::connection_preparation::{self, PreparationError};
use super::profile_lifecycle::{self, CloseChoice, Effect, SaveIntent, SaveOutcome};
use super::dialogs::{
    DeleteChoice, UnsavedChoice, confirm_delete, confirm_unsaved_changes, pick_open_profile_file,
    pick_save_profile_file,
    show_add_group_dialog, show_cert_prompt_dialog, show_credentials_prompt_dialog,
    show_box_color_window, show_error_dialog, show_move_node_dialog,
    show_password_prompt_dialog,
    show_profile_protection_dialog,
};
use super::menu::{build_menu_bar, register_accelerators};
use super::rdp_canvas::{CanvasCallbacks, RdpPaneWidget};
use super::settings_dialog::{SettingsDialogInput, SettingsSaveResult, show_settings_dialog};
use super::state::{AppState, SelectedNode, SharedState};
use super::tree_view::{
    DropPosition, ServerTreeView, TreeCallbacks, TreeContextAction, TreeNodeData,
};

thread_local! {
    /// Profiles still to be reopened at start-up, in stored order.
    ///
    /// Prompts are stacked one at a time out of this queue: opening several encrypted
    /// profiles must not produce a pile of modal password dialogs at once.
    static RESTORE_QUEUE: RefCell<VecDeque<PathBuf>> = const { RefCell::new(VecDeque::new()) };
    static PROFILE_CLOSE_PENDING: RefCell<profile_lifecycle::CloseGuard> = RefCell::new(profile_lifecycle::CloseGuard::default());
    /// App-lifetime session-cache unlocks, deliberately separate from the open Profiles.
    static SESSION_UNLOCK_CACHE: RefCell<SessionUnlockCache> = RefCell::new(SessionUnlockCache::new());
    /// Open certificate prompts, keyed by Server so a cancelled attempt can dismiss its own
    /// dialog and a stale attempt cannot answer a newer generation's prompt.
    static CERT_PROMPTS: RefCell<HashMap<NodeId, CertPromptEntry>> = RefCell::new(HashMap::new());
}

struct CertPromptEntry {
    session_id: u64,
    /// Set before a programmatic close (supersede, profile close, shutdown) so closing the
    /// dialog does not feed a second cancellation back into the manager.
    programmatic: Rc<Cell<bool>>,
    window: gtk4::Window,
}

fn register_cert_prompt(
    server_id: NodeId,
    session_id: u64,
    programmatic: Rc<Cell<bool>>,
    window: &gtk4::Window,
) {
    let previous = CERT_PROMPTS.with(|prompts| {
        prompts.borrow_mut().insert(
            server_id,
            CertPromptEntry {
                session_id,
                programmatic,
                window: window.clone(),
            },
        )
    });
    if let Some(previous) = previous {
        previous.programmatic.set(true);
        previous.window.close();
    }

    let registered = window.clone();
    window.connect_close_request(move |_| {
        CERT_PROMPTS.with(|prompts| {
            let mut prompts = prompts.borrow_mut();
            let is_registered = prompts
                .get(&server_id)
                .is_some_and(|entry| entry.window == registered);
            if is_registered {
                prompts.remove(&server_id);
            }
        });
        glib::Propagation::Proceed
    });
}

fn dismiss_cert_prompt(server_id: NodeId) {
    let entry = CERT_PROMPTS.with(|prompts| prompts.borrow_mut().remove(&server_id));
    if let Some(entry) = entry {
        entry.programmatic.set(true);
        entry.window.close();
    }
}

/// Dismiss a prompt only when it belongs to `session_id`, so a newer attempt is untouched.
fn dismiss_cert_prompt_for(server_id: NodeId, session_id: u64) {
    let entry = CERT_PROMPTS.with(|prompts| {
        let mut prompts = prompts.borrow_mut();
        let matches = prompts
            .get(&server_id)
            .is_some_and(|entry| entry.session_id == session_id);
        if matches { prompts.remove(&server_id) } else { None }
    });
    if let Some(entry) = entry {
        entry.programmatic.set(true);
        entry.window.close();
    }
}

fn dismiss_all_cert_prompts() {
    let entries: Vec<CertPromptEntry> =
        CERT_PROMPTS.with(|prompts| prompts.borrow_mut().drain().map(|(_, entry)| entry).collect());
    for entry in entries {
        entry.programmatic.set(true);
        entry.window.close();
    }
}

fn try_open_with_session_cache(path: &std::path::Path) -> anyhow::Result<OpenOutcome> {
    SESSION_UNLOCK_CACHE
        .with(|cache| try_open_profile_with_cache(path, &mut cache.borrow_mut()))
}

fn clear_session_unlock_cache() {
    SESSION_UNLOCK_CACHE.with(|cache| cache.borrow_mut().clear());
}

fn invalidate_session_unlock(profile_id: Uuid) {
    SESSION_UNLOCK_CACHE.with(|cache| cache.borrow_mut().invalidate_profile(profile_id));
}

/// Build and run the GTK4 application main loop.
pub fn build_and_run(
    runtime: Arc<Runtime>,
    event_tx: async_channel::Sender<SessionEvent>,
    event_rx: async_channel::Receiver<SessionEvent>,
) -> glib::ExitCode {
    let app = gtk4::Application::builder()
        .application_id(branding::GTK_APPLICATION_ID)
        .build();

    app.connect_startup(|app| {
        appearance::restore_at_startup();
        register_accelerators(app);
    });

    let event_rx_cell = Rc::new(RefCell::new(Some(event_rx)));
    app.connect_activate(move |app| {
        if let Some(existing) = app.active_window() {
            existing.present();
            return;
        }

        let window = gtk4::ApplicationWindow::builder()
            .application(app)
            .title(branding::APP_NAME)
            .default_width(1320)
            .default_height(840)
            .build();

        window.set_icon_name(Some(branding::ICON_NAME));

        let root_vbox = gtk4::Box::new(gtk4::Orientation::Vertical, 0);
        let menu_bar = build_menu_bar();
        root_vbox.append(&menu_bar);

        let tree_view = ServerTreeView::new();
        let pane_widget = RdpPaneWidget::new();
        let canvas = pane_widget.canvas.clone();
        let (tree_scroll, paned) = build_workspace_paned(&tree_view, &pane_widget.overlay);
        root_vbox.append(&paned);

        let status_label = gtk4::Label::new(Some(
            "Ready — Use File → New Profile or File → Open Profile to begin.",
        ));
        status_label.set_xalign(0.0);
        status_label.set_margin_start(10);
        status_label.set_margin_end(10);
        status_label.set_margin_top(4);
        status_label.set_margin_bottom(4);
        status_label.add_css_class("dim-label");
        status_label.add_css_class("caption");
        root_vbox.append(&gtk4::Separator::new(gtk4::Orientation::Horizontal));
        root_vbox.append(&status_label);

        window.set_child(Some(&root_vbox));

        let session_mgr = SessionManager::new(Arc::clone(&runtime), event_tx.clone());
        let state: SharedState = Rc::new(RefCell::new(AppState {
            window: window.clone(),
            tree_scroll,
            status_label,
            profiles: Vec::new(),
            session_mgr,
            selected: None,
            active_server_id: None,
            clipboard_reads: Default::default(),
            tree_view: tree_view.clone(),
            canvas: canvas.clone(),
        }));

        wire_tree_callbacks(&state);
        wire_canvas_callbacks(&state);
        register_window_actions(&window, &state);
        wire_clipboard_sync(&window, &state);

        if let Some(rx) = event_rx_cell.borrow_mut().take() {
            spawn_session_event_loop(Rc::clone(&state), rx);
        }

        let allow_close = Rc::new(Cell::new(false));
        let close_pending = Rc::new(Cell::new(false));
        let state_close = Rc::clone(&state);
        let allow_close_cb = Rc::clone(&allow_close);
        window.connect_close_request(move |win| {
            if allow_close_cb.get() {
                state_close.borrow_mut().session_mgr.disconnect_all();
                clear_session_unlock_cache();
                dismiss_all_cert_prompts();
                return glib::Propagation::Proceed;
            }
            if close_pending.replace(true) {
                return glib::Propagation::Stop;
            }
            let dirty_names: Vec<String> = state_close
                .borrow()
                .profiles
                .iter()
                .filter(|p| p.dirty)
                .map(|p| format!("• {}", p.payload.name))
                .collect();
            if dirty_names.is_empty() {
                close_pending.set(false);
                state_close.borrow_mut().session_mgr.disconnect_all();
                clear_session_unlock_cache();
                dismiss_all_cert_prompts();
                return glib::Propagation::Proceed;
            }

            let state_inner = Rc::clone(&state_close);
            let allow_inner = Rc::clone(&allow_close_cb);
            let pending_inner = Rc::clone(&close_pending);
            let win_c = win.clone();
            confirm_unsaved_changes(win, &dirty_names.join("\n"), move |choice| match choice {
                UnsavedChoice::Cancel => pending_inner.set(false),
                UnsavedChoice::Discard => {
                    pending_inner.set(false);
                    allow_inner.set(true);
                    win_c.close();
                }
                UnsavedChoice::Save => {
                    save_all_dirty_and_close(state_inner, allow_inner, pending_inner, win_c);
                }
            });
            glib::Propagation::Stop
        });
        // Let the unsaved-changes guard veto closure before dismissing About.
        register_about_action(&window);

        window.present();

        // Reopen last session's profiles once the window is on screen, so a password
        // prompt has a parent to sit over.
        let state_restore = Rc::clone(&state);
        glib::idle_add_local_once(move || restore_open_profiles_at_startup(&state_restore));
    });

    app.run_with_args::<&str>(&[])
}

fn build_workspace_paned(
    tree_view: &ServerTreeView,
    pane_overlay: &gtk4::Overlay,
) -> (gtk4::ScrolledWindow, gtk4::Paned) {
    let tree_scroll = gtk4::ScrolledWindow::builder()
        .hscrollbar_policy(gtk4::PolicyType::External)
        .vscrollbar_policy(gtk4::PolicyType::Automatic)
        .vexpand(true)
        .child(tree_view.widget())
        .build();

    // Split-pane workspace with draggable vertical divider bar
    let paned = gtk4::Paned::new(gtk4::Orientation::Horizontal);
    paned.set_vexpand(true);
    paned.set_hexpand(true);
    paned.set_position(270);
    paned.set_wide_handle(true);
    paned.set_start_child(Some(&tree_scroll));
    paned.set_end_child(Some(pane_overlay));
    paned.set_resize_start_child(true);
    paned.set_resize_end_child(true);
    paned.set_shrink_start_child(true);
    paned.set_shrink_end_child(true);
    (tree_scroll, paned)
}

fn wire_tree_callbacks(state: &SharedState) {
    let st_sel = Rc::clone(state);
    let st_act = Rc::clone(state);
    let st_ctx = Rc::clone(state);
    let st_move = Rc::clone(state);

    let tv = state.borrow().tree_view.clone();
    tv.set_callbacks(TreeCallbacks {
        on_select: Box::new(move |node| {
            {
                let mut s = st_sel.borrow_mut();
                s.selected = Some(SelectedNode {
                    profile_id: node.profile_id,
                    node_id: node.node_id,
                    kind: node.kind,
                });
                if node.kind == NodeKind::Server {
                    s.active_server_id = Some(node.node_id);
                }
            }
            if node.kind == NodeKind::Server {
                sync_canvas_to_server(&st_sel, node.node_id);
            }
            sync_selection_actions(&st_sel);
        }),
        on_activate_server: Box::new(move |node| {
            {
                let mut s = st_act.borrow_mut();
                s.selected = Some(SelectedNode {
                    profile_id: node.profile_id,
                    node_id: node.node_id,
                    kind: NodeKind::Server,
                });
                s.active_server_id = Some(node.node_id);
            }
            let already_active = {
                let s = st_act.borrow();
                matches!(
                    s.session_mgr.status(node.node_id),
                    SessionStatus::Connected { .. } | SessionStatus::Connecting
                )
            };
            sync_selection_actions(&st_act);
            if already_active {
                sync_canvas_to_server(&st_act, node.node_id);
                st_act.borrow().canvas.focus_display();
            } else {
                connect_server(&st_act, node.node_id);
            }
        }),
        on_context_action: Box::new(move |action, node| {
            {
                let mut s = st_ctx.borrow_mut();
                s.selected = Some(SelectedNode {
                    profile_id: node.profile_id,
                    node_id: node.node_id,
                    kind: node.kind,
                });
                // Right-clicking a row selects it for the action's benefit, but it must not
                // decide what the canvas shows: Clone, Move, Delete and Properties all act on a
                // node the user is not switching to. Only actions that really put a session on
                // screen set `active_server_id`, and they do it themselves.
                if node.kind == NodeKind::Server
                    && matches!(
                        action,
                        TreeContextAction::Connect
                            | TreeContextAction::Reconnect
                            | TreeContextAction::SendCtrlAltDel
                    )
                {
                    s.active_server_id = Some(node.node_id);
                }
            }
            sync_selection_actions(&st_ctx);
            match action {
                TreeContextAction::Connect => connect_server(&st_ctx, node.node_id),
                TreeContextAction::Disconnect => disconnect_server(&st_ctx, node.node_id),
                TreeContextAction::Reconnect => {
                    reconnect_server(&st_ctx, node.node_id);
                }
                TreeContextAction::SendCtrlAltDel => {
                    st_ctx
                        .borrow()
                        .session_mgr
                        .send_command(node.node_id, SessionCommand::SendCtrlAltDel);
                }
                TreeContextAction::ConnectAll => {
                    let server_ids = {
                        let s = st_ctx.borrow();
                        let group_opt = (node.kind == NodeKind::Group).then_some(node.node_id);
                        s.find_profile(node.profile_id)
                            .map(|p| p.payload.collect_server_ids(group_opt))
                            .unwrap_or_default()
                    };
                    for sid in server_ids {
                        connect_server(&st_ctx, sid);
                    }
                }
                TreeContextAction::DisconnectAll => {
                    let server_ids = {
                        let s = st_ctx.borrow();
                        let group_opt = (node.kind == NodeKind::Group).then_some(node.node_id);
                        s.find_profile(node.profile_id)
                            .map(|p| p.payload.collect_server_ids(group_opt))
                            .unwrap_or_default()
                    };
                    for sid in server_ids {
                        disconnect_server(&st_ctx, sid);
                    }
                }
                TreeContextAction::AddGroup => {
                    let parent_group = (node.kind == NodeKind::Group).then_some(node.node_id);
                    add_group_flow(&st_ctx, node.profile_id, parent_group);
                }
                TreeContextAction::AddServer => {
                    let parent_group = (node.kind == NodeKind::Group).then_some(node.node_id);
                    add_server_flow(&st_ctx, node.profile_id, parent_group);
                }
                TreeContextAction::SaveProfile => {
                    save_profile_flow(&st_ctx, node.profile_id, false, |_| {});
                }
                TreeContextAction::SaveProfileAs => {
                    save_profile_flow(&st_ctx, node.profile_id, true, |_| {});
                }
                TreeContextAction::ChangeProtection => {
                    change_protection_flow(&st_ctx, node.profile_id);
                }
                TreeContextAction::CloseProfile => {
                    close_profile_flow(&st_ctx, node.profile_id);
                }
                TreeContextAction::DeleteNode => {
                    delete_node_flow(&st_ctx, node.profile_id, node.node_id);
                }
                TreeContextAction::Properties => {
                    open_properties_flow(&st_ctx, node.profile_id, node.node_id, node.kind);
                }
                TreeContextAction::CloneNode => {
                    clone_server_flow(&st_ctx, node.profile_id, node.node_id);
                }
                TreeContextAction::MoveNode => {
                    move_node_dialog_flow(&st_ctx, node.profile_id, node.node_id, node.kind);
                }
                TreeContextAction::MoveGroupUp => {
                    reorder_group_flow(&st_ctx, node.profile_id, node.node_id, -1);
                }
                TreeContextAction::MoveGroupDown => {
                    reorder_group_flow(&st_ctx, node.profile_id, node.node_id, 1);
                }
                TreeContextAction::SetBoxColor => {
                    let win = st_ctx.borrow().window.clone();
                    open_box_color_flow(&st_ctx, &win, node.profile_id, node.node_id);
                }
            }
        }),
        on_move_node: Box::new(move |source, target, position| {
            move_node_drop(&st_move, target.profile_id, source.node_id, target, position);
        }),
    });
}

fn wire_canvas_callbacks(state: &SharedState) {
    let st_in = Rc::clone(state);
    let st_res = Rc::clone(state);
    let st_conn = Rc::clone(state);
    let st_canc = Rc::clone(state);

    let canvas = state.borrow().canvas.clone();
    canvas.set_callbacks(CanvasCallbacks {
        on_input: Box::new(move |server_id, ops| {
            st_in
                .borrow()
                .session_mgr
                .send_command(server_id, SessionCommand::Input(ops));
        }),
        on_pane_resized: Box::new(move |server_id, width, height| {
            let should_resize = {
                let s = st_res.borrow();
                connection_preparation::resize_enabled(&s.profiles, server_id)
            };
            if should_resize {
                st_res
                    .borrow()
                    .session_mgr
                    .send_command(server_id, SessionCommand::Resize { width, height });
            }
        }),
        on_connect_requested: Box::new(move |server_id| {
            connect_server(&st_conn, server_id);
        }),
        on_cancel_requested: Box::new(move |server_id| {
            disconnect_server(&st_canc, server_id);
        }),
    });
}

fn register_about_action(window: &gtk4::ApplicationWindow) {
    let win = window.downgrade();
    let about = Rc::new(RefCell::new(None::<gtk4::Window>));
    let action = gio::SimpleAction::new("about", None);
    let about_on_activate = Rc::clone(&about);
    action.connect_activate(move |_, _| {
        let existing = about_on_activate.borrow().clone();
        if let Some(dialog) = existing {
            if dialog.is_visible() {
                dialog.present();
                return;
            }
            about_on_activate.borrow_mut().take();
        }

        let Some(win) = win.upgrade() else { return; };
        let dialog = super::dialogs::show_about_dialog(&win);
        *about_on_activate.borrow_mut() = Some(dialog.clone());
        let about_ref = Rc::clone(&about_on_activate);
        dialog.connect_close_request(move |_| {
            about_ref.borrow_mut().take();
            glib::Propagation::Proceed
        });
    });
    window.add_action(&action);

    let about_on_parent_close = Rc::clone(&about);
    window.connect_close_request(move |_| {
        let dialog = about_on_parent_close.borrow_mut().take();
        if let Some(dialog) = dialog {
            dialog.close();
        }
        glib::Propagation::Proceed
    });
}

fn register_window_actions(window: &gtk4::ApplicationWindow, state: &SharedState) {
    let add_action = |name: &str, handler: Box<dyn Fn()>| {
        let act = gio::SimpleAction::new(name, None);
        act.connect_activate(move |_, _| handler());
        window.add_action(&act);
    };

    {
        let st = Rc::clone(state);
        add_action("new-profile", Box::new(move || new_profile_flow(&st)));
    }
    {
        let st = Rc::clone(state);
        add_action(
            "open-profile",
            Box::new(move || {
                let win = st.borrow().window.clone();
                let st2 = Rc::clone(&st);
                pick_open_profile_file(&win, move |path| {
                    open_profile_flow(&st2, path, None);
                });
            }),
        );
    }
    {
        let st = Rc::clone(state);
        add_action(
            "save-profile",
            Box::new(move || {
                let pid = st.borrow().active_profile_id();
                if let Some(pid) = pid {
                    save_profile_flow(&st, pid, false, |_| {});
                }
            }),
        );
    }
    {
        let st = Rc::clone(state);
        add_action(
            "save-profile-as",
            Box::new(move || {
                let pid = st.borrow().active_profile_id();
                if let Some(pid) = pid {
                    save_profile_flow(&st, pid, true, |_| {});
                }
            }),
        );
    }
    {
        let st = Rc::clone(state);
        add_action(
            "close-profile",
            Box::new(move || {
                let pid = st.borrow().active_profile_id();
                if let Some(pid) = pid {
                    close_profile_flow(&st, pid);
                }
            }),
        );
    }
    {
        let win = window.clone();
        add_action("quit", Box::new(move || win.close()));
    }
    {
        let st = Rc::clone(state);
        add_action(
            "add-group",
            Box::new(move || {
                let target = {
                    let s = st.borrow();
                    s.selected.map(|sel| {
                        let parent_g = (sel.kind == NodeKind::Group).then_some(sel.node_id);
                        (sel.profile_id, parent_g)
                    }).or_else(|| s.profiles.first().map(|p| (p.profile_id, None)))
                };
                if let Some((pid, gid)) = target {
                    add_group_flow(&st, pid, gid);
                }
            }),
        );
    }
    {
        let st = Rc::clone(state);
        add_action(
            "add-server",
            Box::new(move || {
                let target = {
                    let s = st.borrow();
                    s.selected.map(|sel| {
                        let parent_g = (sel.kind == NodeKind::Group).then_some(sel.node_id);
                        (sel.profile_id, parent_g)
                    }).or_else(|| s.profiles.first().map(|p| (p.profile_id, None)))
                };
                if let Some((pid, gid)) = target {
                    add_server_flow(&st, pid, gid);
                }
            }),
        );
    }
    {
        let window_for_settings = window.clone();
        add_action(
            "app-settings",
            Box::new(move || {
                crate::ui::settings_window::show_app_settings_window(&window_for_settings);
            }),
        );
    }
    {
        // Enabled only while something is selected: with nothing to act on, an entry that
        // silently does nothing is just noise.
        let st = Rc::clone(state);
        let act = gio::SimpleAction::new("properties", None);
        act.set_enabled(false);
        act.connect_activate(move |_, _| {
            let sel = st.borrow().selected;
            if let Some(sel) = sel {
                open_properties_flow(&st, sel.profile_id, sel.node_id, sel.kind);
            }
        });
        window.add_action(&act);
    }
    {
        let st = Rc::clone(state);
        add_action(
            "delete-node",
            Box::new(move || {
                let sel = st.borrow().selected;
                if let Some(sel) = sel
                    && sel.kind != NodeKind::Profile
                {
                    delete_node_flow(&st, sel.profile_id, sel.node_id);
                }
            }),
        );
    }
    {
        let st = Rc::clone(state);
        add_action(
            "toggle-tree",
            Box::new(move || {
                let s = st.borrow();
                let visible = s.tree_scroll.is_visible();
                s.tree_scroll.set_visible(!visible);
            }),
        );
    }
    {
        let st = Rc::clone(state);
        add_action(
            "toggle-fullscreen",
            Box::new(move || {
                let win = st.borrow().window.clone();
                if win.is_fullscreen() {
                    win.unfullscreen();
                } else {
                    win.fullscreen();
                }
            }),
        );
    }
    {
        let action = gio::SimpleAction::new_stateful(
            "toggle-dark",
            None,
            &appearance::stored_dark().to_variant(),
        );
        action.connect_activate(move |action, _| {
            let dark = !action
                .state()
                .and_then(|state| state.get::<bool>())
                .unwrap_or(false);
            action.set_state(&dark.to_variant());
            appearance::set_dark(dark);
        });
        window.add_action(&action);
    }
    {
        let st = Rc::clone(state);
        add_action(
            "connect-selected",
            Box::new(move || {
                let sel = st.borrow().selected;
                if let Some(sel) = sel
                    && sel.kind == NodeKind::Server
                {
                    connect_server(&st, sel.node_id);
                }
            }),
        );
    }
    {
        let st = Rc::clone(state);
        add_action(
            "disconnect-selected",
            Box::new(move || {
                let sid = st.borrow().active_server_id;
                if let Some(sid) = sid {
                    disconnect_server(&st, sid);
                }
            }),
        );
    }
    {
        let st = Rc::clone(state);
        add_action(
            "reconnect-selected",
            Box::new(move || {
                let sid = st.borrow().active_server_id;
                if let Some(sid) = sid {
                    reconnect_server(&st, sid);
                }
            }),
        );
    }
    {
        let st = Rc::clone(state);
        add_action(
            "send-cad",
            Box::new(move || {
                let s = st.borrow();
                if let Some(sid) = s.active_server_id {
                    s.session_mgr
                        .send_command(sid, SessionCommand::SendCtrlAltDel);
                }
            }),
        );
    }
}

fn sync_local_clipboard(
    cb: &gdk::Clipboard,
    state: &SharedState,
    source: ClipboardOfferSource,
) {
    if source == ClipboardOfferSource::RemoteWrite {
        return;
    }
    let (ticket, generation) = {
        let mut s = state.borrow_mut();
        let generation = match source {
            ClipboardOfferSource::LocalCopy => Some(s.clipboard_reads.begin_change()),
            ClipboardOfferSource::Revalidate => Some(s.clipboard_reads.begin_recheck()),
            ClipboardOfferSource::RemoteWrite => None,
        };
        let active = s.active_server_id;
        let ticket = s.session_mgr.begin_local_clipboard_read(active);
        (ticket, generation)
    };
    let (Some(ticket), Some(generation)) = (ticket, generation) else {
        return;
    };

    let formats = cb.formats();
    if formats.contains_type(gdk::FileList::static_type())
        || formats.contain_mime_type("text/uri-list")
        || formats.contain_mime_type("x-special/gnome-copied-files")
    {
        let st_cb = Rc::clone(state);
        cb.read_value_async(
            gdk::FileList::static_type(),
            glib::Priority::DEFAULT,
            gio::Cancellable::NONE,
            move |res| {
                let val = match res {
                    Ok(val) => val,
                    Err(err) => {
                        tracing::debug!(%err, "Failed reading GdkFileList from clipboard");
                        return;
                    }
                };
                let Ok(file_list) = val.get::<gdk::FileList>() else {
                    return;
                };
                let paths: Vec<PathBuf> = file_list
                    .files()
                    .into_iter()
                    .filter_map(|f| f.path())
                    .filter(|p| p.exists())
                    .collect();
                if paths.is_empty() {
                    return;
                }
                let mut s = st_cb.borrow_mut();
                if !s.clipboard_reads.is_current(generation) {
                    return;
                }
                let active = s.active_server_id;
                let _ = s
                    .session_mgr
                    .offer_local_clipboard_files(active, ticket, source, &paths);
            },
        );
    } else {
        let st_cb = Rc::clone(state);
        cb.read_text_async(gio::Cancellable::NONE, move |res| {
            if let Ok(Some(gstr)) = res {
                let text = gstr.to_string();
                let mut s = st_cb.borrow_mut();
                if !s.clipboard_reads.is_current(generation) {
                    return;
                }
                let active = s.active_server_id;
                let _ = s
                    .session_mgr
                    .offer_local_clipboard_text(active, ticket, source, &text);
            }
        });
    }
}

fn wire_clipboard_sync(window: &gtk4::ApplicationWindow, state: &SharedState) {
    let Some(display) = gdk::Display::default() else {
        return;
    };
    let clipboard = display.clipboard();

    let st_changed = Rc::clone(state);
    clipboard.connect_changed(move |cb| {
        let source = if cb.is_local() {
            ClipboardOfferSource::RemoteWrite
        } else {
            ClipboardOfferSource::LocalCopy
        };
        sync_local_clipboard(cb, &st_changed, source);
    });

    let st_active = Rc::clone(state);
    let cb_active = clipboard;
    window.connect_is_active_notify(move |win| {
        if win.is_active() {
            sync_local_clipboard(&cb_active, &st_active, ClipboardOfferSource::Revalidate);
        }
    });
}

fn spawn_session_event_loop(state: SharedState, rx: async_channel::Receiver<SessionEvent>) {
    glib::spawn_future_local(async move {
        while let Ok(ev) = rx.recv().await {
            match ev {
                SessionEvent::StateChanged {
                    server_id,
                    session_id,
                    state: status,
                } => {
                    let update = {
                        let mut s = state.borrow_mut();
                        if !s.session_mgr.on_state_changed(
                            server_id,
                            session_id,
                            status.clone(),
                        ) {
                            None
                        } else {
                            let is_active = s.active_server_id == Some(server_id);
                            let effective_status = s.session_mgr.status(server_id);
                            let (dn, h, pt) = connection_preparation::resolve_server(&s.profiles, server_id)
                                .map(|(_, srv, eff)| (
                                    srv.server.tree_label().to_owned(),
                                    srv.server.host.clone(),
                                    eff.resources.keyboard_passthrough,
                                ))
                                .unwrap_or_else(|| {
                                    ("Server".to_owned(), String::new(), Default::default())
                                });
                            let frame = s.session_mgr.latest_frame(server_id);
                            let ptr = s.session_mgr.pointer_shape(server_id);
                            Some((is_active, dn, h, effective_status, frame, pt, ptr))
                        }
                    };
                    let Some((is_active, display_name, host, effective_status, frame, pt, pointer)) = update else {
                        continue;
                    };
                    if matches!(status, SessionStatus::Disconnected | SessionStatus::Error(_)) {
                        dismiss_cert_prompt_for(server_id, session_id);
                    }
                    refresh_tree(&state);
                    if is_active {
                        {
                            let s = state.borrow();
                            s.canvas.show_server_state(
                                server_id,
                                &display_name,
                                &host,
                                &effective_status,
                                frame,
                                pt,
                                pointer,
                            );
                            update_status_bar(&s, Some((&display_name, &effective_status)));
                        }
                        // Selection changes never re-offer the clipboard to a newly
                        // selected Server; sharing resumes on the next local copy.
                    }
                }
                SessionEvent::FrameReady {
                    server_id,
                    session_id,
                } => {
                    let (frame, is_active) = {
                        let mut s = state.borrow_mut();
                        let Some(frame) = s.session_mgr.take_frame(server_id, session_id) else {
                            continue;
                        };
                        (frame, s.active_server_id == Some(server_id))
                    };
                    if is_active {
                        state.borrow().canvas.update_frame(&frame);
                    }
                }
                SessionEvent::PointerChanged {
                    server_id,
                    session_id,
                    shape,
                } => {
                    let is_active = {
                        let mut s = state.borrow_mut();
                        s.session_mgr.on_pointer_changed(server_id, session_id, shape)
                            && s.active_server_id == Some(server_id)
                    };
                    if is_active {
                        state.borrow().canvas.apply_pointer_shape(shape);
                    }
                }
                SessionEvent::CertPrompt {
                    server_id,
                    session_id,
                    cert,
                    responder,
                } => {
                    // A prompt for a superseded/cancelled attempt must not be shown. Rejecting
                    // releases any worker still waiting on this responder.
                    let live = {
                        let s = state.borrow();
                        s.session_mgr.is_attempt_pending(server_id, session_id)
                    };
                    if !live {
                        let _ = responder.send(CertDecision::Reject);
                        continue;
                    }
                    let win = state.borrow().window.clone();
                    dismiss_cert_prompt(server_id);
                    let programmatic = Rc::new(Cell::new(false));
                    let programmatic_in_cancel = Rc::clone(&programmatic);
                    let st_prompt = Rc::clone(&state);
                    let on_cancel = move || {
                        if !programmatic_in_cancel.get() {
                            let _ = cancel_pending_attempt(&st_prompt, server_id);
                        }
                    };
                    let dialog = show_cert_prompt_dialog(&win, &cert, responder, on_cancel);
                    register_cert_prompt(server_id, session_id, programmatic, &dialog);
                }
                SessionEvent::PersistTrustedCert {
                    profile_id,
                    server_id,
                    session_id,
                    cert,
                } => {
                    // Generation gate: a cancelled or superseded attempt must not alter the
                    // Profile even if this event was already queued when it was cancelled.
                    let live = {
                        let s = state.borrow();
                        s.session_mgr.is_current_session(server_id, session_id)
                            && !s.session_mgr.is_cancelled(server_id)
                    };
                    if !live {
                        continue;
                    }
                    handle_trusted_certificate(&state, profile_id, cert);
                }
                SessionEvent::RemoteClipboardText {
                    server_id,
                    session_id,
                    text,
                } => {
                    let accepted = {
                        let mut s = state.borrow_mut();
                        let active = s.active_server_id;
                        let accepted = s.session_mgr.accept_remote_clipboard_text(
                            active,
                            server_id,
                            session_id,
                            &text,
                        );
                        if accepted {
                            s.clipboard_reads.invalidate_pending();
                        }
                        accepted
                    };
                    if accepted {
                        if let Some(display) = gdk::Display::default() {
                            display.clipboard().set_text(&text);
                        }
                    }
                }
                SessionEvent::RemoteClipboardFiles {
                    server_id,
                    session_id,
                    paths,
                } => {
                    let accepted = {
                        let mut s = state.borrow_mut();
                        let active = s.active_server_id;
                        let accepted = s.session_mgr.accept_remote_clipboard_files(
                            active,
                            server_id,
                            session_id,
                            &paths,
                        );
                        if accepted {
                            s.clipboard_reads.invalidate_pending();
                        }
                        accepted
                    };
                    if accepted {
                        let status_label = state.borrow().status_label.clone();
                        if let Some(display) = gdk::Display::default() {
                            let gio_files: Vec<gio::File> =
                                paths.iter().map(gio::File::for_path).collect();
                            let file_list = gdk::FileList::from_array(&gio_files);
                            let uris: Vec<String> =
                                gio_files.iter().map(|f| f.uri().to_string()).collect();
                            let mut uri_list = uris.join("\r\n");
                            uri_list.push_str("\r\n");
                            let gnome_files = format!("copy\n{}", uris.join("\n"));

                            let provider = gdk::ContentProvider::new_union(&[
                                gdk::ContentProvider::for_value(&file_list.to_value()),
                                gdk::ContentProvider::for_bytes(
                                    "text/uri-list",
                                    &glib::Bytes::from(uri_list.as_bytes()),
                                ),
                                gdk::ContentProvider::for_bytes(
                                    "x-special/gnome-copied-files",
                                    &glib::Bytes::from(gnome_files.as_bytes()),
                                ),
                            ]);
                            let _ = display.clipboard().set_content(Some(&provider));
                        }
                        status_label.set_text(&format!(
                            "Copied {} item(s) from remote — ready to paste",
                            paths.len()
                        ));
                    }
                }
                SessionEvent::ResizeUnavailable {
                    server_id,
                    session_id,
                } => {
                    let is_active = {
                        let s = state.borrow();
                        s.session_mgr.is_current_session(server_id, session_id)
                            && s.active_server_id == Some(server_id)
                    };
                    if is_active {
                        state.borrow().status_label.set_text(
                            "Display Control resize is unavailable — the remote desktop is scaled locally and the session stays connected.",
                        );
                    }
                }
            }
        }
    });
}

fn refresh_tree(state: &SharedState) {
    {
        let s = state.borrow();
        let sel_id = s.selected.map(|x| x.node_id);
        s.tree_view.refresh(&s.profiles, &s.session_mgr, sel_id);
    }
    sync_selection_actions(state);
}

/// Keep Edit-menu entries that act on the selection honest, so Properties is insensitive
/// while nothing is selected.
fn sync_selection_actions(state: &SharedState) {
    let window = {
        let s = state.borrow();
        s.window.clone()
    };
    let has_selection = state.borrow().selected.is_some();
    if let Some(action) = window
        .lookup_action("properties")
        .and_downcast::<gio::SimpleAction>()
    {
        action.set_enabled(has_selection);
    }
}

fn sync_canvas_to_server(state: &SharedState, server_id: NodeId) {
    // Canvas synchronization follows every foreground Server change. Recording it here
    // revokes the previous connection's offer; repeated calls for the same Server are no-ops.
    state.borrow_mut().session_mgr.set_clipboard_active(Some(server_id));
    let snapshot = {
        let s = state.borrow();
        let canvas = s.canvas.clone();
        let status_label = s.status_label.clone();
        match connection_preparation::resolve_server(&s.profiles, server_id) {
            Some((_, srv, eff)) => {
                let status = s.session_mgr.status(server_id);
                let frame = s.session_mgr.latest_frame(server_id);
                let pointer = s.session_mgr.pointer_shape(server_id);
                let label = srv.server.tree_label().to_owned();
                let host = srv.server.host.clone();
                Some((
                    canvas,
                    status_label,
                    label,
                    host,
                    status,
                    frame,
                    eff.resources.keyboard_passthrough,
                    pointer,
                ))
            }
            None => {
                drop(s);
                state.borrow_mut().session_mgr.set_clipboard_active(None);
                canvas.show_empty(None);
                return;
            }
        }
    };
    if let Some((canvas, status_label, label, host, status, frame, pt, pointer)) = snapshot {
        canvas.show_server_state(server_id, &label, &host, &status, frame, pt, pointer);
        update_status_label(&status_label, Some((&label, &status)));
    }
}

fn update_status_bar(s: &AppState, info: Option<(&str, &SessionStatus)>) {
    update_status_label(&s.status_label, info);
}

fn update_status_label(status_label: &gtk4::Label, info: Option<(&str, &SessionStatus)>) {
    match info {
        Some((name, SessionStatus::Connected { width, height })) => {
            status_label.set_text(&format!("Connected: {name} ({width}×{height})"));
        }
        Some((name, SessionStatus::Connecting)) => {
            status_label.set_text(&format!("Connecting to {name}..."));
        }
        Some((name, SessionStatus::Error(e))) => {
            status_label.set_text(&format!("Error on {name}: {e}"));
        }
        Some((name, SessionStatus::Disconnected)) => {
            status_label.set_text(&format!("Selected: {name} (Disconnected)"));
        }
        None => {
            status_label.set_text("Ready");
        }
    }
}

fn connect_server(state: &SharedState, server_id: NodeId) {
    start_connection(state, server_id, false);
}

fn reconnect_server(state: &SharedState, server_id: NodeId) {
    start_connection(state, server_id, true);
}

fn start_connection(state: &SharedState, server_id: NodeId, force_restart: bool) {
    // A requested foreground connection immediately owns clipboard sharing, even while
    // credentials are prompted; the previous Server's offer must not linger.
    state.borrow_mut().session_mgr.set_clipboard_active(Some(server_id));
    enum ConnectPlan {
        Ready(SessionLaunchParams),
        NeedsCredentials {
            win: gtk4::ApplicationWindow,
            profile_id: Uuid,
            server_label: String,
            host: String,
            initial_domain: String,
        },
        Invalid(String),
    }

    let plan = {
        let s = state.borrow();
        let result = connection_preparation::prepare_launch(
            &s.profiles,
            server_id,
            s.canvas.current_pane_size(),
            None,
        );
        match result {
            Ok(params) => ConnectPlan::Ready(params),
            Err(PreparationError::NeedsCredentials { profile_id, server_label, host, initial_domain }) => ConnectPlan::NeedsCredentials {
                win: s.window.clone(), profile_id, server_label, host, initial_domain,
            },
            Err(error @ PreparationError::EmptyHost) => {
                ConnectPlan::Invalid(error.user_message())
            }
            Err(error @ PreparationError::UnreadableCredential { .. }) => {
                ConnectPlan::Invalid(error.user_message())
            }
            Err(PreparationError::MissingServer) => return,
        }
    };

    match plan {
        ConnectPlan::Ready(params) => launch_session(state, server_id, params, force_restart),
        ConnectPlan::NeedsCredentials { win, profile_id, server_label, host, initial_domain } => {
            let st = Rc::clone(state);
            show_credentials_prompt_dialog(&win, &server_label, &host, &initial_domain, move |maybe_creds| {
                let Some(creds) = maybe_creds else { return; };
                {
                    let mut s = st.borrow_mut();
                    if creds.save_to_server && let Some(profile) = s.find_profile_mut(profile_id) {
                        connection_preparation::save_prompted_credentials(
                            profile, server_id, &creds.username, &creds.domain, &creds.password,
                        );
                    }
                    let pane_size = s.canvas.current_pane_size();
                    let prompted = (creds.username, creds.domain, creds.password);
                    let result = connection_preparation::prepare_launch(
                        &s.profiles,
                        server_id,
                        pane_size,
                        Some(prompted),
                    );
                    match result {
                        Ok(params) => {
                            drop(s);
                            launch_session(&st, server_id, params, force_restart);
                        }
                        Err(PreparationError::MissingServer) => {
                            /* A removed Server is a safe no-op after prompting. */
                        }
                        Err(error) => {
                            drop(s);
                            let win = st.borrow().window.clone();
                            show_error_dialog(&win, "Cannot Connect", &error.user_message());
                        }
                    }
                }
            });
        }
        ConnectPlan::Invalid(msg) => {
            let win = state.borrow().window.clone();
            show_error_dialog(&win, "Cannot Connect", &msg);
        }
    }
}

fn launch_session(
    state: &SharedState,
    server_id: NodeId,
    params: SessionLaunchParams,
    force_restart: bool,
) {
    let launched = {
        let mut s = state.borrow_mut();
        s.active_server_id = Some(server_id);
        if force_restart {
            s.session_mgr.reconnect(params)
        } else {
            s.session_mgr.connect(params)
        }
    };
    if launched {
        // The superseded generation must not leave its prompt behind. A no-op connect keeps
        // the existing prompt and attempt untouched.
        dismiss_cert_prompt(server_id);
    }
    refresh_tree(state);
    sync_canvas_to_server(state, server_id);
}

fn disconnect_server(state: &SharedState, server_id: NodeId) {
    if let Some(session_id) = cancel_pending_attempt(state, server_id) {
        dismiss_cert_prompt_for(server_id, session_id);
    }
}

/// Cancel a pending attempt and repaint immediately from the manager's Disconnected state.
///
/// Returns the cancelled generation, or `None` when the Server had no pending attempt (for
/// example it was already connected), in which case the caller must not treat the action as a
/// handshake cancel.
fn cancel_pending_attempt(state: &SharedState, server_id: NodeId) -> Option<u64> {
    let outcome = state.borrow_mut().session_mgr.disconnect(server_id);
    if !outcome.cancels_pending() {
        return None;
    }
    refresh_tree(state);
    if state.borrow().active_server_id == Some(server_id) {
        sync_canvas_to_server(state, server_id);
    }
    outcome.session_id()
}

fn new_profile_flow(state: &SharedState) {
    let win = state.borrow().window.clone();
    let st = Rc::clone(state);
    show_profile_protection_dialog(
        &win,
        "New Portable Profile",
        "My Servers",
        crate::crypto::ProtectionMode::PromptOnOpen,
        true,
        move |input| {
            let win2 = st.borrow().window.clone();
            let st2 = Rc::clone(&st);
            let suggested = input.name.clone();
            pick_save_profile_file(&win2, &suggested, move |picked| {
                let Ok(path) = picked else { return; };
                match OpenProfile::create_new(
                    input.name.clone(),
                    input.mode,
                    input.password.as_deref(),
                ) {
                    Ok(mut profile) => {
                        let admission = {
                            let s = st2.borrow();
                            profile_lifecycle::check_admission(
                                &s.profiles,
                                profile.profile_id,
                                Some(&path),
                            )
                        };
                        if let Err(error) = admission {
                            report_admission_failure(&st2, &error);
                            return;
                        }
                        let res = if input.mode == crate::crypto::ProtectionMode::RememberLocalKey {
                            profile
                                .set_protection(input.mode, input.password.as_deref())
                                .and_then(|()| profile.save_to_path(&path))
                        } else {
                            profile.save_to_path(&path)
                        };
                        match res {
                            Ok(()) => {
                                if let Err(error) = push_opened_profile(&st2, profile) {
                                    report_admission_failure(&st2, &error);
                                    return;
                                }
                                remember_open_profiles(&st2);
                                refresh_tree(&st2);
                            }
                            Err(e) => show_error_dialog(
                                &st2.borrow().window,
                                "Save Failed",
                                &format!("{e:#}"),
                            ),
                        }
                    }
                    Err(e) => {
                        show_error_dialog(&st2.borrow().window, "Create Failed", &format!("{e:#}"))
                    }
                }
            });
        },
    );
}

/// Admit an opened profile at the single insertion point, then select it.
///
/// The identity is checked again here so a delayed password prompt or overlapping open
/// request cannot slip a second copy into the workspace. Remembered-key and session-cache
/// side effects happen only after admission succeeds.
fn push_opened_profile(
    state: &SharedState,
    profile: OpenProfile,
) -> Result<(), profile_lifecycle::AdmissionError> {
    let pid = profile.profile_id;
    let path = profile.path.clone();
    {
        let mut s = state.borrow_mut();
        profile_lifecycle::check_admission(&s.profiles, pid, path.as_deref())?;
        if profile.protection == crate::crypto::ProtectionMode::RememberLocalKey
            && let Err(error) = profile.remember_local_key_on_this_machine()
        {
            tracing::warn!(error = %error, profile_id = %pid, "could not save remembered unlock key");
        }
        if let Some(envelope) = profile.unlock_envelope() {
            SESSION_UNLOCK_CACHE.with(|cache| {
                let mut cache = cache.borrow_mut();
                // The admitted envelope is the current proof for this identity; drop any
                // older entry left by a changed protection header or master password.
                cache.invalidate_profile(pid);
                cache.insert(envelope, &profile.cek);
            });
        } else {
            // The file now opens in another mode, so an earlier session-cache entry for the
            // same identity must not survive as a stale unlock.
            invalidate_session_unlock(pid);
        }
        s.profiles.push(profile);
        s.selected = Some(SelectedNode {
            profile_id: pid,
            node_id: pid,
            kind: NodeKind::Profile,
        });
    }
    Ok(())
}

fn report_admission_failure(state: &SharedState, error: &profile_lifecycle::AdmissionError) {
    let win = state.borrow().window.clone();
    show_error_dialog(&win, error.title(), &error.message());
}

fn report_credential_error(state: &SharedState, error: &CredentialError) {
    let win = state.borrow().window.clone();
    show_error_dialog(
        &win,
        "Damaged Saved Credential",
        &format!(
            "{error}\n\nThe Profile file was not changed. The damaged credential must be replaced deliberately; the Profile cannot be opened until then."
        ),
    );
}

/// Record which profile files are open, so the next launch can reopen them.
///
/// Unsaved profiles have no path and are skipped: a path is the only thing worth
/// remembering, and there is nothing to reopen for a profile that was never written.
fn remember_open_profiles(state: &SharedState) {
    let paths: Vec<PathBuf> = state
        .borrow()
        .profiles
        .iter()
        .filter_map(|profile| profile.path.clone())
        .collect();
    // A path with two spellings is one file: storing it twice would prompt for it twice on
    // the next start.
    appearance::set_open_profiles(&dedupe_paths(paths));
}

/// Collapse paths that name the same file, keeping the first spelling seen.
fn dedupe_paths(paths: Vec<PathBuf>) -> Vec<PathBuf> {
    let mut seen = std::collections::HashSet::new();
    let mut unique = Vec::new();
    for path in paths {
        // `canonicalize` needs the file to exist; fall back to the literal spelling when it
        // does not, so a just-deleted file is still remembered exactly once.
        let key = std::fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
        if seen.insert(key) {
            unique.push(path);
        }
    }
    unique
}

fn open_profile_flow(state: &SharedState, path: PathBuf, error_hint: Option<&str>) {
    // Refuse known duplicates before unlocking or touching remembered-key state. The same
    // check runs again at the final insertion point for delayed prompts.
    if let Ok(header) = read_profile_header(&path) {
        let failure = {
            let s = state.borrow();
            profile_lifecycle::check_admission(&s.profiles, header.profile_id, Some(&path)).err()
        };
        if let Some(error) = failure {
            report_admission_failure(state, &error);
            return;
        }
    }

    match try_open_with_session_cache(&path) {
        Ok(OpenOutcome::Opened(profile)) => {
            if let Err(error) = push_opened_profile(state, profile) {
                report_admission_failure(state, &error);
                return;
            }
            remember_open_profiles(state);
            refresh_tree(state);
        }
        Ok(OpenOutcome::NeedsPassword { protection }) => {
            let win = state.borrow().window.clone();
            let st = Rc::clone(state);
            let label = match protection {
                crate::crypto::ProtectionMode::RememberLocalKey => format!(
                    "{}\n(No local unlock key found on this machine)",
                    path.display()
                ),
                _ => path.display().to_string(),
            };
            let path_c = path.clone();
            show_password_prompt_dialog(&win, &label, error_hint, move |maybe_pw| {
                let Some(pw) = maybe_pw else {
                    return;
                };
                match open_profile_with_password_deferred_local_key(&path_c, &pw) {
                    Ok(profile) => {
                        if let Err(error) = push_opened_profile(&st, profile) {
                            report_admission_failure(&st, &error);
                            return;
                        }
                        remember_open_profiles(&st);
                        refresh_tree(&st);
                    }
                    Err(error) => {
                        if let Some(credential) = error.downcast_ref::<CredentialError>() {
                            report_credential_error(&st, credential);
                            return;
                        }
                        open_profile_flow(
                            &st,
                            path_c,
                            Some("Incorrect password or corrupted file. Please try again."),
                        );
                    }
                }
            });
        }
        Err(error) => {
            if let Some(credential) = error.downcast_ref::<CredentialError>() {
                report_credential_error(state, credential);
                return;
            }
            let win = state.borrow().window.clone();
            show_error_dialog(&win, "Cannot Open Profile", &format!("{error:#}"));
        }
    }
}

/// Handle a row dropped onto another row.
///
/// A Server drop either lands inside a Group, append-to-root for the Profile row, or at an
/// explicit position next to the Server it was dropped on. A Group can only enter a
/// container, because group order is changed with Move Up / Move Down instead.
/// Where a drop lands: the target Group (or the root) and, when the pointer was over a
/// Server row, the exact slot among that parent's servers.
///
/// A Server row is a slot, so the half of the row the pointer is on decides above or below.
fn drop_slot(
    target: &TreeNodeData,
    position: DropPosition,
    server_slot: Option<(Option<NodeId>, usize)>,
) -> Option<(Option<NodeId>, Option<usize>)> {
    match target.kind {
        NodeKind::Profile => Some((None, None)),
        NodeKind::Group => Some((Some(target.node_id), None)),
        NodeKind::Server => {
            let (parent, index) = server_slot?;
            let index = match position {
                DropPosition::Before | DropPosition::Into => index,
                DropPosition::After => index + 1,
            };
            Some((parent, Some(index)))
        }
    }
}

fn move_node_drop(
    state: &SharedState,
    profile_id: Uuid,
    source_id: NodeId,
    target: TreeNodeData,
    position: DropPosition,
) {
    let (source_kind, target_parent, target_index) = {
        let s = state.borrow();
        let Some(profile) = s.find_profile(profile_id) else {
            return;
        };
        let payload = &profile.payload;
        let source_kind = if payload.find_group_with_chain(source_id).is_some() {
            NodeKind::Group
        } else if payload.find_server_with_chain(source_id).is_some() {
            NodeKind::Server
        } else {
            return;
        };
        // A group has no slot between servers; `drop_action` already refuses that pairing,
        // and this keeps a direct call honest too.
        if source_kind == NodeKind::Group && target.kind == NodeKind::Server {
            return;
        }
        // Dropping a Server on the container it already lives in is a no-op, not an
        // "append to the end": the row is where it is.
        if source_kind == NodeKind::Server
            && matches!(target.kind, NodeKind::Group | NodeKind::Profile)
        {
            let current_parent = payload
                .parent_and_index_of_server(source_id)
                .map(|(parent, _)| parent);
            let wanted_parent = match target.kind {
                NodeKind::Profile => None,
                _ => Some(target.node_id),
            };
            if current_parent == Some(wanted_parent) {
                return;
            }
        }
        let server_slot = payload.parent_and_index_of_server(target.node_id);
        let Some(placement) = drop_slot(&target, position, server_slot) else {
            return;
        };
        (source_kind, placement.0, placement.1)
    };

    let mut moved = false;
    let refused_cycle;
    {
        let mut s = state.borrow_mut();
        let Some(profile) = s.find_profile_mut(profile_id) else {
            return;
        };
        let payload = &mut profile.payload;
        let outcome = match (source_kind, target_index) {
            (NodeKind::Server, Some(index)) => {
                payload.move_server_to_index(source_id, target_parent, index)
            }
            (NodeKind::Server, None) => {
                // Appending to a Group or to the root: reuse the reparenting move.
                let index = match target_parent {
                    None => payload.root_server_count(),
                    Some(group_id) => payload.server_count_in_group(group_id),
                };
                payload.move_server_to_index(source_id, target_parent, index)
            }
            // `move_node` already answers the no-op case: dropping a group back on the
            // profile root is `Unchanged` when it already lives there, and `Moved` when it
            // was nested inside another group.
            (NodeKind::Group, _) => payload.move_node(source_id, target_parent),
            (NodeKind::Profile, _) => MoveOutcome::Unchanged,
        };
        if outcome == MoveOutcome::Moved {
            profile.dirty = true;
            moved = true;
        }
        refused_cycle = outcome == MoveOutcome::Cycle;
    }
    if refused_cycle {
        // Refusing silently looks like a broken drag, so name the reason.
        let window = { state.borrow().window.clone() };
        let alert = gtk4::AlertDialog::builder()
            .modal(true)
            .message("That group cannot go inside itself")
            .detail("Drop it on a group that is not one of its own subgroups.")
            .build();
        alert.show(Some(&window));
    }
    if moved {
        refresh_tree(state);
    }
}

/// Ask for a box color and store it on the Group.
fn open_box_color_flow(
    state: &SharedState,
    window: &gtk4::ApplicationWindow,
    profile_id: Uuid,
    node_id: NodeId,
) {
    let current = {
        let mut s = state.borrow_mut();
        s.find_profile_mut(profile_id)
            .and_then(|profile| profile.payload.find_group_mut(node_id))
            .and_then(|group| group.box_color)
    };
    let state = Rc::clone(state);
    show_box_color_window(window, current, move |color| {
        set_group_box_color(&state, profile_id, node_id, color);
    });
}

/// Store (or clear) the colored box around a Group.
fn set_group_box_color(
    state: &SharedState,
    profile_id: Uuid,
    node_id: NodeId,
    color: Option<crate::model::BoxColor>,
) {
    {
        let mut s = state.borrow_mut();
        let Some(profile) = s.find_profile_mut(profile_id) else {
            return;
        };
        let Some(group) = profile.payload.find_group_mut(node_id) else {
            return;
        };
        if group.box_color == color {
            return;
        }
        group.box_color = color;
        profile.dirty = true;
    }
    refresh_tree(state);
}

fn reorder_group_flow(state: &SharedState, profile_id: Uuid, node_id: NodeId, direction: i32) {
    let mut moved = false;
    {
        let mut s = state.borrow_mut();
        let Some(profile) = s.find_profile_mut(profile_id) else {
            return;
        };
        let payload = &mut profile.payload;
        let Some((_, index)) = payload.parent_and_index_of_group(node_id) else {
            return;
        };
        let target = if direction < 0 {
            index.saturating_sub(1)
        } else {
            index + 1
        };
        if target == index {
            return;
        }
        if payload.move_group_to_index(node_id, target) == MoveOutcome::Moved {
            profile.dirty = true;
            moved = true;
        }
    }
    if moved {
        refresh_tree(state);
    }
}

/// Reopen the profiles that were open last time, one prompt at a time.
///
/// Called once after the window is shown. Files that no longer exist are dropped without
/// a word: a start-up that fires one error dialog per stale path would be unusable.
fn restore_open_profiles_at_startup(state: &SharedState) {
    if !appearance::stored_restore_open_profiles() {
        return;
    }
    let existing = existing_profile_paths(appearance::stored_open_profiles());
    if existing.is_empty() {
        return;
    }
    let distinct = distinct_profile_identities(existing);
    RESTORE_QUEUE.with(|queue| queue.borrow_mut().extend(distinct));
    restore_next_profile(state);
}

/// Drop remembered paths that no longer point at a file.
///
/// Split out so the filtering can be tested without touching the real config file.
fn existing_profile_paths(paths: Vec<PathBuf>) -> Vec<PathBuf> {
    let existing: Vec<PathBuf> = paths.into_iter().filter(|path| path.is_file()).collect();
    dedupe_paths(existing)
}

/// Keep the first remembered path for each Profile identity.
///
/// Save As copies and filesystem copies share a Profile ID. Restoring both would prompt for
/// the same Profile twice and make Server/action routing ambiguous, so later copies are
/// skipped before they can prompt. A path whose header cannot be read is left in the queue;
/// the full open path will skip it with the normal unreadable-file handling.
fn distinct_profile_identities(paths: Vec<PathBuf>) -> Vec<PathBuf> {
    let mut seen = std::collections::HashSet::new();
    let mut distinct = Vec::new();
    for path in paths {
        match read_profile_header(&path) {
            Ok(header) if !seen.insert(header.profile_id) => {}
            _ => distinct.push(path),
        }
    }
    distinct
}

/// Open the next queued profile; stop when the queue is empty.
fn restore_next_profile(state: &SharedState) {
    let Some(path) = RESTORE_QUEUE.with(|queue| queue.borrow_mut().pop_front()) else {
        return;
    };
    // A copied file can carry the identity of a Profile earlier in the queue. Skip it before
    // prompting or changing any remembered-key state; distinct Profiles still restore.
    let duplicate = {
        let s = state.borrow();
        read_profile_header(&path).is_ok_and(|header| {
            profile_lifecycle::check_admission(&s.profiles, header.profile_id, Some(&path))
                .is_err()
        })
    };
    if duplicate {
        restore_next_profile(state);
        return;
    }
    match try_open_with_session_cache(&path) {
        Ok(OpenOutcome::Opened(profile)) => {
            if push_opened_profile(state, profile).is_ok() {
                refresh_tree(state);
            }
            // No prompt was needed for this one, so carry straight on.
            restore_next_profile(state);
        }
        Ok(OpenOutcome::NeedsPassword { protection }) => {
            prompt_restore_password(state, path, protection, None);
        }
        // Unreadable or not a profile any more: skip it rather than interrupt the launch.
        Err(error) => {
            if let Some(credential) = error.downcast_ref::<CredentialError>() {
                report_credential_error(state, credential);
            }
            restore_next_profile(state);
        }
    }
}

/// Ask for one profile's password, then continue with the rest of the queue.
///
/// Cancel skips only this file. A wrong password re-prompts the same file instead of
/// continuing, because re-asking is what the user expects from a typo.
fn prompt_restore_password(
    state: &SharedState,
    path: PathBuf,
    protection: crate::crypto::ProtectionMode,
    error_hint: Option<&str>,
) {
    let win = state.borrow().window.clone();
    let label = match protection {
        crate::crypto::ProtectionMode::RememberLocalKey => {
            format!("{}\n(No local unlock key found on this machine)", path.display())
        }
        _ => path.display().to_string(),
    };
    let st = Rc::clone(state);
    let path_retry = path.clone();
    show_password_prompt_dialog(&win, &label, error_hint, move |maybe_pw| {
        let Some(pw) = maybe_pw else {
            // Cancel: this profile stays closed, the rest still get their chance.
            restore_next_profile(&st);
            return;
        };
        match open_profile_with_password_deferred_local_key(&path, &pw) {
            Ok(profile) => {
                // Admission can only fail if a concurrent route inserted the same identity.
                // Either way, restore must keep going with the distinct Profiles behind it.
                if push_opened_profile(&st, profile).is_ok() {
                    refresh_tree(&st);
                }
                restore_next_profile(&st);
            }
            Err(error) => {
                if let Some(credential) = error.downcast_ref::<CredentialError>() {
                    report_credential_error(&st, credential);
                    restore_next_profile(&st);
                } else {
                    prompt_restore_password(
                        &st,
                        path_retry,
                        protection,
                        Some("Incorrect password or corrupted file. Please try again."),
                    );
                }
            }
        }
    });
}

/// Persist permanent certificate trust without turning it into a whole-Profile save.
fn handle_trusted_certificate(state: &SharedState, profile_id: Uuid, cert: TrustedCert) {
    let outcome = {
        let mut s = state.borrow_mut();
        let Some(profile) = s.find_profile_mut(profile_id) else {
            return;
        };
        profile_lifecycle::record_certificate_trust(profile, &cert, true)
    };
    match outcome {
        profile_lifecycle::TrustOutcome::Persisted
        | profile_lifecycle::TrustOutcome::AlreadyStored
        | profile_lifecycle::TrustOutcome::SessionOnly => refresh_tree(state),
        profile_lifecycle::TrustOutcome::NeedsProfileSave => {
            offer_save_for_permanent_trust(state, profile_id, cert);
        }
        profile_lifecycle::TrustOutcome::NotSaved { reason } => {
            let win = state.borrow().window.clone();
            show_error_dialog(&win, "Certificate Trust Not Saved", &reason);
            refresh_tree(state);
        }
    }
}

/// An unsaved Profile cannot promise permanent trust. Offer an explicit Save or Trust Once.
fn offer_save_for_permanent_trust(state: &SharedState, profile_id: Uuid, cert: TrustedCert) {
    let win = state.borrow().window.clone();
    let dialog = gtk4::AlertDialog::builder()
        .modal(true)
        .message("Save this Profile to keep certificate trust?")
        .detail(
            "This Profile has not been saved to a file yet. Trust Forever is stored inside the portable Profile file, so it can only be kept permanently after an explicit Save.",
        )
        .buttons(["Trust Once Only", "Save Profile…"])
        .cancel_button(0)
        .default_button(0)
        .build();
    let st = Rc::clone(state);
    dialog.choose(Some(&win), gio::Cancellable::NONE, move |response| {
        if response != Ok(1) {
            return;
        }
        let (was_trusted, was_dirty) = {
            let mut s = st.borrow_mut();
            let Some(profile) = s.find_profile_mut(profile_id) else {
                return;
            };
            let was_trusted = profile.payload.is_certificate_trusted(
                &cert.host,
                cert.port,
                &cert.sha256_fingerprint,
            );
            let was_dirty = profile.dirty;
            profile.payload.trust_certificate_record(cert.clone());
            profile.dirty = true;
            (was_trusted, was_dirty)
        };
        let st_saved = Rc::clone(&st);
        let rollback_cert = cert.clone();
        save_profile_flow(&st, profile_id, false, move |outcome| {
            if outcome == SaveOutcome::Saved {
                refresh_tree(&st_saved);
                return;
            }
            {
                let mut s = st_saved.borrow_mut();
                if let Some(profile) = s.find_profile_mut(profile_id) {
                    if !was_trusted {
                        profile.payload.remove_trusted_certificate(
                            &rollback_cert.host,
                            rollback_cert.port,
                            &rollback_cert.sha256_fingerprint,
                        );
                    }
                    profile.dirty = was_dirty;
                }
            }
            let win = st_saved.borrow().window.clone();
            show_error_dialog(
                &win,
                "Certificate Trust Not Saved",
                "The Profile was not saved, so permanent certificate trust was not kept. The certificate remains trusted for this session only.",
            );
            refresh_tree(&st_saved);
        });
    });
}

fn save_profile_flow(
    state: &SharedState,
    profile_id: Uuid,
    force_save_as: bool,
    completion: impl FnOnce(SaveOutcome) + 'static,
) {
    let intent = if force_save_as { SaveIntent::SaveAs } else { SaveIntent::Save };
    let existing_path = {
        let s = state.borrow();
        let Some(p) = s.find_profile(profile_id) else {
            drop(s);
            completion(SaveOutcome::Missing);
            return;
        };
        if force_save_as {
            None
        } else {
            p.path.clone()
        }
    };

    let request = profile_lifecycle::save_requested(existing_path.is_some(), intent);
    if request.effects.contains(&Effect::Write) {
        let path = existing_path.expect("write requires an existing path");
        let res = {
            let mut s = state.borrow_mut();
            s.find_profile_mut(profile_id)
                .map(|p| profile_lifecycle::save(Some(p), &path))
        };
        match res {
            Some(SaveOutcome::Saved) => {
                refresh_tree(state);
                completion(SaveOutcome::Saved);
            }
            Some(outcome) => {
                if outcome == SaveOutcome::Failed {
                    show_error_dialog(&state.borrow().window, "Save Failed", "Could not save the Profile.");
                }
                completion(outcome);
            }
            None => completion(SaveOutcome::Missing),
        }
    } else {
        let (win, suggested) = {
            let s = state.borrow();
            let name = s
                .find_profile(profile_id)
                .map(|p| p.payload.name.clone())
                .unwrap_or_else(|| "profile".to_owned());
            (s.window.clone(), name)
        };
        let st = Rc::clone(state);
        pick_save_profile_file(&win, &suggested, move |picked| {
            let path = match picked {
                Ok(path) => path,
                Err(error) => {
                    let outcome = if error == "Save selection cancelled" {
                        SaveOutcome::Cancelled
                    } else {
                        show_error_dialog(&st.borrow().window, "Save Failed", &error);
                        SaveOutcome::Failed
                    };
                    completion(outcome);
                    return;
                }
            };
            let res = {
                let mut s = st.borrow_mut();
                s.find_profile_mut(profile_id)
                    .map(|p| profile_lifecycle::save(Some(p), &path))
            };
            match res {
                Some(SaveOutcome::Saved) => {
                    remember_open_profiles(&st);
                    refresh_tree(&st);
                    completion(SaveOutcome::Saved);
                }
                Some(outcome) => {
                    if outcome == SaveOutcome::Failed {
                        show_error_dialog(&st.borrow().window, "Save Failed", "Could not save the Profile.");
                    }
                    completion(outcome);
                }
                None => completion(SaveOutcome::Missing),
            }
        });
    }
}

fn change_protection_flow(state: &SharedState, profile_id: Uuid) {
    let (win, name, mode) = {
        let s = state.borrow();
        let Some(p) = s.find_profile(profile_id) else {
            return;
        };
        (s.window.clone(), p.payload.name.clone(), p.protection)
    };
    let st = Rc::clone(state);
    show_profile_protection_dialog(
        &win,
        "Change Profile Protection",
        &name,
        mode,
        false,
        move |input| {
            let res = {
                let mut s = st.borrow_mut();
                s.find_profile_mut(profile_id)
                    .map(|p| p.set_protection(input.mode, input.password.as_deref()))
                    .transpose()
            };
            match res {
                Ok(_) => {
                    // The unlock envelope changed, so any cached session key is no longer
                    // proof for this Profile. A later open must prompt unless re-unlocked.
                    invalidate_session_unlock(profile_id);
                    refresh_tree(&st);
                }
                Err(e) => show_error_dialog(
                    &st.borrow().window,
                    "Protection Update Failed",
                    &format!("{e:#}"),
                ),
            }
        },
    );
}

fn close_choice_from_dialog(choice: UnsavedChoice) -> CloseChoice {
    match choice {
        UnsavedChoice::Save => CloseChoice::Save,
        UnsavedChoice::Discard => CloseChoice::Discard,
        UnsavedChoice::Cancel => CloseChoice::Cancel,
    }
}

fn close_profile_flow(state: &SharedState, profile_id: Uuid) {
    let first = PROFILE_CLOSE_PENDING.with(|pending| pending.borrow_mut().begin(profile_id));
    if !first { return; }
    let (dirty, name, win) = {
        let s = state.borrow();
        let Some(p) = s.find_profile(profile_id) else {
            PROFILE_CLOSE_PENDING.with(|pending| { pending.borrow_mut().finish(profile_id); });
            return;
        };
        (p.dirty, p.payload.name.clone(), s.window.clone())
    };
    let initial = profile_lifecycle::close_requested(true, dirty);
    if initial.effects.contains(&Effect::RemoveProfile) {
        finalize_close_profile(state, profile_id);
        PROFILE_CLOSE_PENDING.with(|pending| { pending.borrow_mut().finish(profile_id); });
        return;
    }

    let st = Rc::clone(state);
    confirm_unsaved_changes(&win, &name, move |choice| {
        let choice = close_choice_from_dialog(choice);
        let exists = st.borrow().find_profile(profile_id).is_some();
        let transition = profile_lifecycle::close_chosen(exists, choice);
        if transition.effects.contains(&Effect::RemoveProfile) {
            finalize_close_profile(&st, profile_id);
            PROFILE_CLOSE_PENDING.with(|pending| { pending.borrow_mut().finish(profile_id); });
        } else if transition.effects.contains(&Effect::Write) {
            let st2 = Rc::clone(&st);
            save_profile_flow(&st, profile_id, false, move |outcome| {
                let next = profile_lifecycle::save_finished(outcome, SaveIntent::Close);
                if next.effects.contains(&Effect::RemoveProfile) {
                    finalize_close_profile(&st2, profile_id);
                }
                PROFILE_CLOSE_PENDING.with(|pending| { pending.borrow_mut().finish(profile_id); });
            });
        } else {
            PROFILE_CLOSE_PENDING.with(|pending| { pending.borrow_mut().finish(profile_id); });
        }
    });
}

fn reset_empty_canvas(state: &SharedState) {
    state.borrow_mut().session_mgr.set_clipboard_active(None);
    let (canvas, status_label) = {
        let s = state.borrow();
        (s.canvas.clone(), s.status_label.clone())
    };
    canvas.show_empty(None);
    update_status_label(&status_label, None);
}

fn finalize_close_profile(state: &SharedState, profile_id: Uuid) {
    let active_cleared;
    {
        let mut s = state.borrow_mut();
        let server_ids = s
            .find_profile(profile_id)
            .map(|p| p.payload.collect_server_ids(None))
            .unwrap_or_default();
        active_cleared = profile_lifecycle::clears_active_server(&server_ids, s.active_server_id);
        for sid in &server_ids {
            let outcome = s.session_mgr.disconnect(*sid);
            if outcome.cancels_pending() {
                dismiss_cert_prompt(*sid);
            }
        }
        if active_cleared {
            s.active_server_id = None;
        }
        if !s.profiles.iter().any(|p| p.profile_id == profile_id) {
            return;
        }
        s.profiles.retain(|p| p.profile_id != profile_id);
        if s.selected.is_some_and(|sel| sel.profile_id == profile_id) {
            s.selected = None;
        }
    }
    remember_open_profiles(state);
    refresh_tree(state);
    if active_cleared {
        reset_empty_canvas(state);
    }
}

fn save_all_dirty_and_close(
    state: SharedState,
    allow_close: Rc<Cell<bool>>,
    close_pending: Rc<Cell<bool>>,
    win: gtk4::ApplicationWindow,
) {
    let next_dirty = {
        let s = state.borrow();
        let ids: Vec<_> = s.profiles.iter().map(|p| p.profile_id).collect();
        profile_lifecycle::next_dirty(&ids, |id| {
            s.find_profile(id).is_some_and(|profile| profile.dirty)
        })
    };
    let Some(pid) = next_dirty else {
        let transition = profile_lifecycle::save_all_finished(true, SaveOutcome::Saved);
        if transition.effects.contains(&Effect::CloseWindow) {
            close_pending.set(false);
            allow_close.set(true);
            win.close();
        }
        return;
    };
    let st2 = Rc::clone(&state);
    let allow2 = Rc::clone(&allow_close);
    let pending2 = Rc::clone(&close_pending);
    save_profile_flow(&state, pid, false, move |outcome| {
        let transition = profile_lifecycle::save_all_finished(false, outcome);
        if transition.effects.contains(&Effect::ContinueSaveAll) {
            save_all_dirty_and_close(st2, allow_close, close_pending, win);
        } else if transition.effects.contains(&Effect::Stop) {
            pending2.set(false);
            allow2.set(false);
        }
    });
}

#[cfg(test)]
pub(crate) mod lifecycle_adapter_tests {
    use super::*;
    use crate::crypto::ProtectionMode;
    use crate::ui::rdp_canvas::RdpPaneWidget;
    use crate::ui::tree_view::ServerTreeView;

    fn fixture() -> (SharedState, Uuid, Uuid, Uuid) {
        let app = gtk4::Application::builder()
            .application_id(format!("test.rdpbandit.lifecycle.run{}", Uuid::new_v4().simple()))
            .flags(gtk4::gio::ApplicationFlags::NON_UNIQUE)
            .build();
        app.register(None::<&gtk4::gio::Cancellable>).unwrap();
        let window = gtk4::ApplicationWindow::new(&app);
        let tree_view = ServerTreeView::new();
        let pane = RdpPaneWidget::new();
        let status_label = gtk4::Label::new(None);
        let runtime = Arc::new(tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap());
        let (tx, _rx) = async_channel::unbounded();
        let mut closing = OpenProfile::create_new("Closing synthetic", ProtectionMode::Unprotected, None).unwrap();
        let closing_id = closing.profile_id;
        let closing_server = crate::model::ServerNode::new("Closing server", "closing.invalid", 3389);
        let active_server = closing_server.id;
        closing.payload.servers.push(closing_server);
        let mut unrelated = OpenProfile::create_new("Unrelated synthetic", ProtectionMode::Unprotected, None).unwrap();
        let unrelated_id = unrelated.profile_id;
        unrelated.payload.servers.push(crate::model::ServerNode::new("Untouched", "untouched.invalid", 3389));
        let state = Rc::new(RefCell::new(AppState {
            window, tree_scroll: gtk4::ScrolledWindow::new(), status_label,
            profiles: vec![closing, unrelated],
            session_mgr: SessionManager::new(runtime, tx),
            selected: Some(SelectedNode { profile_id: closing_id, node_id: closing_id, kind: NodeKind::Profile }),
            active_server_id: Some(active_server), clipboard_reads: Default::default(),
            tree_view, canvas: pane.canvas,
        }));
        refresh_tree(&state);
        (state, closing_id, unrelated_id, active_server)
    }

    pub(crate) fn check_about_action_tracks_close_and_parent_shutdown() {
        let app = gtk4::Application::builder()
            .application_id(format!("test.rdpbandit.about.run{}", Uuid::new_v4().simple()))
            .flags(gtk4::gio::ApplicationFlags::NON_UNIQUE)
            .build();
        app.register(None::<&gtk4::gio::Cancellable>).unwrap();
        let parent = gtk4::ApplicationWindow::new(&app);
        parent.present();
        while glib::MainContext::default().iteration(false) {}
        let veto = Rc::new(Cell::new(true));
        let close_veto = Rc::clone(&veto);
        parent.connect_close_request(move |_| {
            if close_veto.get() { glib::Propagation::Stop } else { glib::Propagation::Proceed }
        });
        register_about_action(&parent);

        let activate = || gtk4::prelude::WidgetExt::activate_action(&parent, "win.about", None).expect("About action");
        let about_windows = || gtk4::Window::list_toplevels().into_iter()
            .filter_map(|widget| widget.downcast::<gtk4::Window>().ok())
            .filter(|window| window.title().as_deref() == Some("About RDP Bandit"));

        activate();
        let first = about_windows().next().expect("About was presented");
        assert!(first.is_visible());
        activate();
        assert_eq!(about_windows().filter(|window| window.is_visible()).collect::<Vec<_>>(), vec![first.clone()]);
        parent.close();
        assert!(parent.is_visible() && first.is_visible(), "a vetoed close leaves About open");
        first.close();
        while glib::MainContext::default().iteration(false) {}
        assert!(!first.is_visible());

        activate();
        let after_close = about_windows().find(|window| window.is_visible()).expect("About reopens after close");
        parent.set_visible(false);
        while glib::MainContext::default().iteration(false) {}
        assert!(!parent.is_visible());
        assert!(after_close.is_visible(), "a hidden parent is not a shutdown");
        parent.present();
        while glib::MainContext::default().iteration(false) {}
        veto.set(false);
        parent.close();
        while glib::MainContext::default().iteration(false) {}
        assert!(!after_close.is_visible(), "parent shutdown closes the transient About");
        assert!(!gtk4::Window::list_toplevels().into_iter()
            .filter_map(|widget| widget.downcast::<gtk4::Window>().ok())
            .any(|window| window.title().as_deref() == Some("About RDP Bandit") && window.is_visible()),
            "no visible About remains after parent shutdown");
    }

    pub(crate) fn check_production_close_adapter_reconciles_active_and_background_profiles() {
        let (state, closing, unrelated, active_server) = fixture();
        {
            let s = state.borrow();
            assert_eq!(s.tree_view.profile_count(), 2);
            show_connecting(&s, active_server);
        }
        finalize_close_profile(&state, closing);
        finalize_close_profile(&state, closing);
        {
            let s = state.borrow();
            assert!(s.find_profile(closing).is_none());
            assert!(s.find_profile(unrelated).is_some());
            assert_eq!(s.active_server_id, None);
            assert_eq!(s.selected, None);
            assert_eq!(s.profiles.len(), 1);
            assert_eq!(s.tree_view.profile_count(), 1);
            assert_eq!(s.canvas.visible_page_name().as_deref(), Some("empty"));
            assert_eq!(s.status_label.text(), "Ready");
            assert_eq!(s.session_mgr.status(active_server), SessionStatus::Disconnected);
        }

        let (state, closing, unrelated, _) = fixture();
        let other_server = {
            let mut s = state.borrow_mut();
            let server_id = s.find_profile(unrelated).unwrap().payload.servers[0].id;
            s.active_server_id = Some(server_id);
            s.selected = Some(SelectedNode {
                profile_id: unrelated,
                node_id: server_id,
                kind: NodeKind::Server,
            });
            show_connecting(&s, server_id);
            server_id
        };
        finalize_close_profile(&state, closing);
        finalize_close_profile(&state, closing);
        let s = state.borrow();
        assert!(s.find_profile(closing).is_none());
        assert!(s.find_profile(unrelated).is_some());
        assert_eq!(s.active_server_id, Some(other_server));
        assert_eq!(s.selected.unwrap().node_id, other_server);
        assert_eq!(s.tree_view.profile_count(), 1);
        assert_eq!(s.canvas.visible_page_name().as_deref(), Some("connecting"));
        assert_eq!(s.status_label.text(), "Connecting to Synthetic server...");
    }

    fn show_connecting(state: &AppState, server_id: Uuid) {
        state.canvas.show_server_state(
            server_id,
            "Synthetic server",
            "server.invalid",
            &SessionStatus::Connecting,
            None,
            crate::model::KeyboardPassthrough::RemoteWhenFocused,
            crate::rdp::PointerShape::Default,
        );
        update_status_label(&state.status_label, Some(("Synthetic server", &SessionStatus::Connecting)));
        assert_eq!(state.canvas.visible_page_name().as_deref(), Some("connecting"));
    }

    pub(crate) fn check_divider_narrowing_keeps_tree_rows_anchored_left() {
        let app = gtk4::Application::builder()
            .application_id(format!("test.rdpbandit.divider.run{}", Uuid::new_v4().simple()))
            .flags(gtk4::gio::ApplicationFlags::NON_UNIQUE)
            .build();
        app.register(None::<&gtk4::gio::Cancellable>).unwrap();
        let window = gtk4::ApplicationWindow::builder()
            .application(&app)
            .default_width(900)
            .default_height(500)
            .build();

        let tree_view = ServerTreeView::new();
        let pane_widget = RdpPaneWidget::new();
        let (tree_scroll, paned) = build_workspace_paned(&tree_view, &pane_widget.overlay);
        window.set_child(Some(&paned));

        let mut profile = OpenProfile::create_new(
            "Very Long Enterprise Production Profile Name",
            ProtectionMode::Unprotected,
            None,
        ).unwrap();
        let mut group = crate::model::GroupNode::new("Region East Infrastructure Group");
        let mut server = crate::model::ServerNode::new(
            "LONGER-DC01-PRIMARY-DOMAIN-CONTROLLER",
            "10.10.10.25",
            3389,
        );
        server.server.show_ip_in_tree = true;
        group.servers.push(server);
        profile.payload.groups.push(group);

        let runtime = Arc::new(tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap());
        let (tx, _rx) = async_channel::unbounded();
        let sessions = SessionManager::new(runtime, tx);
        tree_view.refresh(&[profile], &sessions, None);

        window.present();
        let pump = || {
            for _ in 0..20 {
                while glib::MainContext::default().iteration(false) {}
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
        };
        pump();

        let find_label = |root: &gtk4::Widget, prefix: &str| -> Option<gtk4::Label> {
            fn walk(w: &gtk4::Widget, prefix: &str) -> Option<gtk4::Label> {
                if let Some(lbl) = w.downcast_ref::<gtk4::Label>()
                    && lbl.text().starts_with(prefix)
                {
                    return Some(lbl.clone());
                }
                let mut child = w.first_child();
                while let Some(c) = child {
                    child = c.next_sibling();
                    if let Some(found) = walk(&c, prefix) {
                        return Some(found);
                    }
                }
                None
            }
            walk(root, prefix)
        };

        let profile_lbl = find_label(tree_view.widget().upcast_ref(), "Very Long Enterprise")
            .expect("profile label");
        let server_lbl = find_label(tree_view.widget().upcast_ref(), "LONGER-DC01-PRIMARY")
            .expect("nested server label");

        let baseline_profile_x = profile_lbl.compute_bounds(&paned).expect("profile bounds").x();
        let baseline_server_x = server_lbl.compute_bounds(&paned).expect("server bounds").x();
        let baseline_scroll_x = tree_scroll.compute_bounds(&paned).expect("scroll bounds").x();
        let baseline_profile_w = profile_lbl.compute_bounds(&paned).expect("profile bounds").width();
        let baseline_server_w = server_lbl.compute_bounds(&paned).expect("server bounds").width();

        assert_eq!(tree_scroll.hscrollbar_policy(), gtk4::PolicyType::External);
        assert_eq!(tree_scroll.vscrollbar_policy(), gtk4::PolicyType::Automatic);

        for pos in [180, 120, 80, 40, 270] {
            paned.set_position(pos);
            // The frame clock is not driven in this harness, so ask for the layout explicitly.
            paned.queue_allocate();
            pump();
            let scroll_bounds = tree_scroll.compute_bounds(&paned).expect("scroll bounds");
            let end_bounds = pane_widget.overlay.compute_bounds(&paned).expect("end pane bounds");
            let profile_bounds = profile_lbl.compute_bounds(&paned).expect("profile bounds");
            let server_bounds = server_lbl.compute_bounds(&paned).expect("server bounds");
            let hadj = tree_scroll.hadjustment().value();

            assert!(
                (scroll_bounds.x() - baseline_scroll_x).abs() < 1.0,
                "pos={pos}: tree_scroll shifted left! baseline={baseline_scroll_x}, got={}",
                scroll_bounds.x()
            );
            // GTK only re-lays-out the paned's children when a frame is produced, and this
            // harness does not drive the frame clock, so the children keep their first
            // allocation. What is observable here is that the divider accepts the position and
            // that nothing shifts, overlaps or scrolls while it moves.
            assert_eq!(
                paned.position(),
                pos,
                "pos={pos}: the divider did not accept the dragged position"
            );
            assert!(
                end_bounds.x() >= scroll_bounds.x() + scroll_bounds.width() - 1.0,
                "pos={pos}: left pane overlapped right pane: scroll={scroll_bounds:?} end={end_bounds:?}"
            );
            assert!(
                (profile_bounds.x() - baseline_profile_x).abs() < 1.0,
                "pos={pos}: profile label shifted left! baseline={baseline_profile_x}, got={}",
                profile_bounds.x()
            );
            assert!(
                (server_bounds.x() - baseline_server_x).abs() < 1.0,
                "pos={pos}: server label shifted left! baseline={baseline_server_x}, got={}",
                server_bounds.x()
            );
            assert!(
                hadj.abs() < 1.0,
                "pos={pos}: unexpected horizontal scroll offset {hadj}"
            );
        }

        // Restoring the divider to 270 restores the original visible widths.
        let restored_profile_w = profile_lbl.compute_bounds(&paned).expect("profile bounds").width();
        let restored_server_w = server_lbl.compute_bounds(&paned).expect("server bounds").width();
        assert!((restored_profile_w - baseline_profile_w).abs() < 1.0);
        assert!((restored_server_w - baseline_server_w).abs() < 1.0);

        window.close();
    }

    #[test]
    fn dialog_adapter_maps_actual_unsaved_choices() {
        assert_eq!(close_choice_from_dialog(UnsavedChoice::Save), CloseChoice::Save);
        assert_eq!(close_choice_from_dialog(UnsavedChoice::Discard), CloseChoice::Discard);
        assert_eq!(close_choice_from_dialog(UnsavedChoice::Cancel), CloseChoice::Cancel);
    }
}

fn add_group_flow(state: &SharedState, profile_id: Uuid, parent_group: Option<NodeId>) {
    let win = state.borrow().window.clone();
    let st = Rc::clone(state);
    show_add_group_dialog(&win, move |name| {
        let grp = GroupNode::new(name);
        let gid = grp.id;
        {
            let mut s = st.borrow_mut();
            if let Some(p) = s.find_profile_mut(profile_id)
                && p.payload.add_group(parent_group, grp)
            {
                p.dirty = true;
                s.selected = Some(SelectedNode {
                    profile_id,
                    node_id: gid,
                    kind: NodeKind::Group,
                });
            }
        }
        refresh_tree(&st);
    });
}

fn add_server_flow(state: &SharedState, profile_id: Uuid, parent_group: Option<NodeId>) {
    let (win, parent_effective, cek) = {
        let s = state.borrow();
        let Some(profile) = s.find_profile(profile_id) else {
            return;
        };
        let parent_chain = match parent_group {
            None => vec![&profile.payload.settings],
            Some(group_id) => match profile.payload.find_group_with_chain(group_id) {
                Some((_, chain)) => chain,
                None => return,
            },
        };
        (
            s.window.clone(),
            resolve_effective_settings(&parent_chain),
            profile.cek.clone(),
        )
    };
    let input = SettingsDialogInput {
        kind: NodeKind::Server,
        creating: true,
        display_name: String::new(),
        server_identity: Some(ServerIdentity {
            host: String::new(),
            port: 3389,
            display_name: String::new(),
            show_ip_in_tree: false,
        }),
        profile_path_label: None,
        profile_protection: None,
        node_settings: NodeSettings::default(),
        parent_effective,
        cek,
    };

    let st = Rc::clone(state);
    show_settings_dialog(&win, input, None::<fn()>, move |result| {
        let added_id = {
            let mut s = st.borrow_mut();
            let added = match s.find_profile_mut(profile_id) {
                Some(p) => {
                    let id = add_server_from_dialog(&mut p.payload, parent_group, result);
                    if id.is_some() {
                        p.dirty = true;
                    }
                    id
                }
                None => None,
            };
            if let Some(id) = added {
                s.selected = Some(SelectedNode {
                    profile_id,
                    node_id: id,
                    kind: NodeKind::Server,
                });
                s.active_server_id = Some(id);
            }
            added
        };
        // The parent can disappear while the dialog is open (its profile closed, the group
        // deleted elsewhere): then nothing was added, so the tree and canvas must not be
        // pointed at a server that does not exist.
        if let Some(sid) = added_id {
            refresh_tree(&st);
            sync_canvas_to_server(&st, sid);
        }
    });
}

/// Add the Server a finished New Server dialog describes, returning its id.
///
/// Nothing is added — and `None` comes back — when the dialog produced no identity or the
/// target group no longer exists, so a stale dialog cannot resurrect a deleted parent.
fn add_server_from_dialog(
    payload: &mut crate::model::ProfilePayload,
    parent_group: Option<NodeId>,
    result: SettingsSaveResult,
) -> Option<NodeId> {
    let identity = result.server_identity?;
    let mut srv = ServerNode::new(
        identity.display_name.clone(),
        identity.host.clone(),
        identity.port,
    );
    srv.server = identity;
    srv.settings = result.settings;
    let id = srv.id;
    payload.add_server(parent_group, srv).then_some(id)
}

fn clone_server_flow(state: &SharedState, profile_id: Uuid, node_id: NodeId) {
    let copy_id = {
        let mut s = state.borrow_mut();
        let mut copy_id = None;
        if let Some(p) = s.find_profile_mut(profile_id) {
            copy_id = p.payload.clone_server(node_id);
            if copy_id.is_some() {
                p.dirty = true;
            }
        }
        if let Some(cid) = copy_id {
            // Select the copy so the settings page it opens is plainly about it, but leave
            // the active session alone: cloning a connected server must not pull that
            // server's session off the canvas.
            s.selected = Some(SelectedNode {
                profile_id,
                node_id: cid,
                kind: NodeKind::Server,
            });
        }
        copy_id
    };
    let Some(copy_id) = copy_id else {
        return;
    };
    refresh_tree(state);
    // Open the copy so it can be renamed before it is ever connected.
    open_properties_flow(state, profile_id, copy_id, NodeKind::Server);
}

fn move_node_flow(
    state: &SharedState,
    profile_id: Uuid,
    node_id: NodeId,
    target_group: Option<NodeId>,
) {
    let outcome = {
        let mut s = state.borrow_mut();
        let mut outcome = MoveOutcome::Missing;
        if let Some(p) = s.find_profile_mut(profile_id) {
            outcome = p.payload.move_node(node_id, target_group);
            if outcome == MoveOutcome::Moved {
                p.dirty = true;
            }
        }
        outcome
    };
    if outcome != MoveOutcome::Moved {
        return;
    }
    refresh_tree(state);
    {
        let mut s = state.borrow_mut();
        s.selected = Some(SelectedNode {
            profile_id,
            node_id,
            kind: if s
                .find_profile(profile_id)
                .is_some_and(|p| p.payload.find_group_with_chain(node_id).is_some())
            {
                NodeKind::Group
            } else {
                NodeKind::Server
            },
        });
    }
    sync_selection_actions(state);
}

fn move_node_dialog_flow(state: &SharedState, profile_id: Uuid, node_id: NodeId, kind: NodeKind) {
    if kind == NodeKind::Profile {
        return;
    }
    let (win, choices) = {
        let s = state.borrow();
        let Some(profile) = s.find_profile(profile_id) else {
            return;
        };
        let exclude = (kind == NodeKind::Group).then_some(node_id);
        (s.window.clone(), profile.payload.group_choices(exclude))
    };
    let st = Rc::clone(state);
    show_move_node_dialog(&win, &choices, move |target_group| {
        move_node_flow(&st, profile_id, node_id, target_group);
    });
}

fn delete_node_flow(state: &SharedState, profile_id: Uuid, node_id: NodeId) {
    let details = {
        let s = state.borrow();
        let Some(profile) = s.find_profile(profile_id) else {
            return;
        };
        let payload = &profile.payload;
        let win = s.window.clone();
        if payload.find_group_with_chain(node_id).is_some() {
            let group = payload
                .find_group_with_chain(node_id)
                .map(|(group, _)| group)
                .expect("group was just found");
            let servers = payload.collect_server_ids(Some(node_id)).len();
            let subgroups = count_subgroups(group);
            (win, NodeKind::Group, group.name.clone(), servers, subgroups)
        } else if let Some((server, _)) = payload.find_server_with_chain(node_id) {
            // The tree shows the host when the display name is blank, so ask the same way.
            let name = if server.server.display_name.trim().is_empty() {
                server.server.host.clone()
            } else {
                server.server.display_name.clone()
            };
            (win, NodeKind::Server, name, 1, 0)
        } else {
            return;
        }
    };
    let (win, kind, name, servers, subgroups) = details;

    let (message, detail, offers_lift) = match kind {
        // An empty group has nothing to lift, so it gets the plain confirmation instead of a
        // choice between two outcomes that would behave identically.
        NodeKind::Group if servers + subgroups == 0 => (
            format!("Delete group \"{name}\"?"),
            "The group is empty.".to_owned(),
            false,
        ),
        NodeKind::Group => (
            format!("Delete group \"{name}\"?"),
            format!(
                "It contains {} and {}.\n\n\
                 Delete Group Only moves them up one level; Delete Group and Contents removes them.",
                count_phrase(servers, "server", "servers"),
                count_phrase(subgroups, "sub group", "sub groups"),
            ),
            true,
        ),
        _ => (
            format!("Delete server \"{name}\"?"),
            "The entry is removed from the profile. Its saved password is deleted with it."
                .to_owned(),
            false,
        ),
    };

    let st = Rc::clone(state);
    confirm_delete(&win, &message, &detail, offers_lift, move |choice| {
        if choice == DeleteChoice::Cancel {
            return;
        }
        apply_delete(&st, profile_id, node_id, kind, choice);
    });
}

/// Apply an already-confirmed delete.
///
/// Lifting a group's contents must not disconnect anything: those servers are still in the
/// profile and keep their sessions and ids.
fn apply_delete(
    state: &SharedState,
    profile_id: Uuid,
    node_id: NodeId,
    kind: NodeKind,
    choice: DeleteChoice,
) {
    let lift = choice == DeleteChoice::LiftContents;
    let mut cleared_active = false;
    let lift_parent = {
        let s = state.borrow();
        if lift && kind == NodeKind::Group {
            s.find_profile(profile_id)
                .and_then(|p| p.payload.parent_and_index_of_group(node_id))
                .map(|(parent, _)| parent)
        } else {
            None
        }
    };
    {
        let mut s = state.borrow_mut();
        if !lift {
            let affected_servers = s
                .find_profile(profile_id)
                .map(|p| {
                    if kind == NodeKind::Group {
                        p.payload.collect_server_ids(Some(node_id))
                    } else {
                        vec![node_id]
                    }
                })
                .unwrap_or_default();
            for sid in affected_servers {
                let outcome = s.session_mgr.disconnect(sid);
                if outcome.cancels_pending() {
                    dismiss_cert_prompt(sid);
                }
                if s.active_server_id == Some(sid) {
                    s.active_server_id = None;
                    cleared_active = true;
                }
            }
        }
        let changed = match s.find_profile_mut(profile_id) {
            Some(p) if lift => {
                let changed = p.payload.dissolve_group(node_id);
                if changed {
                    p.dirty = true;
                }
                changed
            }
            Some(p) => {
                let changed = p.payload.delete_node(node_id);
                if changed {
                    p.dirty = true;
                }
                changed
            }
            None => false,
        };
        if changed && s.selected.is_some_and(|sel| sel.node_id == node_id) {
            // A lifted group's contents now live one level up, so that is where the
            // selection belongs; anything else falls back to the profile row.
            let fallback = match (lift, lift_parent) {
                (true, Some(Some(parent))) => SelectedNode {
                    profile_id,
                    node_id: parent,
                    kind: NodeKind::Group,
                },
                _ => SelectedNode {
                    profile_id,
                    node_id: profile_id,
                    kind: NodeKind::Profile,
                },
            };
            s.selected = Some(fallback);
        }
    }
    refresh_tree(state);
    if cleared_active {
        reset_empty_canvas(state);
    }
}

/// Count every Group below `group`, not including itself.
/// Pluralise a count for a confirmation sentence: `1 server`, `3 servers`.
fn count_phrase(count: usize, singular: &str, plural: &str) -> String {
    if count == 1 {
        format!("1 {singular}")
    } else {
        format!("{count} {plural}")
    }
}

#[cfg(test)]
mod count_tests {
    use super::count_phrase;

    #[test]
    fn counts_read_as_english() {
        assert_eq!(count_phrase(0, "server", "servers"), "0 servers");
        assert_eq!(count_phrase(1, "server", "servers"), "1 server");
        assert_eq!(count_phrase(2, "server", "servers"), "2 servers");
        assert_eq!(count_phrase(1, "sub group", "sub groups"), "1 sub group");
    }
}

fn count_subgroups(group: &GroupNode) -> usize {
    group
        .groups
        .iter()
        .map(|child| 1 + count_subgroups(child))
        .sum()
}

fn open_properties_flow(
    state: &SharedState,
    profile_id: Uuid,
    node_id: NodeId,
    kind: NodeKind,
) {
    let (win, dialog_input) = {
        let s = state.borrow();
        let Some(profile) = s.find_profile(profile_id) else {
            return;
        };
        let input = match kind {
            NodeKind::Profile => SettingsDialogInput {
                kind,
                creating: false,
                display_name: profile.payload.name.clone(),
                server_identity: None,
                profile_path_label: profile
                    .path
                    .as_ref()
                    .map(|p| p.display().to_string()),
                profile_protection: Some(profile.protection),
                node_settings: profile.payload.settings.clone(),
                parent_effective: EffectiveSettings::default(),
                cek: profile.cek.clone(),
            },
            NodeKind::Group => {
                let Some((grp, chain)) = profile.payload.find_group_with_chain(node_id) else {
                    return;
                };
                let parent_chain = &chain[..chain.len().saturating_sub(1)];
                SettingsDialogInput {
                    kind,
                    creating: false,
                    display_name: grp.name.clone(),
                    server_identity: None,
                    profile_path_label: None,
                    profile_protection: None,
                    node_settings: grp.settings.clone(),
                    parent_effective: resolve_effective_settings(parent_chain),
                    cek: profile.cek.clone(),
                }
            }
            NodeKind::Server => {
                let Some((srv, chain)) = profile.payload.find_server_with_chain(node_id) else {
                    return;
                };
                let parent_chain = &chain[..chain.len().saturating_sub(1)];
                SettingsDialogInput {
                    kind,
                    creating: false,
                    display_name: srv.server.display_name.clone(),
                    server_identity: Some(srv.server.clone()),
                    profile_path_label: None,
                    profile_protection: None,
                    node_settings: srv.settings.clone(),
                    parent_effective: resolve_effective_settings(parent_chain),
                    cek: profile.cek.clone(),
                }
            }
        };
        (s.window.clone(), input)
    };

    let st_prot = Rc::clone(state);
    let prot_cb = if kind == NodeKind::Profile {
        Some(move || change_protection_flow(&st_prot, profile_id))
    } else {
        None
    };

    let st_save = Rc::clone(state);
    show_settings_dialog(&win, dialog_input, prot_cb, move |result| {
        {
            let mut s = st_save.borrow_mut();
            if let Some(p) = s.find_profile_mut(profile_id) {
                match kind {
                    NodeKind::Profile => {
                        p.payload.name = result.display_name;
                        p.payload.settings = result.settings;
                    }
                    NodeKind::Group => {
                        if let Some(grp) = p.payload.find_group_mut(node_id) {
                            grp.name = result.display_name;
                            grp.settings = result.settings;
                        }
                    }
                    NodeKind::Server => {
                        if let Some(srv) = p.payload.find_server_mut(node_id) {
                            if let Some(identity) = result.server_identity {
                                srv.server = identity;
                            }
                            srv.settings = result.settings;
                        }
                    }
                }
                p.dirty = true;
            }
        }
        refresh_tree(&st_save);
        if kind == NodeKind::Server && st_save.borrow().active_server_id == Some(node_id) {
            sync_canvas_to_server(&st_save, node_id);
        }
    });
}

#[cfg(test)]
mod restore_tests {
    use super::{distinct_profile_identities, existing_profile_paths};

    /// Two files with the same Profile ID must contribute only one startup restore entry.
    #[test]
    fn startup_restore_keeps_one_path_per_profile_identity() {
        use crate::crypto::file_format::save_profile_with_keys_dir;
        use crate::crypto::{OpenProfile, ProtectionMode};

        let dir = std::env::temp_dir()
            .join(format!("rdpbandit-restore-identity-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let keys = dir.join("keys");
        let mut original =
            OpenProfile::create_new("Restore", ProtectionMode::Unprotected, None).unwrap();
        let first = dir.join("first.rdpprof");
        let copy = dir.join("copy.rdpprof");
        save_profile_with_keys_dir(&original, &first, &keys).unwrap();
        save_profile_with_keys_dir(&original, &copy, &keys).unwrap();
        original.payload.name = "Distinct".to_owned();
        original.profile_id = uuid::Uuid::new_v4();
        let distinct = dir.join("distinct.rdpprof");
        save_profile_with_keys_dir(&original, &distinct, &keys).unwrap();
        // A path that is not a readable header must stay in the queue for the normal
        // unreadable-file handling rather than disappearing here.
        let unreadable = dir.join("unreadable.rdpprof");
        std::fs::write(&unreadable, "{}").unwrap();

        let kept = distinct_profile_identities(vec![
            first.clone(),
            copy,
            distinct.clone(),
            unreadable.clone(),
        ]);
        assert_eq!(kept, vec![first, distinct, unreadable], "the copy is skipped");

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A remembered path that no longer exists must be dropped, not reported.
    #[test]
    fn missing_files_are_filtered_out_of_the_remembered_set() {
        let dir = std::env::temp_dir().join("rdpbandit-restore-filter");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        let real = dir.join("lab.rdpprof");
        std::fs::write(&real, "{}").unwrap();

        let kept = existing_profile_paths(vec![
            real.clone(),
            dir.join("gone.rdpprof"),
            dir.join("sub"),
        ]);
        assert_eq!(kept, vec![real], "a directory is not a profile file");

        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod add_server_tests {
    use super::*;
    use crate::model::{GroupNode, NodeSettings, ProfilePayload};

    fn dialog_result(host: &str) -> SettingsSaveResult {
        SettingsSaveResult {
            display_name: host.to_owned(),
            server_identity: Some(ServerIdentity {
                host: host.to_owned(),
                port: 3390,
                display_name: host.to_owned(),
                show_ip_in_tree: true,
            }),
            settings: NodeSettings::default(),
        }
    }

    #[test]
    fn a_new_server_lands_inside_the_group_that_was_clicked() {
        let mut payload = ProfilePayload::new("Lab");
        let group = GroupNode::new("Prod");
        let group_id = group.id;
        payload.groups.push(group);

        let id = add_server_from_dialog(&mut payload, Some(group_id), dialog_result("web01.example"))
            .expect("the server is added");

        assert!(payload.servers.is_empty(), "nothing is added at the root");
        assert_eq!(payload.groups[0].servers.len(), 1, "one server, in the group");
        let srv = &payload.groups[0].servers[0];
        assert_eq!(srv.id, id);
        assert_eq!(srv.server.host, "web01.example");
        assert_eq!(srv.server.port, 3390, "the port typed into the dialog is kept");
        assert!(srv.server.show_ip_in_tree);
    }

    #[test]
    fn a_new_server_can_land_at_the_profile_root() {
        let mut payload = ProfilePayload::new("Lab");
        payload.groups.push(GroupNode::new("Prod"));

        let id = add_server_from_dialog(&mut payload, None, dialog_result("dc01.example"))
            .expect("the server is added");

        assert_eq!(payload.servers.len(), 1);
        assert_eq!(payload.servers[0].id, id);
        assert!(payload.groups[0].servers.is_empty(), "the group is untouched");
    }

    #[test]
    fn a_deleted_parent_adds_nothing_and_reports_no_id() {
        let mut payload = ProfilePayload::new("Lab");

        let id = add_server_from_dialog(
            &mut payload,
            Some(NodeId::new_v4()),
            dialog_result("ghost.example"),
        );

        assert!(id.is_none(), "a stale dialog must not report a node to select");
        assert!(payload.servers.is_empty() && payload.groups.is_empty());
    }

    #[test]
    fn a_dialog_without_an_identity_adds_nothing() {
        let mut payload = ProfilePayload::new("Lab");
        let mut result = dialog_result("web01.example");
        result.server_identity = None;

        assert!(add_server_from_dialog(&mut payload, None, result).is_none());
        assert!(payload.servers.is_empty());
    }
}

#[cfg(test)]
mod remembered_path_tests {
    use super::*;

    fn scratch_dir() -> PathBuf {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("target/test-artifacts/remembered-paths")
            .join(Uuid::new_v4().to_string());
        std::fs::create_dir_all(dir.join("nested")).unwrap();
        dir
    }

    #[test]
    fn one_file_is_remembered_once_even_when_spelled_two_ways() {
        let dir = scratch_dir();
        let file = dir.join("Lab.rdpprof");
        std::fs::write(&file, b"profile").unwrap();
        let roundabout = dir.join("nested").join("..").join("Lab.rdpprof");

        let unique = dedupe_paths(vec![file.clone(), roundabout, file.clone()]);

        assert_eq!(unique.len(), 1, "one file, one entry");
        assert_eq!(unique[0], file, "the first spelling is kept");
    }

    #[test]
    fn different_profiles_are_all_kept_in_order() {
        let dir = scratch_dir();
        let first = dir.join("One.rdpprof");
        let second = dir.join("Two.rdpprof");
        std::fs::write(&first, b"one").unwrap();
        std::fs::write(&second, b"two").unwrap();

        let unique = dedupe_paths(vec![first.clone(), second.clone()]);

        assert_eq!(unique, vec![first, second]);
    }

    #[test]
    fn a_missing_file_is_still_remembered_once() {
        let dir = scratch_dir();
        let gone = dir.join("Gone.rdpprof");

        let unique = dedupe_paths(vec![gone.clone(), gone.clone()]);

        assert_eq!(unique, vec![gone], "canonicalize fails, the literal path is used");
    }
}

#[cfg(test)]
mod drop_slot_tests {
    use super::*;

    fn row(kind: NodeKind, node_id: NodeId) -> TreeNodeData {
        TreeNodeData {
            profile_id: Uuid::nil(),
            node_id,
            kind,
            label: String::new(),
            icon_name: String::new(),
            status_text: String::new(),
            connected: false,
            dirty: false,
            ancestors: Vec::new(),
            box_levels: Vec::new(),
            depth: 1,
            group_position: None,
        }
    }

    #[test]
    fn a_server_row_places_the_drop_on_the_pointer_side() {
        let target = row(NodeKind::Server, NodeId::new_v4());
        let parent = NodeId::new_v4();

        assert_eq!(
            drop_slot(&target, DropPosition::Before, Some((Some(parent), 3))),
            Some((Some(parent), Some(3))),
            "the upper half lands before the row"
        );
        assert_eq!(
            drop_slot(&target, DropPosition::After, Some((Some(parent), 3))),
            Some((Some(parent), Some(4))),
            "the lower half lands after it"
        );
        assert_eq!(
            drop_slot(&target, DropPosition::After, Some((None, 0))),
            Some((None, Some(1))),
            "root servers use the same rule"
        );
        assert_eq!(
            drop_slot(&target, DropPosition::After, None),
            None,
            "a server row that is not in the profile cannot take a drop"
        );
    }

    #[test]
    fn a_container_row_appends_instead_of_indexing() {
        let group = NodeId::new_v4();
        assert_eq!(
            drop_slot(&row(NodeKind::Group, group), DropPosition::After, None),
            Some((Some(group), None)),
            "a group row means 'inside this group', wherever the pointer is"
        );
        assert_eq!(
            drop_slot(&row(NodeKind::Group, group), DropPosition::Into, Some((None, 7))),
            Some((Some(group), None)),
            "a stale server slot cannot leak into a group drop"
        );
        assert_eq!(
            drop_slot(&row(NodeKind::Profile, NodeId::new_v4()), DropPosition::After, None),
            Some((None, None)),
            "the profile row means the root"
        );
    }
}
