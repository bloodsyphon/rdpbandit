use std::cell::{Cell, RefCell};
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
use crate::crypto::file_format::{open_profile_with_password, try_open_profile};
use crate::crypto::{OpenOutcome, OpenProfile};
use crate::model::{
    EffectiveSettings, GroupNode, NodeId, NodeKind, ServerNode,
    resolve_effective_settings,
};
use crate::rdp::client::SessionLaunchParams;
use crate::rdp::{SessionCommand, SessionEvent, SessionManager, SessionStatus};

use super::appearance;
use super::connection_preparation::{self, PreparationError};
use super::profile_lifecycle::{self, CloseChoice, Effect, SaveIntent, SaveOutcome};
use super::dialogs::{
    UnsavedChoice, confirm_unsaved_changes, pick_open_profile_file, pick_save_profile_file,
    show_add_group_dialog, show_add_server_dialog, show_cert_prompt_dialog,
    show_credentials_prompt_dialog, show_error_dialog, show_password_prompt_dialog,
    show_profile_protection_dialog,
};
use super::menu::{build_menu_bar, register_accelerators};
use super::rdp_canvas::{CanvasCallbacks, RdpPaneWidget};
use super::settings_dialog::{SettingsDialogInput, show_settings_dialog};
use super::state::{AppState, SelectedNode, SharedState};
use super::tree_view::{ServerTreeView, TreeCallbacks, TreeContextAction};

thread_local! {
    static PROFILE_CLOSE_PENDING: RefCell<profile_lifecycle::CloseGuard> = RefCell::new(profile_lifecycle::CloseGuard::default());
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
            last_remote_clipboard: String::new(),
            last_remote_clipboard_files: Vec::new(),
            last_sent_local_clipboard: String::new(),
            last_sent_local_files: Vec::new(),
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
    paned.set_resize_start_child(false);
    paned.set_resize_end_child(true);
    paned.set_shrink_start_child(true);
    paned.set_shrink_end_child(true);
    (tree_scroll, paned)
}

fn wire_tree_callbacks(state: &SharedState) {
    let st_sel = Rc::clone(state);
    let st_act = Rc::clone(state);
    let st_ctx = Rc::clone(state);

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
                if node.kind == NodeKind::Server {
                    s.active_server_id = Some(node.node_id);
                }
            }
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
            }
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
        let st = Rc::clone(state);
        add_action(
            "properties",
            Box::new(move || {
                let sel = st.borrow().selected;
                if let Some(sel) = sel {
                    open_properties_flow(&st, sel.profile_id, sel.node_id, sel.kind);
                }
            }),
        );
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

fn sync_local_clipboard(cb: &gdk::Clipboard, state: &SharedState, force_resend: bool) {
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
                if paths == s.last_remote_clipboard_files
                    || (!force_resend && paths == s.last_sent_local_files)
                {
                    return;
                }
                s.last_sent_local_files = paths.clone();
                s.last_sent_local_clipboard.clear();
                s.session_mgr.broadcast_clipboard_files(&paths);
            },
        );
    } else {
        let st_cb = Rc::clone(state);
        cb.read_text_async(gio::Cancellable::NONE, move |res| {
            if let Ok(Some(gstr)) = res {
                let text = gstr.to_string();
                let mut s = st_cb.borrow_mut();
                if text == s.last_remote_clipboard
                    || (!force_resend && text == s.last_sent_local_clipboard)
                {
                    return;
                }
                s.last_sent_local_clipboard = text.clone();
                s.last_sent_local_files.clear();
                s.session_mgr.broadcast_clipboard(&text);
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
        sync_local_clipboard(cb, &st_changed, !cb.is_local());
    });

    let st_active = Rc::clone(state);
    let cb_active = clipboard;
    window.connect_is_active_notify(move |win| {
        if win.is_active() {
            sync_local_clipboard(&cb_active, &st_active, false);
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
                            Some((is_active, dn, h, frame, pt, ptr))
                        }
                    };
                    let Some((is_active, display_name, host, frame, pt, pointer)) = update else {
                        continue;
                    };
                    refresh_tree(&state);
                    if is_active {
                        {
                            let s = state.borrow();
                            s.canvas.show_server_state(
                                server_id,
                                &display_name,
                                &host,
                                &status,
                                frame,
                                pt,
                                pointer,
                            );
                            update_status_bar(&s, Some((&display_name, &status)));
                        }
                        if matches!(status, SessionStatus::Connected { .. })
                            && let Some(display) = gdk::Display::default()
                        {
                            sync_local_clipboard(&display.clipboard(), &state, true);
                        }
                    }
                }
                SessionEvent::Frame {
                    server_id,
                    session_id,
                    frame,
                } => {
                    let is_active = {
                        let mut s = state.borrow_mut();
                        s.session_mgr.on_frame(server_id, session_id, Arc::clone(&frame))
                            && s.active_server_id == Some(server_id)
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
                SessionEvent::CertPrompt { cert, responder } => {
                    let win = state.borrow().window.clone();
                    show_cert_prompt_dialog(&win, &cert, responder);
                }
                SessionEvent::PersistTrustedCert { profile_id, cert } => {
                    let path_to_save = {
                        let mut s = state.borrow_mut();
                        if let Some(profile) = s.find_profile_mut(profile_id) {
                            profile.payload.trust_certificate(
                                cert.host,
                                cert.port,
                                cert.sha256_fingerprint,
                                cert.subject,
                            );
                            profile.dirty = true;
                            profile.path.clone()
                        } else {
                            None
                        }
                    };
                    if path_to_save.is_some() {
                        save_profile_flow(&state, profile_id, false, |_| {});
                    } else {
                        refresh_tree(&state);
                    }
                }
                SessionEvent::RemoteClipboardText {
                    server_id,
                    session_id,
                    text,
                } => {
                    let is_active = {
                        let s = state.borrow();
                        s.session_mgr.is_current_session(server_id, session_id)
                            && s.active_server_id == Some(server_id)
                    };
                    if is_active {
                        {
                            let mut s = state.borrow_mut();
                            s.last_remote_clipboard = text.clone();
                            s.last_sent_local_clipboard = text.clone();
                            s.last_remote_clipboard_files.clear();
                        }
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
                    let is_active = {
                        let s = state.borrow();
                        s.session_mgr.is_current_session(server_id, session_id)
                            && s.active_server_id == Some(server_id)
                    };
                    if is_active && !paths.is_empty() {
                        let status_label = {
                            let mut s = state.borrow_mut();
                            s.last_remote_clipboard_files = paths.clone();
                            s.last_sent_local_files = paths.clone();
                            s.last_remote_clipboard.clear();
                            s.status_label.clone()
                        };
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
            }
        }
    });
}

fn refresh_tree(state: &SharedState) {
    let s = state.borrow();
    let sel_id = s.selected.map(|x| x.node_id);
    s.tree_view.refresh(&s.profiles, &s.session_mgr, sel_id);
}

fn sync_canvas_to_server(state: &SharedState, server_id: NodeId) {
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
            Err(PreparationError::EmptyHost) => ConnectPlan::Invalid(
                "Server IP address / FQDN is empty. Edit Server Settings first.".to_owned(),
            ),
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
                        Err(_) => { /* Removed Servers and invalid data are a safe no-op after prompting. */ }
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
    {
        let mut s = state.borrow_mut();
        s.active_server_id = Some(server_id);
        if force_restart {
            s.session_mgr.reconnect(params);
        } else {
            s.session_mgr.connect(params);
        }
    }
    refresh_tree(state);
    sync_canvas_to_server(state, server_id);
}

fn disconnect_server(state: &SharedState, server_id: NodeId) {
    state.borrow_mut().session_mgr.disconnect(server_id);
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
                        let res = if input.mode == crate::crypto::ProtectionMode::RememberLocalKey {
                            profile
                                .set_protection(input.mode, input.password.as_deref())
                                .and_then(|()| profile.save_to_path(&path))
                        } else {
                            profile.save_to_path(&path)
                        };
                        match res {
                            Ok(()) => {
                                let pid = profile.profile_id;
                                {
                                    let mut s = st2.borrow_mut();
                                    s.profiles.push(profile);
                                    s.selected = Some(SelectedNode {
                                        profile_id: pid,
                                        node_id: pid,
                                        kind: NodeKind::Profile,
                                    });
                                }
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

fn open_profile_flow(state: &SharedState, path: PathBuf, error_hint: Option<&str>) {
    // Check if already open
    {
        let s = state.borrow();
        if s.profiles
            .iter()
            .any(|p| p.path.as_deref() == Some(path.as_path()))
        {
            show_error_dialog(
                &s.window,
                "Already Open",
                "This profile file is already open in the server tree.",
            );
            return;
        }
    }

    match try_open_profile(&path) {
        Ok(OpenOutcome::Opened(profile)) => {
            let pid = profile.profile_id;
            {
                let mut s = state.borrow_mut();
                s.profiles.push(profile);
                s.selected = Some(SelectedNode {
                    profile_id: pid,
                    node_id: pid,
                    kind: NodeKind::Profile,
                });
            }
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
                match open_profile_with_password(&path_c, &pw) {
                    Ok(profile) => {
                        let pid = profile.profile_id;
                        {
                            let mut s = st.borrow_mut();
                            s.profiles.push(profile);
                            s.selected = Some(SelectedNode {
                                profile_id: pid,
                                node_id: pid,
                                kind: NodeKind::Profile,
                            });
                        }
                        refresh_tree(&st);
                    }
                    Err(_) => {
                        open_profile_flow(
                            &st,
                            path_c,
                            Some("Incorrect password or corrupted file. Please try again."),
                        );
                    }
                }
            });
        }
        Err(e) => {
            let win = state.borrow().window.clone();
            show_error_dialog(&win, "Cannot Open Profile", &format!("{e:#}"));
        }
    }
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
                Ok(_) => refresh_tree(&st),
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
            s.session_mgr.disconnect(*sid);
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
mod lifecycle_adapter_tests {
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
            active_server_id: Some(active_server), last_remote_clipboard: String::new(),
            last_remote_clipboard_files: Vec::new(), last_sent_local_clipboard: String::new(),
            last_sent_local_files: Vec::new(), tree_view, canvas: pane.canvas,
        }));
        refresh_tree(&state);
        (state, closing_id, unrelated_id, active_server)
    }

    fn enabled() -> bool {
        std::env::var_os("RDPBANDIT_GTK_TESTS").is_some()
    }

    #[test]
    fn about_action_tracks_close_and_parent_shutdown() {
        if !enabled() { return; }
        gtk4::init().expect("GTK display required for opted-in About action test");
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

    #[test]
    fn production_close_adapter_reconciles_active_and_background_profiles() {
        if !enabled() { return; }
        gtk4::init().expect("GTK display required for opted-in lifecycle adapter test");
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

    #[test]
    fn divider_narrowing_keeps_tree_rows_anchored_left() {
        if !enabled() { return; }
        gtk4::init().expect("GTK display required for opted-in divider test");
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
            assert!(
                (scroll_bounds.width() - pos as f32).abs() < 1.0,
                "pos={pos}: tree_scroll width did not track divider! expected={pos}, got={}",
                scroll_bounds.width()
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
    let win = state.borrow().window.clone();
    let st = Rc::clone(state);
    show_add_server_dialog(&win, move |display_name, host, port| {
        let srv = ServerNode::new(display_name, host, port);
        let sid = srv.id;
        {
            let mut s = st.borrow_mut();
            if let Some(p) = s.find_profile_mut(profile_id)
                && p.payload.add_server(parent_group, srv)
            {
                p.dirty = true;
                s.selected = Some(SelectedNode {
                    profile_id,
                    node_id: sid,
                    kind: NodeKind::Server,
                });
                s.active_server_id = Some(sid);
            }
        }
        refresh_tree(&st);
        sync_canvas_to_server(&st, sid);
    });
}

fn delete_node_flow(state: &SharedState, profile_id: Uuid, node_id: NodeId) {
    let mut cleared_active = false;
    {
        let mut s = state.borrow_mut();
        let affected_servers = s
            .find_profile(profile_id)
            .map(|p| {
                if p.payload.find_group_with_chain(node_id).is_some() {
                    p.payload.collect_server_ids(Some(node_id))
                } else {
                    vec![node_id]
                }
            })
            .unwrap_or_default();
        for sid in affected_servers {
            s.session_mgr.disconnect(sid);
            if s.active_server_id == Some(sid) {
                s.active_server_id = None;
                cleared_active = true;
            }
        }
        if let Some(p) = s.find_profile_mut(profile_id)
            && p.payload.delete_node(node_id)
        {
            p.dirty = true;
            if s.selected.is_some_and(|sel| sel.node_id == node_id) {
                s.selected = Some(SelectedNode {
                    profile_id,
                    node_id: profile_id,
                    kind: NodeKind::Profile,
                });
            }
        }
    }
    refresh_tree(state);
    if cleared_active {
        reset_empty_canvas(state);
    }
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
