use std::cell::RefCell;
use std::rc::Rc;

use gtk4::prelude::*;

use crate::crypto::{Cek, ProtectionMode, decrypt_secret, encrypt_secret};
use crate::model::{
    AudioMode, CodecPreference, ColorDepth, EffectiveCodec, EffectiveSettings, EncryptedBlob,
    ExperienceData, ExperiencePreset, KeyboardPassthrough, NodeKind, NodeSettings, ResizeBehavior,
    ResolutionMode, ServerIdentity, StandardResolution,
};

/// Supported graphics-codec choices exposed by the Experience tab.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CodecChoice {
    Automatic,
    Uncompressed,
}

const CODEC_CHOICE_LABELS: [&str; 2] = [
    "Automatic - advertise RemoteFX (server decides)",
    "Uncompressed bitmap updates only (server decides)",
];

impl CodecChoice {
    const fn index(self) -> u32 {
        match self {
            Self::Automatic => 0,
            Self::Uncompressed => 1,
        }
    }

    const fn preference(self) -> CodecPreference {
        match self {
            Self::Automatic => CodecPreference::Auto,
            Self::Uncompressed => CodecPreference::Uncompressed,
        }
    }

    const fn from_preference(preference: CodecPreference) -> Self {
        match preference.effective_codec() {
            EffectiveCodec::Automatic => Self::Automatic,
            EffectiveCodec::Uncompressed => Self::Uncompressed,
        }
    }

    const fn from_dropdown(index: u32) -> Self {
        if index == 1 {
            Self::Uncompressed
        } else {
            Self::Automatic
        }
    }
}

fn saved_codec_label(preference: CodecPreference) -> &'static str {
    match preference {
        CodecPreference::Auto => "Automatic",
        CodecPreference::Avc444Quality => "H.264 / AVC 444",
        CodecPreference::Avc420Smooth => "H.264 / AVC 420",
        CodecPreference::RemoteFxProgressive => "RemoteFX Progressive",
        CodecPreference::Uncompressed => "Uncompressed",
    }
}

fn effective_codec_label(codec: EffectiveCodec) -> &'static str {
    match codec {
        EffectiveCodec::Automatic => "the RemoteFX codec (automatic)",
        EffectiveCodec::Uncompressed => "uncompressed bitmap updates only",
    }
}

fn codec_note_text(preference: CodecPreference) -> String {
    let effective = effective_codec_label(preference.effective_codec());
    if preference.is_supported() {
        format!(
            "Preference only: the client advertises {effective}; the server chooses the final codec during negotiation."
        )
    } else {
        format!(
            "Saved preference \"{}\" is not supported by this client; connections use {effective}. The saved value is kept unless you choose another codec.",
            saved_codec_label(preference)
        )
    }
}

/// Persisted codec value. An explicit choice replaces the saved preference; otherwise the saved
/// value survives open/save and unrelated edits, including legacy codecs this build cannot use.
fn codec_preference_for_save(
    saved: CodecPreference,
    intentional_choice: Option<CodecPreference>,
) -> CodecPreference {
    intentional_choice.unwrap_or(saved)
}

/// Input payload returned when user clicks Apply/OK in the uniform 5-tab Settings dialog.
pub struct SettingsSaveResult {
    pub display_name: String,
    pub server_identity: Option<ServerIdentity>,
    pub settings: NodeSettings,
}

/// Target metadata passed into `show_settings_dialog`.
pub struct SettingsDialogInput {
    pub kind: NodeKind,
    /// `true` when the dialog is creating a node that does not exist yet. A new Server starts
    /// with empty fields instead of the "not applicable at group/profile level" placeholder.
    pub creating: bool,
    pub display_name: String,
    pub server_identity: Option<ServerIdentity>,
    pub profile_path_label: Option<String>,
    pub profile_protection: Option<ProtectionMode>,
    pub node_settings: NodeSettings,
    pub parent_effective: EffectiveSettings,
    pub cek: Cek,
}

/// What the dialog knows about a password stored on the node being edited.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum StoredPasswordState {
    Missing,
    Readable(String),
    /// The blob exists but the Profile key cannot read it. Keep it unless replaced.
    Unreadable(EncryptedBlob),
}

impl StoredPasswordState {
    fn visible_text(&self) -> String {
        match self {
            Self::Readable(text) => text.clone(),
            Self::Missing | Self::Unreadable(_) => String::new(),
        }
    }

    fn unreadable_blob(&self) -> Option<&EncryptedBlob> {
        match self {
            Self::Unreadable(blob) => Some(blob),
            Self::Missing | Self::Readable(_) => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PasswordSavePlan {
    Clear,
    Preserve(EncryptedBlob),
    Replace(String),
}

/// Decide what a blank password field means without destroying unreadable credential data.
pub(crate) fn password_save_plan(
    entered: &str,
    unreadable: Option<&EncryptedBlob>,
) -> PasswordSavePlan {
    if !entered.is_empty() {
        PasswordSavePlan::Replace(entered.to_owned())
    } else if let Some(blob) = unreadable {
        PasswordSavePlan::Preserve(blob.clone())
    } else {
        PasswordSavePlan::Clear
    }
}

struct OwnCredentialState {
    username: String,
    domain: String,
    password: StoredPasswordState,
}

/// Uniform 5-tab Settings dialog shared identically by Profile, Group, and Server nodes.
pub fn show_settings_dialog<F, P>(
    parent: &impl IsA<gtk4::Window>,
    input: SettingsDialogInput,
    on_change_protection: Option<P>,
    on_save: F,
) where
    F: FnOnce(SettingsSaveResult) + 'static,
    P: FnOnce() + 'static,
{
    let title_prefix = match input.kind {
        NodeKind::Profile => "Profile Settings",
        NodeKind::Group => "Group Settings",
        NodeKind::Server => "Server Settings",
    };
    let title = if input.creating {
        "New Server".to_owned()
    } else {
        format!("{title_prefix} — {}", input.display_name)
    };
    let win = gtk4::Window::builder()
        .transient_for(parent)
        .modal(true)
        .title(&title)
        .default_width(560)
        .default_height(520)
        .build();

    let outer = gtk4::Box::new(gtk4::Orientation::Vertical, 10);
    outer.set_margin_top(12);
    outer.set_margin_bottom(12);
    outer.set_margin_start(12);
    outer.set_margin_end(12);

    let notebook = gtk4::Notebook::new();
    notebook.set_vexpand(true);
    outer.append(&notebook);

    let is_root = input.kind == NodeKind::Profile;
    let ns = input.node_settings;
    let parent_eff = input.parent_effective;

    // ── Tab 1: Server Settings ────────────────────────────────────────────────
    let srv_grid = make_grid();
    let name_entry = gtk4::Entry::new();
    name_entry.set_hexpand(true);
    name_entry.set_text(&input.display_name);
    add_grid_row(&srv_grid, 0, "Display Name:", &name_entry);

    let host_entry = gtk4::Entry::new();
    host_entry.set_hexpand(true);
    let port_spin = gtk4::SpinButton::with_range(1.0, 65535.0, 1.0);
    let show_ip_cb = gtk4::CheckButton::with_label("Display IP Address");
    if let Some(ref srv) = input.server_identity {
        host_entry.set_text(&srv.host);
        port_spin.set_value(f64::from(srv.port));
        show_ip_cb.set_active(srv.show_ip_in_tree);
    } else {
        host_entry.set_placeholder_text(Some("Not applicable at group/profile level"));
        host_entry.set_sensitive(false);
        port_spin.set_value(3389.0);
        port_spin.set_sensitive(false);
        show_ip_cb.set_active(false);
        show_ip_cb.set_sensitive(false);
    }
    add_grid_row(&srv_grid, 1, "IP Address / FQDN:", &host_entry);
    add_grid_row(&srv_grid, 2, "RDP Port:", &port_spin);
    srv_grid.attach(&show_ip_cb, 0, 3, 2, 1);

    let prot_cb_slot = Rc::new(RefCell::new(on_change_protection));
    if is_root {
        let path_lbl = gtk4::Label::new(Some(
            input
                .profile_path_label
                .as_deref()
                .unwrap_or("<Unsaved new profile>"),
        ));
        path_lbl.set_xalign(0.0);
        path_lbl.set_selectable(true);
        add_grid_row(&srv_grid, 4, "Profile File:", &path_lbl);

        if let Some(mode) = input.profile_protection {
            let mode_box = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);
            let mode_lbl = gtk4::Label::new(Some(mode.label()));
            mode_lbl.set_wrap(true);
            mode_lbl.set_xalign(0.0);
            mode_lbl.set_hexpand(true);
            let chg_btn = gtk4::Button::with_label("Change...");
            let win_prot = win.clone();
            let slot = Rc::clone(&prot_cb_slot);
            chg_btn.connect_clicked(move |_| {
                if let Some(cb) = slot.borrow_mut().take() {
                    win_prot.close();
                    cb();
                }
            });
            mode_box.append(&mode_lbl);
            mode_box.append(&chg_btn);
            add_grid_row(&srv_grid, 5, "Encryption:", &mode_box);
        }
    }
    notebook.append_page(&srv_grid, Some(&gtk4::Label::new(Some("Server Settings"))));

    // ── Tab 2: Credentials ────────────────────────────────────────────────────
    let cred_box = make_tab_box();
    let cred_inherit = make_inherit_check(is_root, ns.credentials.inherit);
    cred_box.append(&cred_inherit);

    let cred_grid = make_grid();
    let user_entry = gtk4::Entry::new();
    user_entry.set_hexpand(true);
    let pass_entry = gtk4::PasswordEntry::new();
    pass_entry.set_show_peek_icon(true);
    pass_entry.set_hexpand(true);
    let domain_entry = gtk4::Entry::new();
    domain_entry.set_hexpand(true);

    let own_password = match ns.credentials.value.password.as_ref() {
        None => StoredPasswordState::Missing,
        Some(blob) => match decrypt_secret(&input.cek, blob) {
            Ok(secret) => StoredPasswordState::Readable(secret.to_string()),
            Err(_) => StoredPasswordState::Unreadable(blob.clone()),
        },
    };
    let parent_password_unreadable = parent_eff
        .credentials
        .password
        .as_ref()
        .is_some_and(|blob| decrypt_secret(&input.cek, blob).is_err());
    let own_cred_state = Rc::new(RefCell::new(OwnCredentialState {
        username: ns.credentials.value.username.clone(),
        domain: ns.credentials.value.domain.clone(),
        password: own_password,
    }));

    add_grid_row(&cred_grid, 0, "Username:", &user_entry);
    add_grid_row(&cred_grid, 1, "Password:", &pass_entry);
    add_grid_row(&cred_grid, 2, "Domain:", &domain_entry);
    cred_box.append(&cred_grid);

    let cred_warning = gtk4::Label::new(None);
    cred_warning.set_xalign(0.0);
    cred_warning.set_wrap(true);
    cred_warning.add_css_class("warning");
    cred_warning.set_visible(false);
    cred_box.append(&cred_warning);

    let update_cred_warning = {
        let cred_warning = cred_warning.clone();
        let own_cred_state = Rc::clone(&own_cred_state);
        Rc::new(move |inheriting: bool, entered: &str| {
            let own_unreadable = own_cred_state.borrow().password.unreadable_blob().is_some();
            let text = if inheriting && parent_password_unreadable {
                "The inherited saved password could not be read. Replace it at the node that supplies it; connections report a credential error until then."
            } else if !inheriting && own_unreadable && entered.is_empty() {
                "The saved password on this node could not be read. It is kept unchanged unless you type a replacement."
            } else if !inheriting && own_unreadable {
                "A saved password on this node was unreadable. This replacement will be saved when you apply the dialog."
            } else {
                ""
            };
            cred_warning.set_text(text);
            cred_warning.set_visible(!text.is_empty());
        })
    };

    let sync_cred_ui = {
        let cred_grid = cred_grid.clone();
        let user_entry = user_entry.clone();
        let pass_entry = pass_entry.clone();
        let domain_entry = domain_entry.clone();
        let own_cred_state = Rc::clone(&own_cred_state);
        let parent_cred = parent_eff.credentials.clone();
        let update_cred_warning = Rc::clone(&update_cred_warning);
        move |inheriting: bool| {
            cred_grid.set_sensitive(!inheriting);
            if inheriting {
                user_entry.set_text(&parent_cred.username);
                pass_entry.set_placeholder_text(None);
                pass_entry.set_text(if parent_cred.password.is_some() {
                    "••••••••"
                } else {
                    ""
                });
                domain_entry.set_text(&parent_cred.domain);
            } else {
                let own = own_cred_state.borrow();
                user_entry.set_text(&own.username);
                if own.password.unreadable_blob().is_some() {
                    pass_entry.set_placeholder_text(Some("Saved password unreadable — type a replacement"));
                } else {
                    pass_entry.set_placeholder_text(None);
                }
                pass_entry.set_text(&own.password.visible_text());
                domain_entry.set_text(&own.domain);
            }
            let entered = pass_entry.text().to_string();
            update_cred_warning(inheriting, &entered);
        }
    };
    sync_cred_ui(!is_root && ns.credentials.inherit);
    {
        let user_entry = user_entry.clone();
        let pass_entry = pass_entry.clone();
        let domain_entry = domain_entry.clone();
        let own_cred_state = Rc::clone(&own_cred_state);
        let sync_cred_ui = sync_cred_ui.clone();
        let update_cred_warning = Rc::clone(&update_cred_warning);
        cred_inherit.connect_toggled(move |chk| {
            let inheriting = chk.is_active();
            if inheriting {
                let entered = pass_entry.text().to_string();
                let mut own = own_cred_state.borrow_mut();
                own.username = user_entry.text().to_string();
                own.domain = domain_entry.text().to_string();
                match &own.password {
                    StoredPasswordState::Unreadable(_) if entered.is_empty() => {
                        // A blank field is not permission to destroy an unreadable blob.
                    }
                    _ => {
                        own.password = if entered.is_empty() {
                            StoredPasswordState::Missing
                        } else {
                            StoredPasswordState::Readable(entered.clone())
                        };
                    }
                }
                drop(own);
            }
            sync_cred_ui(inheriting);
            let entered = pass_entry.text().to_string();
            update_cred_warning(inheriting, &entered);
        });
    }
    {
        let pass_entry_for_signal = pass_entry.clone();
        let cred_inherit_for_signal = cred_inherit.clone();
        let update_cred_warning = Rc::clone(&update_cred_warning);
        pass_entry_for_signal.connect_changed(move |entry| {
            let inheriting = !is_root && cred_inherit_for_signal.is_active();
            let entered = entry.text().to_string();
            update_cred_warning(inheriting, &entered);
        });
    }
    notebook.append_page(&cred_box, Some(&gtk4::Label::new(Some("Credentials"))));

    // ── Tab 3: Resources ──────────────────────────────────────────────────────
    let res_box = make_tab_box();
    let res_inherit = make_inherit_check(is_root, ns.resources.inherit);
    res_box.append(&res_inherit);

    let res_grid = make_grid();
    let audio_dd = gtk4::DropDown::from_strings(&[
        "Play on this computer",
        "Leave at remote computer",
        "Do not play",
    ]);
    let cb_clip = gtk4::CheckButton::with_label("Clipboard redirection");
    let cb_print = gtk4::CheckButton::with_label("Printers (saved as print-to-file jobs)");
    let cb_drives = gtk4::CheckButton::with_label("Drives (requires a shared folder)");
    let drive_path_entry = gtk4::Entry::new();
    drive_path_entry.set_placeholder_text(Some("Shared folder path (optional)"));
    drive_path_entry.set_hexpand(true);
    let kb_dd = gtk4::DropDown::from_strings(&[
        "On this computer (Local shortcuts)",
        "On remote computer when focused",
        "On remote computer always",
    ]);

    add_grid_row(&res_grid, 0, "Remote Audio:", &audio_dd);
    res_grid.attach(&cb_clip, 0, 1, 2, 1);
    res_grid.attach(&cb_print, 0, 2, 2, 1);
    res_grid.attach(&cb_drives, 0, 3, 2, 1);
    add_grid_row(&res_grid, 4, "Drive Folder:", &drive_path_entry);
    add_grid_row(&res_grid, 5, "Keyboard Passthrough:", &kb_dd);
    res_box.append(&res_grid);

    let own_res = Rc::new(RefCell::new(ns.resources.value.clone()));
    let apply_res_widgets = {
        let audio_dd = audio_dd.clone();
        let cb_clip = cb_clip.clone();
        let cb_print = cb_print.clone();
        let cb_drives = cb_drives.clone();
        let drive_path_entry = drive_path_entry.clone();
        let kb_dd = kb_dd.clone();
        move |r: &crate::model::ResourcesData| {
            audio_dd.set_selected(match r.audio_redirection {
                AudioMode::Local => 0,
                AudioMode::Remote => 1,
                AudioMode::Disabled => 2,
            });
            cb_clip.set_active(r.clipboard);
            cb_print.set_active(r.printers);
            cb_drives.set_active(r.drives);
            drive_path_entry.set_text(r.shared_drive_path.as_deref().unwrap_or(""));
            drive_path_entry.set_sensitive(r.drives);
            kb_dd.set_selected(match r.keyboard_passthrough {
                KeyboardPassthrough::Local => 0,
                KeyboardPassthrough::RemoteWhenFocused => 1,
                KeyboardPassthrough::RemoteAlways => 2,
            });
        }
    };
    let read_res_widgets = {
        let audio_dd = audio_dd.clone();
        let cb_clip = cb_clip.clone();
        let cb_print = cb_print.clone();
        let cb_drives = cb_drives.clone();
        let drive_path_entry = drive_path_entry.clone();
        let kb_dd = kb_dd.clone();
        move || crate::model::ResourcesData {
            audio_redirection: match audio_dd.selected() {
                1 => AudioMode::Remote,
                2 => AudioMode::Disabled,
                _ => AudioMode::Local,
            },
            clipboard: cb_clip.is_active(),
            smart_cards: false,
            ports: false,
            printers: cb_print.is_active(),
            drives: cb_drives.is_active(),
            shared_drive_path: {
                let t = drive_path_entry.text().trim().to_owned();
                if t.is_empty() { None } else { Some(t) }
            },
            keyboard_passthrough: match kb_dd.selected() {
                0 => KeyboardPassthrough::Local,
                2 => KeyboardPassthrough::RemoteAlways,
                _ => KeyboardPassthrough::RemoteWhenFocused,
            },
        }
    };
    {
        let drive_path_entry = drive_path_entry.clone();
        cb_drives.connect_toggled(move |c| drive_path_entry.set_sensitive(c.is_active()));
    }
    if !is_root && ns.resources.inherit {
        res_grid.set_sensitive(false);
        apply_res_widgets(&parent_eff.resources);
    } else {
        apply_res_widgets(&own_res.borrow());
    }
    {
        let res_grid = res_grid.clone();
        let own_res = Rc::clone(&own_res);
        let parent_res = parent_eff.resources.clone();
        let apply = apply_res_widgets.clone();
        let read = read_res_widgets.clone();
        res_inherit.connect_toggled(move |chk| {
            let inh = chk.is_active();
            if inh {
                *own_res.borrow_mut() = read();
                apply(&parent_res);
            } else {
                apply(&own_res.borrow());
            }
            res_grid.set_sensitive(!inh);
        });
    }
    notebook.append_page(&res_box, Some(&gtk4::Label::new(Some("Resources"))));

    // ── Tab 4: Display Settings ───────────────────────────────────────────────
    let disp_box = make_tab_box();
    let disp_inherit = make_inherit_check(is_root, ns.display.inherit);
    disp_box.append(&disp_inherit);

    let disp_grid = make_grid();
    let res_mode_dd = gtk4::DropDown::from_strings(&[
        "Match RDP Pane Size (Default)",
        "Standard Resolution Preset",
        "Custom Resolution",
    ]);
    let preset_labels: Vec<&str> = StandardResolution::ALL.iter().map(|r| r.label()).collect();
    let preset_dd = gtk4::DropDown::from_strings(&preset_labels);
    let custom_w = gtk4::SpinButton::with_range(200.0, 8192.0, 2.0);
    let custom_h = gtk4::SpinButton::with_range(200.0, 8192.0, 1.0);
    let resize_behavior_dd = gtk4::DropDown::from_strings(&[
        "Resize remote desktop in place (recommended)",
        "Keep resolution and scale locally (black bars)",
        "Reconnect with new size (legacy)",
    ]);
    let resize_hint = gtk4::Label::new(Some(
        "Match Pane Size resizes the existing connection through RDP Display Control when the window or divider changes. If the server cannot resize, the desktop is scaled locally and the session stays connected. Reconnect is a separate legacy option and starts a new session.",
    ));
    resize_hint.set_wrap(true);
    resize_hint.set_xalign(0.0);
    resize_hint.add_css_class("dim-label");

    add_grid_row(&disp_grid, 0, "Resolution Mode:", &res_mode_dd);
    add_grid_row(&disp_grid, 1, "Preset:", &preset_dd);
    add_grid_row(&disp_grid, 2, "Custom Width:", &custom_w);
    add_grid_row(&disp_grid, 3, "Custom Height:", &custom_h);
    add_grid_row(&disp_grid, 4, "On Window Resize:", &resize_behavior_dd);
    disp_grid.attach(&resize_hint, 0, 5, 2, 1);
    disp_box.append(&disp_grid);

    let sync_disp_subcontrols = {
        let preset_dd = preset_dd.clone();
        let custom_w = custom_w.clone();
        let custom_h = custom_h.clone();
        let resize_behavior_dd = resize_behavior_dd.clone();
        move |mode_idx: u32| {
            preset_dd.set_sensitive(mode_idx == 1);
            custom_w.set_sensitive(mode_idx == 2);
            custom_h.set_sensitive(mode_idx == 2);
            // Fixed presets and custom dimensions never resize dynamically; keep the saved
            // choice visible but make it clear that it has no effect on those modes.
            resize_behavior_dd.set_sensitive(mode_idx == 0);
        }
    };
    {
        let sync = sync_disp_subcontrols.clone();
        res_mode_dd.connect_selected_notify(move |dd| sync(dd.selected()));
    }

    let own_disp = Rc::new(RefCell::new(ns.display.value.clone()));
    let apply_disp_widgets = {
        let res_mode_dd = res_mode_dd.clone();
        let preset_dd = preset_dd.clone();
        let custom_w = custom_w.clone();
        let custom_h = custom_h.clone();
        let resize_behavior_dd = resize_behavior_dd.clone();
        let sync = sync_disp_subcontrols.clone();
        move |d: &crate::model::DisplayData| {
            match d.resolution_mode {
                ResolutionMode::DynamicPane => {
                    res_mode_dd.set_selected(0);
                    custom_w.set_value(1920.0);
                    custom_h.set_value(1080.0);
                    sync(0);
                }
                ResolutionMode::Preset(p) => {
                    res_mode_dd.set_selected(1);
                    let idx = StandardResolution::ALL
                        .iter()
                        .position(|&x| x == p)
                        .unwrap_or(6) as u32;
                    preset_dd.set_selected(idx);
                    let (pw, ph) = p.dimensions();
                    custom_w.set_value(f64::from(pw));
                    custom_h.set_value(f64::from(ph));
                    sync(1);
                }
                ResolutionMode::Custom { width, height } => {
                    res_mode_dd.set_selected(2);
                    custom_w.set_value(f64::from(width));
                    custom_h.set_value(f64::from(height));
                    sync(2);
                }
            }
            resize_behavior_dd.set_selected(resize_behavior_index(d.effective_resize_behavior()));
        }
    };
    let read_disp_widgets = {
        let res_mode_dd = res_mode_dd.clone();
        let preset_dd = preset_dd.clone();
        let custom_w = custom_w.clone();
        let custom_h = custom_h.clone();
        let resize_behavior_dd = resize_behavior_dd.clone();
        move || {
            let mode = match res_mode_dd.selected() {
                1 => {
                    let p = StandardResolution::ALL
                        .get(preset_dd.selected() as usize)
                        .copied()
                        .unwrap_or(StandardResolution::R1920x1080);
                    ResolutionMode::Preset(p)
                }
                2 => ResolutionMode::Custom {
                    width: custom_w.value() as u16,
                    height: custom_h.value() as u16,
                },
                _ => ResolutionMode::DynamicPane,
            };
            let behavior = resize_behavior_from_index(resize_behavior_dd.selected());
            crate::model::DisplayData {
                resolution_mode: mode,
                // `dynamic_resize` is the legacy reconnect flag, not the new in-place mode.
                dynamic_resize: behavior == ResizeBehavior::AutoReconnectNewAspectRatio,
                resize_behavior: Some(behavior),
            }
        }
    };
    if !is_root && ns.display.inherit {
        disp_grid.set_sensitive(false);
        apply_disp_widgets(&parent_eff.display);
    } else {
        apply_disp_widgets(&own_disp.borrow());
    }
    {
        let disp_grid = disp_grid.clone();
        let own_disp = Rc::clone(&own_disp);
        let parent_disp = parent_eff.display.clone();
        let apply = apply_disp_widgets.clone();
        let read = read_disp_widgets.clone();
        disp_inherit.connect_toggled(move |chk| {
            let inh = chk.is_active();
            if inh {
                *own_disp.borrow_mut() = read();
                apply(&parent_disp);
            } else {
                apply(&own_disp.borrow());
            }
            disp_grid.set_sensitive(!inh);
        });
    }
    notebook.append_page(&disp_box, Some(&gtk4::Label::new(Some("Display Settings"))));

    // ── Tab 5: Experience / Performance ───────────────────────────────────────
    let exp_box = make_tab_box();
    let exp_inherit = make_inherit_check(is_root, ns.experience.inherit);
    exp_box.append(&exp_inherit);

    let exp_grid = make_grid();
    let preset_exp_dd = gtk4::DropDown::from_strings(&[
        "LAN / High Quality",
        "Broadband / Balanced",
        "Low-Speed / Fast",
        "Custom",
    ]);
    let bpp_dd = gtk4::DropDown::from_strings(&["16 bpp (Fast)", "24 bpp", "32 bpp (Best)"]);
    let cb_wall = gtk4::CheckButton::with_label("Desktop background wallpaper");
    let cb_font = gtk4::CheckButton::with_label("Font smoothing (ClearType)");
    let cb_drag = gtk4::CheckButton::with_label("Show window contents while dragging");
    let cb_anim = gtk4::CheckButton::with_label("Menu and window animations");
    let cb_theme = gtk4::CheckButton::with_label("Visual styles / themes");
    let codec_dd = gtk4::DropDown::from_strings(&CODEC_CHOICE_LABELS);
    let codec_note = gtk4::Label::new(None);
    codec_note.set_xalign(0.0);
    codec_note.set_wrap(true);
    codec_note.add_css_class("dim-label");
    let cb_bcache = gtk4::CheckButton::with_label(
        "Persistent bitmap caching (unavailable in this client; saved value kept)",
    );
    cb_bcache.set_sensitive(false);
    cb_bcache.set_tooltip_text(Some(
        "The bundled IronRDP connector does not advertise a bitmap cache. This saved preference is kept in the profile but has no effect on connections.",
    ));
    cb_bcache.set_active(ns.experience.value.bitmap_caching);
    let cb_comp = gtk4::CheckButton::with_label("Bulk compression (RDP 6.1)");

    add_grid_row(&exp_grid, 0, "Connection Preset:", &preset_exp_dd);
    add_grid_row(&exp_grid, 1, "Color Depth:", &bpp_dd);
    exp_grid.attach(&cb_wall, 0, 2, 2, 1);
    exp_grid.attach(&cb_font, 0, 3, 2, 1);
    exp_grid.attach(&cb_drag, 0, 4, 2, 1);
    exp_grid.attach(&cb_anim, 0, 5, 2, 1);
    exp_grid.attach(&cb_theme, 0, 6, 2, 1);
    add_grid_row(&exp_grid, 7, "Graphics Codec Preference:", &codec_dd);
    exp_grid.attach(&codec_note, 0, 8, 2, 1);
    exp_grid.attach(&cb_bcache, 0, 9, 2, 1);
    exp_grid.attach(&cb_comp, 0, 10, 2, 1);
    exp_box.append(&exp_grid);

    let updating_exp = Rc::new(std::cell::Cell::new(false));
    let own_exp = Rc::new(RefCell::new(ns.experience.value.clone()));
    let saved_bitmap_caching = ns.experience.value.bitmap_caching;
    let saved_codec_preference = ns.experience.value.codec_preference;
    // Only an intentional codec choice replaces a saved value. Opening, saving, or editing an
    // unrelated field must keep legacy preferences intact for round-trip portability.
    let codec_choice: Rc<std::cell::Cell<Option<CodecPreference>>> =
        Rc::new(std::cell::Cell::new(None));

    let apply_exp_widgets = {
        let preset_exp_dd = preset_exp_dd.clone();
        let bpp_dd = bpp_dd.clone();
        let cb_wall = cb_wall.clone();
        let cb_font = cb_font.clone();
        let cb_drag = cb_drag.clone();
        let cb_anim = cb_anim.clone();
        let cb_theme = cb_theme.clone();
        let codec_dd = codec_dd.clone();
        let codec_note = codec_note.clone();
        let cb_comp = cb_comp.clone();
        let updating = Rc::clone(&updating_exp);
        move |e: &ExperienceData| {
            updating.set(true);
            preset_exp_dd.set_selected(match e.preset {
                ExperiencePreset::LanHighQuality => 0,
                ExperiencePreset::BroadbandBalanced => 1,
                ExperiencePreset::LowSpeedFast => 2,
                ExperiencePreset::Custom => 3,
            });
            bpp_dd.set_selected(match e.color_depth {
                ColorDepth::Bpp16 => 0,
                ColorDepth::Bpp24 => 1,
                ColorDepth::Bpp32 => 2,
            });
            cb_wall.set_active(e.desktop_wallpaper);
            cb_font.set_active(e.font_smoothing);
            cb_drag.set_active(e.full_window_drag);
            cb_anim.set_active(e.menu_animations);
            cb_theme.set_active(e.visual_themes);
            codec_dd.set_selected(CodecChoice::from_preference(e.codec_preference).index());
            codec_note.set_text(&codec_note_text(e.codec_preference));
            cb_comp.set_active(e.bulk_compression);
            updating.set(false);
        }
    };
    let read_exp_widgets = {
        let preset_exp_dd = preset_exp_dd.clone();
        let bpp_dd = bpp_dd.clone();
        let cb_wall = cb_wall.clone();
        let cb_font = cb_font.clone();
        let cb_drag = cb_drag.clone();
        let cb_anim = cb_anim.clone();
        let cb_theme = cb_theme.clone();
        let codec_choice = Rc::clone(&codec_choice);
        let cb_comp = cb_comp.clone();
        move || ExperienceData {
            preset: match preset_exp_dd.selected() {
                1 => ExperiencePreset::BroadbandBalanced,
                2 => ExperiencePreset::LowSpeedFast,
                3 => ExperiencePreset::Custom,
                _ => ExperiencePreset::LanHighQuality,
            },
            color_depth: match bpp_dd.selected() {
                0 => ColorDepth::Bpp16,
                1 => ColorDepth::Bpp24,
                _ => ColorDepth::Bpp32,
            },
            desktop_wallpaper: cb_wall.is_active(),
            font_smoothing: cb_font.is_active(),
            full_window_drag: cb_drag.is_active(),
            menu_animations: cb_anim.is_active(),
            visual_themes: cb_theme.is_active(),
            codec_preference: codec_preference_for_save(
                saved_codec_preference,
                codec_choice.get(),
            ),
            bitmap_caching: saved_bitmap_caching,
            bulk_compression: cb_comp.is_active(),
        }
    };

    {
        let apply = apply_exp_widgets.clone();
        let codec_choice = Rc::clone(&codec_choice);
        let updating = Rc::clone(&updating_exp);
        preset_exp_dd.connect_selected_notify(move |dd| {
            if updating.get() {
                return;
            }
            let preset = match dd.selected() {
                0 => ExperiencePreset::LanHighQuality,
                1 => ExperiencePreset::BroadbandBalanced,
                2 => ExperiencePreset::LowSpeedFast,
                _ => return,
            };
            let preset_data = ExperienceData::from_preset(preset);
            codec_choice.set(Some(preset_data.codec_preference));
            apply(&preset_data);
        });
    }
    let mark_custom = {
        let preset_exp_dd = preset_exp_dd.clone();
        let updating = Rc::clone(&updating_exp);
        move || {
            if !updating.get() {
                updating.set(true);
                preset_exp_dd.set_selected(3);
                updating.set(false);
            }
        }
    };
    for cb in [&cb_wall, &cb_font, &cb_drag, &cb_anim, &cb_theme, &cb_comp] {
        let mc = mark_custom.clone();
        cb.connect_toggled(move |_| mc());
    }
    {
        let mc = mark_custom.clone();
        bpp_dd.connect_selected_notify(move |_| mc());
    }
    {
        let mc = mark_custom.clone();
        let codec_choice = Rc::clone(&codec_choice);
        let codec_note = codec_note.clone();
        let updating = Rc::clone(&updating_exp);
        codec_dd.connect_selected_notify(move |dd| {
            if updating.get() {
                return;
            }
            let preference = CodecChoice::from_dropdown(dd.selected()).preference();
            codec_choice.set(Some(preference));
            codec_note.set_text(&codec_note_text(preference));
            mc();
        });
    }

    if !is_root && ns.experience.inherit {
        exp_grid.set_sensitive(false);
        apply_exp_widgets(&parent_eff.experience);
    } else {
        apply_exp_widgets(&own_exp.borrow());
    }
    {
        let exp_grid = exp_grid.clone();
        let own_exp = Rc::clone(&own_exp);
        let parent_exp = parent_eff.experience.clone();
        let apply = apply_exp_widgets.clone();
        let read = read_exp_widgets.clone();
        exp_inherit.connect_toggled(move |chk| {
            let inh = chk.is_active();
            if inh {
                let snapshot = read();
                *own_exp.borrow_mut() = snapshot;
                apply(&parent_exp);
            } else {
                apply(&own_exp.borrow());
            }
            exp_grid.set_sensitive(!inh);
        });
    }
    notebook.append_page(
        &exp_box,
        Some(&gtk4::Label::new(Some("Experience / Performance"))),
    );

    // ── Bottom Action Buttons ─────────────────────────────────────────────────
    let err_lbl = gtk4::Label::new(None);
    err_lbl.set_xalign(0.0);
    err_lbl.add_css_class("error");
    outer.append(&err_lbl);

    let btn_row = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);
    btn_row.set_halign(gtk4::Align::End);
    let cancel_btn = gtk4::Button::with_label("Cancel");
    let ok_btn = gtk4::Button::with_label("Save");
    ok_btn.add_css_class("suggested-action");
    btn_row.append(&cancel_btn);
    btn_row.append(&ok_btn);
    outer.append(&btn_row);

    win.set_child(Some(&outer));

    let win_c = win.clone();
    cancel_btn.connect_clicked(move |_| win_c.close());

    let save_cb = Rc::new(RefCell::new(Some(on_save)));
    let cek = input.cek;
    let orig_kind = input.kind;
    let orig_server = input.server_identity;
    let creating = input.creating;
    let win_ok = win.clone();

    ok_btn.connect_clicked(move |_| {
        let mut display_name = name_entry.text().trim().to_owned();
        if orig_kind == NodeKind::Server && creating {
            // A new Server may be named after its host, like the old quick dialog did.
            if display_name.is_empty() {
                display_name = host_entry.text().trim().to_owned();
            }
        }
        if display_name.is_empty() {
            err_lbl.set_text("Display Name cannot be empty.");
            return;
        }
        let server_identity = if orig_kind == NodeKind::Server {
            let host = host_entry.text().trim().to_owned();
            if host.is_empty() {
                err_lbl.set_text("Server IP Address / FQDN cannot be empty.");
                return;
            }
            Some(ServerIdentity {
                host,
                port: port_spin.value() as u16,
                display_name: display_name.clone(),
                show_ip_in_tree: show_ip_cb.is_active(),
            })
        } else {
            orig_server.clone()
        };

        // Build NodeSettings preserving own settings when inherit is active
        let cred_inh = !is_root && cred_inherit.is_active();
        let (cred_user, cred_pw_plain, cred_dom, unreadable_pw) = if cred_inh {
            let own = own_cred_state.borrow();
            (
                own.username.clone(),
                own.password.visible_text(),
                own.domain.clone(),
                own.password.unreadable_blob().cloned(),
            )
        } else {
            (
                user_entry.text().trim().to_owned(),
                pass_entry.text().to_string(),
                domain_entry.text().trim().to_owned(),
                own_cred_state.borrow().password.unreadable_blob().cloned(),
            )
        };
        let encrypted_pw = match password_save_plan(&cred_pw_plain, unreadable_pw.as_ref()) {
            PasswordSavePlan::Clear => None,
            PasswordSavePlan::Preserve(blob) => Some(blob),
            PasswordSavePlan::Replace(plain) => match encrypt_secret(&cek, &plain) {
                Ok(blob) => Some(blob),
                Err(e) => {
                    err_lbl.set_text(&format!("Failed to encrypt password: {e}"));
                    return;
                }
            },
        };

        let res_inh = !is_root && res_inherit.is_active();
        let res_val = if res_inh {
            own_res.borrow().clone()
        } else {
            read_res_widgets()
        };

        let disp_inh = !is_root && disp_inherit.is_active();
        let disp_val = if disp_inh {
            own_disp.borrow().clone()
        } else {
            read_disp_widgets()
        };

        let exp_inh = !is_root && exp_inherit.is_active();
        let exp_val = if exp_inh {
            own_exp.borrow().clone()
        } else {
            read_exp_widgets()
        };

        let mut updated_settings = NodeSettings::default();
        updated_settings.credentials.inherit = cred_inh;
        updated_settings.credentials.value.username = cred_user;
        updated_settings.credentials.value.password = encrypted_pw;
        updated_settings.credentials.value.domain = cred_dom;
        updated_settings.resources.inherit = res_inh;
        updated_settings.resources.value = res_val;
        updated_settings.display.inherit = disp_inh;
        updated_settings.display.value = disp_val;
        updated_settings.experience.inherit = exp_inh;
        updated_settings.experience.value = exp_val;

        win_ok.close();
        if let Some(cb) = save_cb.borrow_mut().take() {
            cb(SettingsSaveResult {
                display_name,
                server_identity,
                settings: updated_settings,
            });
        }
    });

    win.present();
}

/// Dropdown index for a saved resize behavior. The order is deliberately stable: new in-place
/// mode first, then explicit local scaling, then the separately labelled legacy reconnect.
fn resize_behavior_index(behavior: ResizeBehavior) -> u32 {
    match behavior {
        ResizeBehavior::DynamicResize => 0,
        ResizeBehavior::MaintainAspectRatio => 1,
        ResizeBehavior::AutoReconnectNewAspectRatio => 2,
    }
}

fn resize_behavior_from_index(index: u32) -> ResizeBehavior {
    match index {
        0 => ResizeBehavior::DynamicResize,
        1 => ResizeBehavior::MaintainAspectRatio,
        _ => ResizeBehavior::AutoReconnectNewAspectRatio,
    }
}

fn make_tab_box() -> gtk4::Box {
    let bx = gtk4::Box::new(gtk4::Orientation::Vertical, 10);
    bx.set_margin_top(12);
    bx.set_margin_bottom(12);
    bx.set_margin_start(12);
    bx.set_margin_end(12);
    bx
}

fn make_grid() -> gtk4::Grid {
    let grid = gtk4::Grid::new();
    grid.set_row_spacing(8);
    grid.set_column_spacing(12);
    grid.set_margin_top(6);
    grid.set_margin_bottom(6);
    grid.set_margin_start(6);
    grid.set_margin_end(6);
    grid
}

fn add_grid_row(grid: &gtk4::Grid, row: i32, label_text: &str, widget: &impl IsA<gtk4::Widget>) {
    let lbl = gtk4::Label::new(Some(label_text));
    lbl.set_xalign(0.0);
    grid.attach(&lbl, 0, row, 1, 1);
    grid.attach(widget, 1, row, 1, 1);
}

fn make_inherit_check(is_root: bool, inherit: bool) -> gtk4::CheckButton {
    let chk = gtk4::CheckButton::with_label("Inherit settings from parent");
    chk.set_active(!is_root && inherit);
    chk.set_visible(!is_root);
    chk
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn unreadable_blob() -> EncryptedBlob {
        EncryptedBlob {
            nonce_b64: "broken-nonce".to_owned(),
            ciphertext_b64: "broken-ciphertext".to_owned(),
        }
    }

    #[test]
    fn blank_password_never_destroys_an_unreadable_saved_credential() {
        let blob = unreadable_blob();
        assert_eq!(
            password_save_plan("", Some(&blob)),
            PasswordSavePlan::Preserve(blob.clone()),
            "an unrelated save must carry the damaged blob forward"
        );
        assert_eq!(
            password_save_plan("replacement-secret", Some(&blob)),
            PasswordSavePlan::Replace("replacement-secret".to_owned()),
            "typing a replacement is a deliberate repair"
        );
        assert_eq!(
            password_save_plan("", None),
            PasswordSavePlan::Clear,
            "an ordinary blank field still clears a readable credential"
        );
    }

    #[test]
    fn resize_dropdown_round_trips_all_modes_without_reinterpreting_saved_values() {
        for behavior in [
            ResizeBehavior::DynamicResize,
            ResizeBehavior::MaintainAspectRatio,
            ResizeBehavior::AutoReconnectNewAspectRatio,
        ] {
            assert_eq!(
                resize_behavior_from_index(resize_behavior_index(behavior)),
                behavior
            );
        }
        assert_eq!(
            resize_behavior_index(ResizeBehavior::DynamicResize),
            0,
            "new configurations default to in-place resize"
        );
        assert_eq!(
            resize_behavior_index(ResizeBehavior::MaintainAspectRatio),
            1,
            "saved aspect-ratio preservation remains a distinct explicit choice"
        );
        assert_eq!(
            resize_behavior_index(ResizeBehavior::AutoReconnectNewAspectRatio),
            2,
            "reconnect remains a separately labelled explicit choice"
        );
    }

    fn widgets_of<T: IsA<gtk4::Widget>>(root: &impl IsA<gtk4::Widget>) -> Vec<T> {
        let mut out = Vec::new();
        collect::<T>(root.as_ref(), &mut out);
        out
    }

    fn collect<T: IsA<gtk4::Widget>>(widget: &gtk4::Widget, out: &mut Vec<T>) {
        if let Some(found) = widget.downcast_ref::<T>() {
            out.push(found.clone());
        }
        let mut child = widget.first_child();
        while let Some(current) = child {
            child = current.next_sibling();
            collect(&current, out);
        }
    }

    fn creating_input() -> SettingsDialogInput {
        SettingsDialogInput {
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
            parent_effective: EffectiveSettings::default(),
            cek: Cek::generate(),
        }
    }

    #[test]
    fn save_keeps_saved_legacy_codec_until_an_explicit_choice() {
        for saved in [
            CodecPreference::Avc444Quality,
            CodecPreference::Avc420Smooth,
            CodecPreference::RemoteFxProgressive,
        ] {
            assert_eq!(
                codec_preference_for_save(saved, None),
                saved,
                "unrelated edits do not rewrite the saved value"
            );
        }
        assert_eq!(
            codec_preference_for_save(
                CodecPreference::Avc444Quality,
                Some(CodecPreference::Uncompressed),
            ),
            CodecPreference::Uncompressed
        );
    }

    #[test]
    fn graphics_codec_choices_round_trip_and_match_supported_preferences() {
        for choice in [CodecChoice::Automatic, CodecChoice::Uncompressed] {
            assert_eq!(CodecChoice::from_dropdown(choice.index()), choice);
            assert_eq!(
                CodecChoice::from_preference(choice.preference()),
                choice,
                "the dropdown selection maps back through the saved preference"
            );
            assert!(choice.preference().is_supported());
        }
        assert_eq!(CODEC_CHOICE_LABELS.len(), 2);
        for label in CODEC_CHOICE_LABELS {
            assert!(label.contains("server decides"), "{label}");
        }
    }

    #[test]
    fn graphics_codec_note_describes_preferences_and_legacy_fallbacks() {
        let automatic = codec_note_text(CodecPreference::Auto);
        assert!(automatic.contains("Preference only"), "{automatic}");
        assert!(automatic.contains("server chooses"), "{automatic}");
        assert!(automatic.contains("RemoteFX"), "{automatic}");

        let uncompressed = codec_note_text(CodecPreference::Uncompressed);
        assert!(uncompressed.contains("uncompressed bitmap updates"), "{uncompressed}");

        let avc444 = codec_note_text(CodecPreference::Avc444Quality);
        assert!(avc444.contains("H.264 / AVC 444"), "{avc444}");
        assert!(avc444.contains("not supported"), "{avc444}");
        assert!(avc444.contains("uncompressed bitmap updates"), "{avc444}");
        assert!(avc444.contains("kept unless"), "{avc444}");

        let avc420 = codec_note_text(CodecPreference::Avc420Smooth);
        assert!(avc420.contains("H.264 / AVC 420"), "{avc420}");
        assert!(avc420.contains("RemoteFX codec"), "{avc420}");

        let progressive = codec_note_text(CodecPreference::RemoteFxProgressive);
        assert!(progressive.contains("RemoteFX Progressive"), "{progressive}");
        assert!(progressive.contains("RemoteFX codec"), "{progressive}");
    }

    pub(crate) fn check_new_server_dialog_keeps_identity_fields_editable_and_accepts_the_dialog_as_is() {
        let parent = gtk4::Window::new();
        let result: Rc<RefCell<Option<SettingsSaveResult>>> = Rc::new(RefCell::new(None));
        let slot = Rc::clone(&result);

        show_settings_dialog(&parent, creating_input(), None::<fn()>, move |saved| {
            *slot.borrow_mut() = Some(saved);
        });
        while gtk4::glib::MainContext::default().iteration(false) {}

        let dialog = gtk4::Window::list_toplevels()
            .into_iter()
            .filter_map(|w| w.downcast::<gtk4::Window>().ok())
            .find(|w| w.transient_for().as_ref() == Some(&parent))
            .expect("settings dialog is shown");
        assert_eq!(dialog.title().as_deref(), Some("New Server"));
        assert!(
            !widgets_of::<gtk4::SpinButton>(&dialog).is_empty(),
            "the port spinner exists"
        );
        let port = widgets_of::<gtk4::SpinButton>(&dialog)[0].clone();
        assert!(port.is_sensitive(), "a new server can set its own port");
        assert_eq!(port.value(), 3389.0);

        let entries = widgets_of::<gtk4::Entry>(&dialog);
        assert!(entries.len() >= 2, "display name and host entries exist");
        assert!(entries[1].is_sensitive(), "a new server can set its host");
        entries[1].set_text("srv.example.local");

        let save = widgets_of::<gtk4::Button>(&dialog)
            .into_iter()
            .find(|b| b.label().as_deref() == Some("Save"))
            .expect("Save button");
        save.emit_clicked();
        while gtk4::glib::MainContext::default().iteration(false) {}

        let saved = result.borrow_mut().take().expect("Save returns a result");
        let identity = saved.server_identity.expect("new servers carry an identity");
        assert_eq!(identity.host, "srv.example.local");
        assert_eq!(identity.port, 3389);
        assert_eq!(
            saved.display_name, "srv.example.local",
            "an empty display name falls back to the host"
        );
        assert!(saved.settings.credentials.inherit);
        assert!(saved.settings.resources.inherit);
        assert!(saved.settings.display.inherit);
        assert!(saved.settings.experience.inherit);
        assert!(dialog.transient_for().is_some());
        assert!(!dialog.is_visible(), "saving closes the dialog");
        parent.close();
    }

    pub(crate) fn check_unreadable_saved_password_is_reported_and_preserved() {
        let parent = gtk4::Window::new();
        let blob = unreadable_blob();
        let mut settings = NodeSettings::default();
        settings.credentials.inherit = false;
        settings.credentials.value.username = "configured-user".to_owned();
        settings.credentials.value.password = Some(blob.clone());
        let input = SettingsDialogInput {
            kind: NodeKind::Server,
            creating: false,
            display_name: "Damaged Credential".to_owned(),
            server_identity: Some(ServerIdentity {
                host: "rdp.invalid".to_owned(),
                port: 3389,
                display_name: "Damaged Credential".to_owned(),
                show_ip_in_tree: false,
            }),
            profile_path_label: None,
            profile_protection: None,
            node_settings: settings,
            parent_effective: EffectiveSettings::default(),
            cek: Cek::generate(),
        };
        let result: Rc<RefCell<Option<SettingsSaveResult>>> = Rc::new(RefCell::new(None));
        let slot = Rc::clone(&result);
        show_settings_dialog(&parent, input, None::<fn()>, move |saved| {
            *slot.borrow_mut() = Some(saved);
        });
        while gtk4::glib::MainContext::default().iteration(false) {}

        let dialog = gtk4::Window::list_toplevels()
            .into_iter()
            .filter_map(|window| window.downcast::<gtk4::Window>().ok())
            .find(|window| window.transient_for().as_ref() == Some(&parent))
            .expect("settings dialog is shown");
        let password_entry = widgets_of::<gtk4::PasswordEntry>(&dialog)
            .into_iter()
            .next()
            .expect("password entry exists");
        assert_eq!(
            password_entry.text(),
            "",
            "the unreadable value is not shown as a blank editable password"
        );
        assert!(
            widgets_of::<gtk4::Label>(&dialog)
                .iter()
                .any(|label| label.text().contains("could not be read")),
            "the dialog explains the damaged credential instead of hiding it"
        );

        let save = widgets_of::<gtk4::Button>(&dialog)
            .into_iter()
            .find(|button| button.label().as_deref() == Some("Save"))
            .expect("Save button");
        save.emit_clicked();
        while gtk4::glib::MainContext::default().iteration(false) {}

        let saved = result.borrow_mut().take().expect("Save returns a result");
        assert_eq!(
            saved.settings.credentials.value.password,
            Some(blob),
            "an unrelated save preserves the damaged blob instead of clearing it"
        );
        parent.close();
    }
}
