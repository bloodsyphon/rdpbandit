use std::cell::Cell;
use std::path::PathBuf;
use std::rc::Rc;

use gtk4::glib;
use gtk4::prelude::*;
use tokio::sync::oneshot;

use crate::branding;
use crate::crypto::ProtectionMode;
use crate::rdp::{CertDecision, CertInfo};

/// Build the branded About window, returning it so the caller can prevent duplicates.
pub fn show_about_dialog(parent: &impl IsA<gtk4::Window>) -> gtk4::Window {
    let win = gtk4::Window::builder()
        .transient_for(parent)
        .destroy_with_parent(true)
        .title("About RDP Bandit")
        .default_width(380)
        .default_height(500)
        .resizable(false)
        .build();

    let content = gtk4::Box::new(gtk4::Orientation::Vertical, 20);
    content.set_halign(gtk4::Align::Center);
    content.set_valign(gtk4::Align::Center);
    content.set_margin_top(24);
    content.set_margin_bottom(24);
    content.set_margin_start(24);
    content.set_margin_end(24);

    let name = gtk4::Label::new(Some(branding::APP_NAME));
    name.add_css_class("title-1");
    content.append(&name);

    match branding::banner_texture() {
        Ok(texture) => {
            let picture = gtk4::Picture::for_paintable(&texture);
            picture.set_content_fit(gtk4::ContentFit::Contain);
            picture.set_can_shrink(true);
            picture.set_size_request(332, 111);
            picture.set_accessible_role(gtk4::AccessibleRole::Img);
            picture.update_property(&[gtk4::accessible::Property::Label("RDP Bandit artwork")]);
            content.append(&picture);
        }
        Err(error) => tracing::error!(%error, "failed to load embedded RDP Bandit banner"),
    }

    let slogan = gtk4::Label::new(Some(branding::SLOGAN));
    slogan.add_css_class("title-4");
    content.append(&slogan);

    let close = gtk4::Button::with_label("Close");
    close.set_halign(gtk4::Align::End);
    let close_win = win.clone();
    close.connect_clicked(move |_| close_win.close());
    content.append(&close);
    win.set_child(Some(&content));

    let keys = gtk4::EventControllerKey::new();
    let key_win = win.clone();
    keys.connect_key_pressed(move |_, key, _, _| {
        if key == gtk4::gdk::Key::Escape {
            key_win.close();
            glib::Propagation::Stop
        } else {
            glib::Propagation::Proceed
        }
    });
    win.add_controller(keys);
    win.present();
    win
}

/// Show a simple modal error message dialog.
pub fn show_error_dialog(parent: &impl IsA<gtk4::Window>, title: &str, message: &str) {
    let dialog = gtk4::AlertDialog::builder()
        .modal(true)
        .message(title)
        .detail(message)
        .buttons(["OK"])
        .default_button(0)
        .build();
    dialog.show(Some(parent));
}

fn finish_dialog_callback<T: 'static, F: FnOnce(T) + 'static>(
    slot: &std::cell::RefCell<Option<F>>,
    value: T,
    win: Option<&gtk4::Window>,
) {
    // Take callback before closing the window so `connect_close_request` sees an empty slot
    // instead of firing the cancel path first, and defer execution until modal teardown finishes.
    let cb = slot.borrow_mut().take();
    if let Some(w) = win {
        w.close();
    }
    if let Some(cb) = cb {
        glib::idle_add_local_once(move || cb(value));
    }
}

/// Data collected when creating a new profile or updating protection mode.
#[derive(Debug, Clone)]
pub struct ProfileProtectionInput {
    pub name: String,
    pub mode: ProtectionMode,
    pub password: Option<String>,
}

/// Prompt user for profile name, protection mode, and optional master password.
pub fn show_profile_protection_dialog<F>(
    parent: &impl IsA<gtk4::Window>,
    title: &str,
    initial_name: &str,
    initial_mode: ProtectionMode,
    show_name_field: bool,
    on_confirm: F,
) where
    F: FnOnce(ProfileProtectionInput) + 'static,
{
    let win = gtk4::Window::builder()
        .transient_for(parent)
        .modal(true)
        .title(title)
        .default_width(480)
        .resizable(false)
        .build();

    let vbox = gtk4::Box::new(gtk4::Orientation::Vertical, 12);
    vbox.set_margin_top(16);
    vbox.set_margin_bottom(16);
    vbox.set_margin_start(16);
    vbox.set_margin_end(16);

    let name_entry = gtk4::Entry::new();
    name_entry.set_text(initial_name);
    if show_name_field {
        let lbl = gtk4::Label::new(Some("Profile Name:"));
        lbl.set_xalign(0.0);
        vbox.append(&lbl);
        vbox.append(&name_entry);
    }

    let mode_lbl = gtk4::Label::new(Some("Profile Protection Mode:"));
    mode_lbl.set_xalign(0.0);
    vbox.append(&mode_lbl);

    let modes = [
        ProtectionMode::PromptOnOpen,
        ProtectionMode::RememberLocalKey,
        ProtectionMode::SessionCache,
        ProtectionMode::Unprotected,
    ];
    let labels: Vec<&str> = modes.iter().map(|m| m.label()).collect();
    let mode_dropdown = gtk4::DropDown::from_strings(&labels);
    let init_idx = modes
        .iter()
        .position(|&m| m == initial_mode)
        .unwrap_or(0) as u32;
    mode_dropdown.set_selected(init_idx);
    vbox.append(&mode_dropdown);

    let info_label = gtk4::Label::new(None);
    info_label.set_wrap(true);
    info_label.set_xalign(0.0);
    info_label.add_css_class("dim-label");
    vbox.append(&info_label);

    let pw_box = gtk4::Box::new(gtk4::Orientation::Vertical, 6);
    let pw1_lbl = gtk4::Label::new(Some("Master Password:"));
    pw1_lbl.set_xalign(0.0);
    let pw1 = gtk4::PasswordEntry::new();
    pw1.set_show_peek_icon(true);
    let pw2_lbl = gtk4::Label::new(Some("Confirm Master Password:"));
    pw2_lbl.set_xalign(0.0);
    let pw2 = gtk4::PasswordEntry::new();
    pw2.set_show_peek_icon(true);
    pw_box.append(&pw1_lbl);
    pw_box.append(&pw1);
    pw_box.append(&pw2_lbl);
    pw_box.append(&pw2);
    vbox.append(&pw_box);

    let error_lbl = gtk4::Label::new(None);
    error_lbl.set_xalign(0.0);
    error_lbl.add_css_class("error");
    vbox.append(&error_lbl);

    let update_mode_ui = {
        let info_label = info_label.clone();
        let pw_box = pw_box.clone();
        move |idx: u32| {
            let mode = modes.get(idx as usize).copied().unwrap_or(ProtectionMode::PromptOnOpen);
            pw_box.set_visible(mode.requires_password());
            match mode {
                ProtectionMode::PromptOnOpen => info_label.set_text(
                    "Encrypted with Argon2id + AES-256-GCM. Prompts every time the file is opened.",
                ),
                ProtectionMode::RememberLocalKey => info_label.set_text(
                    "Encrypted with master password and portable across machines. Saves a local 0600 key file on this PC so you aren't prompted every time (no Linux keyring used).",
                ),
                ProtectionMode::SessionCache => info_label.set_text(
                    "Encrypted with master password. Keeps the unlocked key in memory until closed.",
                ),
                ProtectionMode::Unprotected => info_label.set_text(
                    "Note: Outer file is unencrypted. Stored RDP passwords remain individually obfuscated, which prevents casual reading but does not protect against someone with the file.",
                ),
            }
        }
    };
    update_mode_ui(init_idx);
    mode_dropdown.connect_selected_notify(move |dd| {
        update_mode_ui(dd.selected());
    });

    let btn_row = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);
    btn_row.set_halign(gtk4::Align::End);
    let cancel_btn = gtk4::Button::with_label("Cancel");
    let ok_btn = gtk4::Button::with_label("Continue");
    ok_btn.add_css_class("suggested-action");
    btn_row.append(&cancel_btn);
    btn_row.append(&ok_btn);
    vbox.append(&btn_row);

    win.set_child(Some(&vbox));

    let win_c = win.clone();
    cancel_btn.connect_clicked(move |_| win_c.close());

    let callback_slot = Rc::new(std::cell::RefCell::new(Some(on_confirm)));
    let win_ok = win.clone();
    ok_btn.connect_clicked(move |_| {
        let idx = mode_dropdown.selected() as usize;
        let mode = modes.get(idx).copied().unwrap_or(ProtectionMode::PromptOnOpen);
        let name = name_entry.text().trim().to_owned();
        if show_name_field && name.is_empty() {
            error_lbl.set_text("Please enter a profile name.");
            return;
        }
        let password = if mode.requires_password() {
            let p1 = pw1.text().to_string();
            let p2 = pw2.text().to_string();
            if p1.is_empty() {
                error_lbl.set_text("Master password cannot be empty.");
                return;
            }
            if p1 != p2 {
                error_lbl.set_text("Passwords do not match.");
                return;
            }
            Some(p1)
        } else {
            None
        };
        if let Some(cb) = callback_slot.borrow_mut().take() {
            win_ok.close();
            let input = ProfileProtectionInput {
                name,
                mode,
                password,
            };
            glib::idle_add_local_once(move || cb(input));
        }
    });

    win.present();
}

/// Prompt for master password when unlocking an encrypted profile file.
pub fn show_password_prompt_dialog<F>(
    parent: &impl IsA<gtk4::Window>,
    file_label: &str,
    error_hint: Option<&str>,
    on_submit: F,
) where
    F: FnOnce(Option<String>) + 'static,
{
    let win = gtk4::Window::builder()
        .transient_for(parent)
        .modal(true)
        .title("Unlock Portable Profile")
        .default_width(400)
        .resizable(false)
        .build();

    let vbox = gtk4::Box::new(gtk4::Orientation::Vertical, 10);
    vbox.set_margin_top(16);
    vbox.set_margin_bottom(16);
    vbox.set_margin_start(16);
    vbox.set_margin_end(16);

    let msg = gtk4::Label::new(Some(&format!("Enter master password for:\n{file_label}")));
    msg.set_wrap(true);
    msg.set_xalign(0.0);
    vbox.append(&msg);

    let pw_entry = gtk4::PasswordEntry::new();
    pw_entry.set_show_peek_icon(true);
    vbox.append(&pw_entry);

    if let Some(err) = error_hint {
        let err_lbl = gtk4::Label::new(Some(err));
        err_lbl.set_xalign(0.0);
        err_lbl.add_css_class("error");
        vbox.append(&err_lbl);
    }

    let btn_row = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);
    btn_row.set_halign(gtk4::Align::End);
    let cancel_btn = gtk4::Button::with_label("Cancel");
    let unlock_btn = gtk4::Button::with_label("Unlock");
    unlock_btn.add_css_class("suggested-action");
    btn_row.append(&cancel_btn);
    btn_row.append(&unlock_btn);
    vbox.append(&btn_row);

    win.set_child(Some(&vbox));

    let cb_slot = Rc::new(std::cell::RefCell::new(Some(on_submit)));
    let cb_cancel = Rc::clone(&cb_slot);
    let win_c = win.clone();
    cancel_btn.connect_clicked(move |_| {
        finish_dialog_callback(&cb_cancel, None, Some(&win_c));
    });

    let submit_action = {
        let cb_slot = Rc::clone(&cb_slot);
        let pw_entry = pw_entry.clone();
        let win = win.clone();
        move || {
            let pw = pw_entry.text().to_string();
            finish_dialog_callback(&cb_slot, Some(pw), Some(&win));
        }
    };
    let submit_clone = submit_action.clone();
    unlock_btn.connect_clicked(move |_| submit_clone());
    pw_entry.connect_activate(move |_| submit_action());

    let cb_close = Rc::clone(&cb_slot);
    win.connect_close_request(move |_| {
        finish_dialog_callback(&cb_close, None, None);
        glib::Propagation::Proceed
    });

    win.present();
    pw_entry.grab_focus();
}

/// Modal prompt for untrusted / self-signed server TLS certificates.
pub fn show_cert_prompt_dialog(
    parent: &impl IsA<gtk4::Window>,
    cert: &CertInfo,
    responder: oneshot::Sender<CertDecision>,
) {
    let win = gtk4::Window::builder()
        .transient_for(parent)
        .modal(true)
        .title("Untrusted Server Certificate")
        .default_width(520)
        .resizable(false)
        .build();

    let vbox = gtk4::Box::new(gtk4::Orientation::Vertical, 10);
    vbox.set_margin_top(16);
    vbox.set_margin_bottom(16);
    vbox.set_margin_start(16);
    vbox.set_margin_end(16);

    let header = gtk4::Label::new(Some(&format!(
        "The TLS certificate presented by {}:{} is not trusted by the system trust store.",
        cert.host, cert.port
    )));
    header.set_wrap(true);
    header.set_xalign(0.0);
    vbox.append(&header);

    let details = format!(
        "Subject: {}\nIssuer: {}\nValid From: {}\nValid To: {}\nSHA-256 Fingerprint:\n{}\nReason: {}",
        cert.subject,
        cert.issuer,
        cert.valid_from,
        cert.valid_to,
        cert.sha256_fingerprint,
        cert.validation_error
    );
    let details_lbl = gtk4::Label::new(Some(&details));
    details_lbl.set_wrap(true);
    details_lbl.set_selectable(true);
    details_lbl.set_xalign(0.0);
    details_lbl.add_css_class("monospace");
    vbox.append(&details_lbl);

    let note = gtk4::Label::new(Some(
        "Choosing \"Trust Forever\" saves this certificate fingerprint inside your portable profile file.",
    ));
    note.set_wrap(true);
    note.set_xalign(0.0);
    note.add_css_class("dim-label");
    vbox.append(&note);

    let btn_row = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);
    btn_row.set_halign(gtk4::Align::End);
    let reject_btn = gtk4::Button::with_label("Cancel");
    let once_btn = gtk4::Button::with_label("Trust This Time");
    let forever_btn = gtk4::Button::with_label("Trust Forever");
    forever_btn.add_css_class("suggested-action");
    btn_row.append(&reject_btn);
    btn_row.append(&once_btn);
    btn_row.append(&forever_btn);
    vbox.append(&btn_row);

    win.set_child(Some(&vbox));

    let resp_slot = Rc::new(std::cell::RefCell::new(Some(responder)));

    let r1 = Rc::clone(&resp_slot);
    let w1 = win.clone();
    reject_btn.connect_clicked(move |_| {
        if let Some(tx) = r1.borrow_mut().take() {
            let _ = tx.send(CertDecision::Reject);
        }
        w1.close();
    });

    let r2 = Rc::clone(&resp_slot);
    let w2 = win.clone();
    once_btn.connect_clicked(move |_| {
        if let Some(tx) = r2.borrow_mut().take() {
            let _ = tx.send(CertDecision::TrustOnce);
        }
        w2.close();
    });

    let r3 = Rc::clone(&resp_slot);
    let w3 = win.clone();
    forever_btn.connect_clicked(move |_| {
        if let Some(tx) = r3.borrow_mut().take() {
            let _ = tx.send(CertDecision::TrustForever);
        }
        w3.close();
    });

    let r_close = Rc::clone(&resp_slot);
    win.connect_close_request(move |_| {
        if let Some(tx) = r_close.borrow_mut().take() {
            let _ = tx.send(CertDecision::Reject);
        }
        glib::Propagation::Proceed
    });

    win.present();
}

/// Quick dialog to add a new group folder.
pub fn show_add_group_dialog<F>(parent: &impl IsA<gtk4::Window>, on_create: F)
where
    F: FnOnce(String) + 'static,
{
    let win = gtk4::Window::builder()
        .transient_for(parent)
        .modal(true)
        .title("Add Group")
        .default_width(360)
        .resizable(false)
        .build();

    let vbox = gtk4::Box::new(gtk4::Orientation::Vertical, 10);
    vbox.set_margin_top(16);
    vbox.set_margin_bottom(16);
    vbox.set_margin_start(16);
    vbox.set_margin_end(16);

    let lbl = gtk4::Label::new(Some("Group Name:"));
    lbl.set_xalign(0.0);
    let entry = gtk4::Entry::new();
    entry.set_text("New Group");
    vbox.append(&lbl);
    vbox.append(&entry);

    let btn_row = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);
    btn_row.set_halign(gtk4::Align::End);
    let cancel_btn = gtk4::Button::with_label("Cancel");
    let add_btn = gtk4::Button::with_label("Add Group");
    add_btn.add_css_class("suggested-action");
    btn_row.append(&cancel_btn);
    btn_row.append(&add_btn);
    vbox.append(&btn_row);

    win.set_child(Some(&vbox));

    let win_c = win.clone();
    cancel_btn.connect_clicked(move |_| win_c.close());

    let cb_slot = Rc::new(std::cell::RefCell::new(Some(on_create)));
    let submit = {
        let win = win.clone();
        let entry = entry.clone();
        let cb_slot = Rc::clone(&cb_slot);
        move || {
            let name = entry.text().trim().to_owned();
            if name.is_empty() {
                return;
            }
            finish_dialog_callback(&cb_slot, name, Some(&win));
        }
    };
    let submit2 = submit.clone();
    add_btn.connect_clicked(move |_| submit2());
    entry.connect_activate(move |_| submit());

    win.present();
    entry.grab_focus();
}

/// Quick dialog to add a new RDP server (inherits all settings from parent by default).
pub fn show_add_server_dialog<F>(parent: &impl IsA<gtk4::Window>, on_create: F)
where
    F: FnOnce(String, String, u16) + 'static,
{
    let win = gtk4::Window::builder()
        .transient_for(parent)
        .modal(true)
        .title("Add Server")
        .default_width(400)
        .resizable(false)
        .build();

    let vbox = gtk4::Box::new(gtk4::Orientation::Vertical, 10);
    vbox.set_margin_top(16);
    vbox.set_margin_bottom(16);
    vbox.set_margin_start(16);
    vbox.set_margin_end(16);

    let host_lbl = gtk4::Label::new(Some("Server IP Address or FQDN:"));
    host_lbl.set_xalign(0.0);
    let host_entry = gtk4::Entry::new();
    host_entry.set_placeholder_text(Some("e.g. 10.0.0.15 or winbox.corp.local"));

    let name_lbl = gtk4::Label::new(Some("Display Name:"));
    name_lbl.set_xalign(0.0);
    let name_entry = gtk4::Entry::new();
    name_entry.set_placeholder_text(Some("Optional friendly name"));

    let port_lbl = gtk4::Label::new(Some("RDP Port:"));
    port_lbl.set_xalign(0.0);
    let port_spin = gtk4::SpinButton::with_range(1.0, 65535.0, 1.0);
    port_spin.set_value(3389.0);

    let hint = gtk4::Label::new(Some(
        "Credentials, Resources, Display, and Experience settings automatically inherit from parent groups by default.",
    ));
    hint.set_wrap(true);
    hint.set_xalign(0.0);
    hint.add_css_class("dim-label");

    let err_lbl = gtk4::Label::new(None);
    err_lbl.set_xalign(0.0);
    err_lbl.add_css_class("error");

    vbox.append(&host_lbl);
    vbox.append(&host_entry);
    vbox.append(&name_lbl);
    vbox.append(&name_entry);
    vbox.append(&port_lbl);
    vbox.append(&port_spin);
    vbox.append(&hint);
    vbox.append(&err_lbl);

    let btn_row = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);
    btn_row.set_halign(gtk4::Align::End);
    let cancel_btn = gtk4::Button::with_label("Cancel");
    let add_btn = gtk4::Button::with_label("Add Server");
    add_btn.add_css_class("suggested-action");
    btn_row.append(&cancel_btn);
    btn_row.append(&add_btn);
    vbox.append(&btn_row);

    win.set_child(Some(&vbox));

    let win_c = win.clone();
    cancel_btn.connect_clicked(move |_| win_c.close());

    let cb_slot = Rc::new(std::cell::RefCell::new(Some(on_create)));
    let submit = {
        let win = win.clone();
        let cb_slot = Rc::clone(&cb_slot);
        let host_entry = host_entry.clone();
        let name_entry = name_entry.clone();
        let port_spin = port_spin.clone();
        let err_lbl = err_lbl.clone();
        move || {
            let host = host_entry.text().trim().to_owned();
            if host.is_empty() {
                err_lbl.set_text("Please enter a server IP address or FQDN.");
                return;
            }
            let display = name_entry.text().trim().to_owned();
            let display_name = if display.is_empty() {
                host.clone()
            } else {
                display
            };
            let port = port_spin.value() as u16;
            let cb = cb_slot.borrow_mut().take();
            win.close();
            if let Some(cb) = cb {
                glib::idle_add_local_once(move || cb(display_name, host, port));
            }
        }
    };
    let submit2 = submit.clone();
    add_btn.connect_clicked(move |_| submit2());
    host_entry.connect_activate(move |_| submit());

    win.present();
    host_entry.grab_focus();
}

/// Open a native GTK4 file picker for loading `.rdpprof` files.
pub fn pick_open_profile_file<F>(parent: &impl IsA<gtk4::Window>, on_picked: F)
where
    F: FnOnce(PathBuf) + 'static,
{
    let filter = gtk4::FileFilter::new();
    filter.set_name(Some("RDP Bandit Portable Profiles (*.rdpprof)"));
    filter.add_pattern("*.rdpprof");
    let filters = gtk4::gio::ListStore::new::<gtk4::FileFilter>();
    filters.append(&filter);

    let all_filter = gtk4::FileFilter::new();
    all_filter.set_name(Some("All Files"));
    all_filter.add_pattern("*");
    filters.append(&all_filter);

    let dialog = gtk4::FileDialog::builder()
        .title("Open Portable Profile")
        .filters(&filters)
        .default_filter(&filter)
        .build();

    dialog.open(Some(parent), gtk4::gio::Cancellable::NONE, move |res| {
        if let Ok(file) = res
            && let Some(path) = file.path()
        {
            on_picked(path);
        }
    });
}

/// Open a native GTK4 file picker for saving a `.rdpprof` file.
pub fn pick_save_profile_file<F>(
    parent: &impl IsA<gtk4::Window>,
    suggested_name: &str,
    on_picked: F,
) where
    F: FnOnce(Result<PathBuf, String>) + 'static,
{
    let filter = gtk4::FileFilter::new();
    filter.set_name(Some("RDP Bandit Portable Profiles (*.rdpprof)"));
    filter.add_pattern("*.rdpprof");
    let filters = gtk4::gio::ListStore::new::<gtk4::FileFilter>();
    filters.append(&filter);

    let initial_name = if suggested_name.ends_with(".rdpprof") {
        suggested_name.to_owned()
    } else {
        format!("{suggested_name}.rdpprof")
    };

    let dialog = gtk4::FileDialog::builder()
        .title("Save Portable Profile")
        .initial_name(&initial_name)
        .filters(&filters)
        .default_filter(&filter)
        .build();

    dialog.save(Some(parent), gtk4::gio::Cancellable::NONE, move |res| {
        match res {
            Ok(file) => match file.path() {
                Some(mut path) => {
                    if path.extension().is_none() {
                        path.set_extension("rdpprof");
                    }
                    on_picked(Ok(path));
                }
                None => on_picked(Err("Selected location has no local path".to_owned())),
            },
            Err(error) if error.matches(gtk4::gio::IOErrorEnum::Cancelled) => {
                on_picked(Err("Save selection cancelled".to_owned()));
            }
            Err(error) => on_picked(Err(error.to_string())),
        }
    });
}

/// Confirm saving/discarding/cancelling when closing an unsaved profile or quitting.
pub fn confirm_unsaved_changes<F>(
    parent: &impl IsA<gtk4::Window>,
    profile_names: &str,
    on_choice: F,
) where
    F: FnOnce(UnsavedChoice) + 'static,
{
    let dialog = gtk4::AlertDialog::builder()
        .modal(true)
        .message("Save unsaved profile changes?")
        .detail(format!(
            "The following profile(s) have unsaved changes:\n{profile_names}"
        ))
        .buttons(["Cancel", "Discard Changes", "Save"])
        .cancel_button(0)
        .default_button(2)
        .build();

    let cb_slot = Rc::new(std::cell::RefCell::new(Some(on_choice)));
    let handled = Rc::new(Cell::new(false));
    dialog.choose(Some(parent), gtk4::gio::Cancellable::NONE, move |res| {
        if handled.replace(true) {
            return;
        }
        let choice = unsaved_choice_from_response(res);
        if let Some(cb) = cb_slot.borrow_mut().take() {
            glib::idle_add_local_once(move || cb(choice));
        }
    });
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnsavedChoice {
    Save,
    Discard,
    Cancel,
}

fn unsaved_choice_from_response(response: Result<i32, glib::Error>) -> UnsavedChoice {
    match response {
        Ok(1) => UnsavedChoice::Discard,
        Ok(2) => UnsavedChoice::Save,
        _ => UnsavedChoice::Cancel,
    }
}

#[cfg(test)]
mod lifecycle_dialog_tests {
    use super::*;

    #[test]
    fn unsaved_dialog_response_indices_map_to_choices() {
        assert_eq!(unsaved_choice_from_response(Ok(0)), UnsavedChoice::Cancel);
        assert_eq!(unsaved_choice_from_response(Ok(1)), UnsavedChoice::Discard);
        assert_eq!(unsaved_choice_from_response(Ok(2)), UnsavedChoice::Save);
        assert_eq!(unsaved_choice_from_response(Ok(9)), UnsavedChoice::Cancel);
        assert_eq!(unsaved_choice_from_response(Err(glib::Error::new(
            gtk4::gio::IOErrorEnum::Cancelled, "cancelled",
        ))), UnsavedChoice::Cancel);
    }
}

/// Credentials entered interactively when connecting without configured credentials.
#[derive(Debug, Clone)]
pub struct ConnectCredentialsInput {
    pub username: String,
    pub password: String,
    pub domain: String,
    pub save_to_server: bool,
}

/// Prompt for RDP username/password/domain before CredSSP when none are configured yet.
pub fn show_credentials_prompt_dialog<F>(
    parent: &impl IsA<gtk4::Window>,
    server_label: &str,
    host: &str,
    initial_domain: &str,
    on_submit: F,
) where
    F: FnOnce(Option<ConnectCredentialsInput>) + 'static,
{
    let win = gtk4::Window::builder()
        .transient_for(parent)
        .modal(true)
        .title(&format!("Credentials — {server_label}"))
        .default_width(420)
        .resizable(false)
        .build();

    let vbox = gtk4::Box::new(gtk4::Orientation::Vertical, 10);
    vbox.set_margin_top(16);
    vbox.set_margin_bottom(16);
    vbox.set_margin_start(16);
    vbox.set_margin_end(16);

    let msg = gtk4::Label::new(Some(&format!(
        "No username is configured for {server_label} ({host}).\nEnter credentials for Windows NLA / CredSSP authentication:"
    )));
    msg.set_wrap(true);
    msg.set_xalign(0.0);
    vbox.append(&msg);

    let user_lbl = gtk4::Label::new(Some("Username (e.g. user, DOMAIN\\user, or user@domain):"));
    user_lbl.set_xalign(0.0);
    let user_entry = gtk4::Entry::new();

    let pw_lbl = gtk4::Label::new(Some("Password:"));
    pw_lbl.set_xalign(0.0);
    let pw_entry = gtk4::PasswordEntry::new();
    pw_entry.set_show_peek_icon(true);

    let dom_lbl = gtk4::Label::new(Some("Domain (optional):"));
    dom_lbl.set_xalign(0.0);
    let dom_entry = gtk4::Entry::new();
    dom_entry.set_text(initial_domain);

    let save_cb = gtk4::CheckButton::with_label("Save these credentials to this server");
    save_cb.set_active(true);

    let err_lbl = gtk4::Label::new(None);
    err_lbl.set_xalign(0.0);
    err_lbl.add_css_class("error");

    vbox.append(&user_lbl);
    vbox.append(&user_entry);
    vbox.append(&pw_lbl);
    vbox.append(&pw_entry);
    vbox.append(&dom_lbl);
    vbox.append(&dom_entry);
    vbox.append(&save_cb);
    vbox.append(&err_lbl);

    let btn_row = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);
    btn_row.set_halign(gtk4::Align::End);
    let cancel_btn = gtk4::Button::with_label("Cancel");
    let connect_btn = gtk4::Button::with_label("Connect");
    connect_btn.add_css_class("suggested-action");
    btn_row.append(&cancel_btn);
    btn_row.append(&connect_btn);
    vbox.append(&btn_row);

    win.set_child(Some(&vbox));

    let cb_slot = Rc::new(std::cell::RefCell::new(Some(on_submit)));
    let cb_cancel = Rc::clone(&cb_slot);
    let win_c = win.clone();
    cancel_btn.connect_clicked(move |_| {
        finish_dialog_callback(&cb_cancel, None, Some(&win_c));
    });

    let submit_action = {
        let cb_slot = Rc::clone(&cb_slot);
        let user_entry = user_entry.clone();
        let pw_entry = pw_entry.clone();
        let dom_entry = dom_entry.clone();
        let save_cb = save_cb.clone();
        let err_lbl = err_lbl.clone();
        let win = win.clone();
        move || {
            let username = user_entry.text().trim().to_owned();
            if username.is_empty() {
                err_lbl.set_text("Username cannot be empty.");
                return;
            }
            let password = pw_entry.text().to_string();
            let domain = dom_entry.text().trim().to_owned();
            let save_to_server = save_cb.is_active();
            finish_dialog_callback(
                &cb_slot,
                Some(ConnectCredentialsInput {
                    username,
                    password,
                    domain,
                    save_to_server,
                }),
                Some(&win),
            );
        }
    };

    let submit2 = submit_action.clone();
    connect_btn.connect_clicked(move |_| submit2());
    let submit3 = submit_action.clone();
    pw_entry.connect_activate(move |_| submit3());
    user_entry.connect_activate(move |_| submit_action());

    let cb_close = Rc::clone(&cb_slot);
    win.connect_close_request(move |_| {
        finish_dialog_callback(&cb_close, None, None);
        glib::Propagation::Proceed
    });

    win.present();
    user_entry.grab_focus();
}
