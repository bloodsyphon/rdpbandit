use std::cell::Cell;
use std::path::PathBuf;
use std::cell::RefCell;
use std::rc::Rc;

use gtk4::glib;
use gtk4::prelude::*;
use tokio::sync::oneshot;

use crate::branding;
use crate::crypto::ProtectionMode;
use crate::model::NodeId;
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

fn protection_mode_choices(initial_mode: ProtectionMode, creating: bool) -> &'static [ProtectionMode] {
    use ProtectionMode::{PromptOnOpen, RememberLocalKey, SessionCache, Unprotected};

    // Hide the app-lifetime cache for new selections: it only avoids prompts when
    // reopening a closed profile within the same run, which adds a confusing third
    // protected choice. Keep it selectable when already in use so editing a legacy
    // profile doesn't silently move it to another mode.
    if !creating && initial_mode == SessionCache {
        &[PromptOnOpen, RememberLocalKey, SessionCache, Unprotected]
    } else {
        &[PromptOnOpen, RememberLocalKey, Unprotected]
    }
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

    let modes = protection_mode_choices(initial_mode, show_name_field);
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
                    "Legacy mode. Keeps the unlocked key in memory until the app exits, even if you close and reopen this profile.",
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
///
/// Returns the dialog window so the caller can dismiss it when the connection attempt is
/// cancelled. Dismissing the prompt without choosing a certificate cancels the attempt (the
/// `on_cancel` callback) as well as answering `Reject`, so the connection reaches
/// Disconnected instead of reporting a TLS error.
pub fn show_cert_prompt_dialog(
    parent: &impl IsA<gtk4::Window>,
    cert: &CertInfo,
    responder: oneshot::Sender<CertDecision>,
    on_cancel: impl Fn() + 'static,
) -> gtk4::Window {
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
    let on_cancel: Rc<dyn Fn()> = Rc::new(on_cancel);

    let r1 = Rc::clone(&resp_slot);
    let c1 = Rc::clone(&on_cancel);
    let w1 = win.clone();
    reject_btn.connect_clicked(move |_| {
        c1();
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
    let c_close = Rc::clone(&on_cancel);
    win.connect_close_request(move |_| {
        if let Some(tx) = r_close.borrow_mut().take() {
            // Closed without an explicit trust decision: cancel the attempt so it reaches
            // Disconnected instead of turning a dismissed prompt into a TLS error.
            c_close();
            let _ = tx.send(CertDecision::Reject);
        }
        glib::Propagation::Proceed
    });

    win.present();
    win
}

/// Quick dialog to add a new group folder.
/// Pick a destination for a node that is being moved.
///
/// `choices` holds `(label, id)` pairs for every Group that can receive the node, deepest paths
/// written as `Parent / Child`. The profile root is offered as *Top Level*.
/// Muted pastel swatches offered above the color wheel.
///
/// The wheel can produce any color, but these are the ones that stay comfortable behind text: light
/// enough that dark row text keeps its contrast, and low enough in saturation that a column of boxes
/// reads as grouping rather than as a warning.
pub const SWATCHES_LIGHT: [(u8, u8, u8); 8] = [
    (0xAF, 0xC4, 0xDE), // mist blue
    (0xA9, 0xC6, 0xC1), // sea glass
    (0xB7, 0xCE, 0xAE), // sage
    (0xDA, 0xD2, 0xA6), // sand
    (0xE3, 0xC9, 0xB0), // clay
    (0xE0, 0xBC, 0xC1), // rose
    (0xC9, 0xC0, 0xDE), // lavender
    (0xBF, 0xC4, 0xCA), // slate
];

/// The same eight families, deepened for a dark window so they read against a dark column
/// instead of glowing as pale chips.
pub const SWATCHES_DARK: [(u8, u8, u8); 8] = [
    (0x41, 0x55, 0x70), // mist blue
    (0x3B, 0x55, 0x52), // sea glass
    (0x44, 0x5B, 0x40), // sage
    (0x5C, 0x54, 0x36), // sand
    (0x64, 0x4C, 0x3D), // clay
    (0x5F, 0x3F, 0x45), // rose
    (0x4C, 0x44, 0x63), // lavender
    (0x47, 0x4D, 0x55), // slate
];

/// Whether the window it will sit in is dark, judged by the theme's foreground brightness.
fn window_is_dark(window: &gtk4::Widget) -> bool {
    let fg = window.color();
    let luminance = 0.299 * f64::from(fg.red()) + 0.587 * f64::from(fg.green()) + 0.114 * f64::from(fg.blue());
    luminance > 0.5
}

/// Push a swatch color into the wheel without touching its alpha channel.
#[allow(deprecated)]
fn set_chooser_rgb(chooser: &gtk4::ColorChooserWidget, (r, g, b): (u8, u8, u8)) {
    chooser.set_rgba(&gtk4::gdk::RGBA::new(
        f32::from(r) / 255.0,
        f32::from(g) / 255.0,
        f32::from(b) / 255.0,
        1.0,
    ));
}

/// Small chip + hex caption showing the color Apply would use.
///
/// The wheel is collapsed by default, so without this there is no way to see what is selected.
fn color_preview() -> (gtk4::Box, gtk4::Label, Rc<gtk4::CssProvider>) {
    let chip = gtk4::Label::new(None);
    chip.add_css_class("box-preview");
    chip.set_valign(gtk4::Align::Center);
    chip.set_size_request(26, 18);
    let hex = gtk4::Label::new(None);
    hex.add_css_class("dim-label");
    let row = gtk4::Box::new(gtk4::Orientation::Horizontal, 6);
    row.append(&chip);
    row.append(&hex);
    let provider = gtk4::CssProvider::new();
    provider.load_from_string(
        ".box-preview { min-width: 26px; min-height: 18px; border-radius: 4px; border: 1px solid alpha(@theme_fg_color, 0.25); }",
    );
    gtk4::style_context_add_provider_for_display(
        &gtk4::gdk::Display::default().expect("display"),
        &provider,
        gtk4::STYLE_PROVIDER_PRIORITY_APPLICATION,
    );
    (row, hex, Rc::new(provider))
}

/// Build the pastel swatch strip: one round button per swatch, clicking fills the wheel.
#[allow(deprecated)]
fn pastel_swatch_strip(
    chooser: &gtk4::ColorChooserWidget,
    palette: &[(u8, u8, u8)],
    on_pick: Rc<dyn Fn()>,
) -> gtk4::Box {
    let strip = gtk4::Box::new(gtk4::Orientation::Horizontal, 6);
    strip.set_halign(gtk4::Align::Start);
    let provider = gtk4::CssProvider::new();
    let mut css = String::new();
    for (idx, (r, g, b)) in palette.iter().enumerate() {
        css.push_str(&format!(
            ".box-swatch-{idx} {{ background-color: rgb({r}, {g}, {b}); }}\n"
        ));
        let button = gtk4::Button::new();
        button.add_css_class("box-swatch");
        button.add_css_class(&format!("box-swatch-{idx}"));
        button.set_size_request(26, 26);
        button.set_tooltip_text(Some(&format!("#{r:02X}{g:02X}{b:02X}")));
        button.set_valign(gtk4::Align::Center);
        let chooser = chooser.clone();
        let swatch = (*r, *g, *b);
        let on_pick = Rc::clone(&on_pick);
        button.connect_clicked(move |_| {
            set_chooser_rgb(&chooser, swatch);
            on_pick();
        });
        strip.append(&button);
    }
    css.push_str(
        ".box-swatch { min-width: 26px; min-height: 26px; padding: 0; border-radius: 13px; border: 1px solid alpha(@theme_fg_color, 0.25); background-image: none; }\n",
    );
    let _ = provider.load_from_string(&css);
    gtk4::style_context_add_provider_for_display(
        &gtk4::gdk::Display::default().expect("display"),
        &provider,
        gtk4::STYLE_PROVIDER_PRIORITY_APPLICATION,
    );
    strip
}

/// Ask for a box color with GTK's own color chooser.
///
/// `on_apply` receives the chosen color, or `None` when the box should be cleared.
#[allow(deprecated)]
pub fn show_box_color_window<F>(
    parent: &impl IsA<gtk4::Window>,
    current: Option<crate::model::BoxColor>,
    on_apply: F,
) where
    F: FnOnce(Option<crate::model::BoxColor>) + 'static,
{
    let window = gtk4::Window::new();
    window.set_title(Some("Colored Group Box"));
    window.set_transient_for(Some(parent));
    window.set_modal(true);
    window.set_default_size(460, -1);

    let chooser = gtk4::ColorChooserWidget::new();
    chooser.set_vexpand(false);
    let palette: &[(u8, u8, u8)] = if window_is_dark(parent.as_ref().upcast_ref()) {
        &SWATCHES_DARK
    } else {
        &SWATCHES_LIGHT
    };
    match current {
        Some(color) => set_chooser_rgb(&chooser, (color.r, color.g, color.b)),
        // Start on the first muted swatch rather than GTK's own default, so Apply without any
        // interaction produces the calm color this dialog is meant to offer.
        None => set_chooser_rgb(&chooser, palette[0]),
    }

    let (preview_row, hex_label, preview_provider) = color_preview();
    let refresh_preview = {
        let chooser = chooser.clone();
        let hex_label = hex_label.clone();
        let preview_provider = Rc::clone(&preview_provider);
        let f: Rc<dyn Fn()> = Rc::new(move || {
            let rgba = chooser.rgba();
            let channel = |value: f32| (value.clamp(0.0, 1.0) * 255.0).round() as u8;
            let (r, g, b) = (channel(rgba.red()), channel(rgba.green()), channel(rgba.blue()));
            preview_provider.load_from_string(&format!(
                ".box-preview {{ min-width: 26px; min-height: 18px; border-radius: 4px; border: 1px solid alpha(@theme_fg_color, 0.25); background-color: rgb({r}, {g}, {b}); }}"
            ));
            hex_label.set_text(&format!("#{r:02X}{g:02X}{b:02X}"));
        });
        f
    };
    refresh_preview();

    let swatches = pastel_swatch_strip(&chooser, palette, Rc::clone(&refresh_preview));
    chooser.connect_rgba_notify({
        let refresh_preview = Rc::clone(&refresh_preview);
        move |_| refresh_preview()
    });

    // GTK's chooser brings its own full-strength palette grid. Keep it behind a disclosure so the
    // muted swatches are what a person sees first, and the wheel is there for anything else.
    let custom = gtk4::Expander::new(Some("Custom color\u{2026}"));
    custom.set_expanded(false);
    custom.set_child(Some(&chooser));

    let hint = gtk4::Label::new(Some(
        "Drawn as a solid band behind the group and everything inside it.",
    ));
    hint.add_css_class("dim-label");
    hint.set_wrap(true);
    hint.set_xalign(0.0);

    let clear = gtk4::Button::with_label("Clear Color");
    let cancel = gtk4::Button::with_label("Cancel");
    let apply = gtk4::Button::with_label("Apply");
    apply.add_css_class("suggested-action");

    let buttons = gtk4::Box::new(gtk4::Orientation::Horizontal, 6);
    buttons.add_css_class("toolbar");
    buttons.append(&clear);
    let spacer = gtk4::Box::new(gtk4::Orientation::Horizontal, 0);
    spacer.set_hexpand(true);
    buttons.append(&spacer);
    buttons.append(&cancel);
    buttons.append(&apply);

    let layout = gtk4::Box::new(gtk4::Orientation::Vertical, 8);
    layout.set_margin_top(12);
    layout.set_margin_bottom(12);
    layout.set_margin_start(12);
    layout.set_margin_end(12);
    layout.append(&swatches);
    layout.append(&preview_row);
    layout.append(&custom);
    layout.append(&hint);
    layout.append(&buttons);
    window.set_child(Some(&layout));

    let on_apply = Rc::new(RefCell::new(Some(on_apply)));

    {
        let on_apply = Rc::clone(&on_apply);
        let window = window.clone();
        let chooser = chooser.clone();
        apply.connect_clicked(move |_| {
            let rgba = chooser.rgba();
            let channel = |value: f32| (value.clamp(0.0, 1.0) * 255.0).round() as u8;
            let color = crate::model::BoxColor::new(
                channel(rgba.red()),
                channel(rgba.green()),
                channel(rgba.blue()),
            );
            window.close();
            if let Some(callback) = on_apply.borrow_mut().take() {
                callback(Some(color));
            }
        });
    }
    {
        let on_apply = Rc::clone(&on_apply);
        let window = window.clone();
        clear.connect_clicked(move |_| {
            window.close();
            if let Some(callback) = on_apply.borrow_mut().take() {
                callback(None);
            }
        });
    }
    {
        let window = window.clone();
        cancel.connect_clicked(move |_| window.close());
    }

    window.present();
}

pub fn show_move_node_dialog<F>(parent: &impl IsA<gtk4::Window>, choices: &[(String, NodeId)], on_pick: F)
where
    F: FnOnce(Option<NodeId>) + 'static,
{
    let win = gtk4::Window::builder()
        .transient_for(parent)
        .modal(true)
        .title("Move To...")
        .default_width(380)
        .build();

    let vbox = gtk4::Box::new(gtk4::Orientation::Vertical, 8);
    vbox.set_margin_top(16);
    vbox.set_margin_bottom(16);
    vbox.set_margin_start(16);
    vbox.set_margin_end(16);

    let hint = gtk4::Label::new(Some("Choose where this should live."));
    hint.set_xalign(0.0);
    hint.add_css_class("dim-label");
    vbox.append(&hint);

    let scroller = gtk4::ScrolledWindow::new();
    scroller.set_policy(gtk4::PolicyType::Never, gtk4::PolicyType::Automatic);
    scroller.set_min_content_height(220);
    let list = gtk4::ListBox::new();
    list.set_selection_mode(gtk4::SelectionMode::None);
    list.add_css_class("boxed-list");
    scroller.set_child(Some(&list));
    vbox.append(&scroller);

    let cb_slot: Rc<std::cell::RefCell<Option<F>>> = Rc::new(std::cell::RefCell::new(Some(on_pick)));

    let add_row = |label: &str, depth: usize, target: Option<NodeId>| {
        let btn = gtk4::Button::new();
        btn.add_css_class("flat");
        let lbl = gtk4::Label::new(Some(label));
        lbl.set_xalign(0.0);
        lbl.set_margin_start((depth * 16) as i32);
        btn.set_child(Some(&lbl));
        let slot = Rc::clone(&cb_slot);
        let win_c = win.clone();
        btn.connect_clicked(move |_| {
            win_c.close();
            if let Some(cb) = slot.borrow_mut().take() {
                cb(target);
            }
        });
        list.append(&btn);
    };

    add_row("Top Level", 0, None);
    for (label, id) in choices {
        let depth = label.matches(" / ").count() + 1;
        add_row(label, depth, Some(*id));
    }

    let btn_row = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);
    btn_row.set_halign(gtk4::Align::End);
    let cancel_btn = gtk4::Button::with_label("Cancel");
    btn_row.append(&cancel_btn);
    vbox.append(&btn_row);

    win.set_child(Some(&vbox));
    let win_c = win.clone();
    cancel_btn.connect_clicked(move |_| win_c.close());
    win.present();
}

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

/// What the user chose in the delete confirmation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeleteChoice {
    Cancel,
    DeleteContents,
    /// Remove the group but keep its servers and sub groups, lifting them one level.
    LiftContents,
}

/// Ask before deleting a Server or Group.
///
/// A Group offers two outcomes because "delete the group" is ambiguous: the contents can go
/// with it or be lifted into the parent. A Server has nothing to lift, so it gets the plain
/// confirmation and the button order stays the same length for muscle memory.
pub fn confirm_delete<F>(
    parent: &impl IsA<gtk4::Window>,
    message: &str,
    detail: &str,
    offers_lift: bool,
    on_choice: F,
) where
    F: FnOnce(DeleteChoice) + 'static,
{
    let buttons: Vec<&str> = if offers_lift {
        vec!["Cancel", "Delete Group Only", "Delete Group and Contents"]
    } else {
        vec!["Cancel", "Delete"]
    };
    let dialog = gtk4::AlertDialog::builder()
        .modal(true)
        .message(message)
        .detail(detail)
        .buttons(buttons)
        .cancel_button(0)
        // Cancel keeps the focus: Enter must never land on the destructive button.
        .default_button(0)
        .build();

    let cb_slot = Rc::new(std::cell::RefCell::new(Some(on_choice)));
    let handled = Rc::new(Cell::new(false));
    dialog.choose(Some(parent), gtk4::gio::Cancellable::NONE, move |res| {
        if handled.replace(true) {
            return;
        }
        let choice = delete_choice_from_response(offers_lift, res);
        if let Some(cb) = cb_slot.borrow_mut().take() {
            glib::idle_add_local_once(move || cb(choice));
        }
    });
}

fn delete_choice_from_response(
    offers_lift: bool,
    response: Result<i32, glib::Error>,
) -> DeleteChoice {
    match (offers_lift, response) {
        (true, Ok(1)) => DeleteChoice::LiftContents,
        (true, Ok(2)) | (false, Ok(1)) => DeleteChoice::DeleteContents,
        _ => DeleteChoice::Cancel,
    }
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

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::rc::Rc;

    #[test]
    fn session_cache_is_only_offered_when_editing_a_profile_already_using_it() {
        use ProtectionMode::{PromptOnOpen, RememberLocalKey, SessionCache, Unprotected};
        let regular = [PromptOnOpen, RememberLocalKey, Unprotected];
        for mode in [PromptOnOpen, RememberLocalKey, SessionCache, Unprotected] {
            assert_eq!(protection_mode_choices(mode, true), &regular);
        }
        for mode in regular {
            assert_eq!(protection_mode_choices(mode, false), &regular);
        }
        assert_eq!(
            protection_mode_choices(SessionCache, false),
            &[PromptOnOpen, RememberLocalKey, SessionCache, Unprotected],
        );
    }

    fn collect_choice_buttons(widget: &gtk4::Widget, out: &mut Vec<(gtk4::Button, String)>) {
        if let Some(btn) = widget.downcast_ref::<gtk4::Button>()
            && let Some(label) = btn.child().and_downcast::<gtk4::Label>()
        {
            out.push((btn.clone(), label.text().to_string()));
        }
        let mut child = widget.first_child();
        while let Some(node) = child {
            collect_choice_buttons(&node, out);
            child = node.next_sibling();
        }
    }

    fn luminance((r, g, b): (u8, u8, u8)) -> f64 {
        0.299 * f64::from(r) + 0.587 * f64::from(g) + 0.114 * f64::from(b)
    }

    fn chroma((r, g, b): (u8, u8, u8)) -> f64 {
        f64::from(u8::max(u8::max(r, g), b) - u8::min(u8::min(r, g), b))
    }

    /// Light-theme swatches stay pale: bright enough for dark row text, low enough in saturation
    /// that a stack of them reads as grouping rather than as an alarm.
    #[test]
    fn light_swatches_are_pale_and_muted() {
        let mut seen = std::collections::BTreeSet::new();
        for swatch in SWATCHES_LIGHT {
            let (r, g, b) = swatch;
            assert!(
                luminance(swatch) > 150.0,
                "#{r:02X}{g:02X}{b:02X} is too dark for dark text: {}",
                luminance(swatch)
            );
            assert!(
                chroma(swatch) < 80.0,
                "#{r:02X}{g:02X}{b:02X} is too saturated: chroma {}",
                chroma(swatch)
            );
            assert!(seen.insert(swatch), "duplicate swatch #{r:02X}{g:02X}{b:02X}");
        }
    }

    /// Dark-theme swatches are the deep counterparts: dark enough to sit on a dark window, still
    /// low in saturation, and each one must pair with a light-theme swatch of the same family.
    #[test]
    fn dark_swatches_are_deep_and_muted() {
        let mut seen = std::collections::BTreeSet::new();
        for swatch in SWATCHES_DARK {
            let (r, g, b) = swatch;
            assert!(
                luminance(swatch) < 120.0,
                "#{r:02X}{g:02X}{b:02X} is too light for a dark window: {}",
                luminance(swatch)
            );
            assert!(
                chroma(swatch) < 80.0,
                "#{r:02X}{g:02X}{b:02X} is too saturated: chroma {}",
                chroma(swatch)
            );
            assert!(seen.insert(swatch), "duplicate swatch #{r:02X}{g:02X}{b:02X}");
        }
        assert_eq!(SWATCHES_LIGHT.len(), SWATCHES_DARK.len());
    }

    fn collect_buttons(widget: &gtk4::Widget, out: &mut Vec<gtk4::Button>) {
        if let Some(btn) = widget.downcast_ref::<gtk4::Button>() {
            out.push(btn.clone());
        }
        let mut child = widget.first_child();
        while let Some(node) = child {
            collect_buttons(&node, out);
            child = node.next_sibling();
        }
    }

    /// Opted-in GTK check driven from `ui::gtk_suite`: clicking a swatch fills the wheel.
    #[allow(deprecated)]
    pub(crate) fn check_pastel_swatch_click_fills_the_color_wheel() {
        let chooser = gtk4::ColorChooserWidget::new();
        let strip = pastel_swatch_strip(&chooser, &SWATCHES_LIGHT, Rc::new(|| {}));
        let window = gtk4::Window::new();
        window.set_child(Some(&strip));
        window.present();

        let mut buttons = Vec::new();
        collect_buttons(strip.upcast_ref::<gtk4::Widget>(), &mut buttons);
        let swatches: Vec<&gtk4::Button> = buttons
            .iter()
            .filter(|btn| btn.has_css_class("box-swatch"))
            .collect();
        assert_eq!(swatches.len(), SWATCHES_LIGHT.len(), "one button per swatch");

        let target = SWATCHES_LIGHT[4];
        let index = 4;
        swatches[index].emit_clicked();
        let rgba = chooser.rgba();
        let channel = |value: f32| (value * 255.0).round() as u8;
        assert_eq!(
            (channel(rgba.red()), channel(rgba.green()), channel(rgba.blue())),
            target,
            "clicking swatch {index} puts its color in the wheel"
        );
        window.close();
    }

    /// Opted-in GTK check driven from `ui::gtk_suite`.
    pub(crate) fn check_move_dialog_offers_top_level_and_every_group() {
        let parent = gtk4::Window::new();
        let picked: Rc<RefCell<Option<Option<NodeId>>>> = Rc::new(RefCell::new(None));
        let slot = Rc::clone(&picked);
        let outer = NodeId::new_v4();
        let inner = NodeId::new_v4();
        show_move_node_dialog(
            &parent,
            &[
                ("Outer".to_owned(), outer),
                ("Outer / Inner".to_owned(), inner),
            ],
            move |target| *slot.borrow_mut() = Some(target),
        );

        let dialog = gtk4::Window::list_toplevels()
            .into_iter()
            .filter_map(|widget| widget.downcast::<gtk4::Window>().ok())
            .find(|widget| widget != &parent && widget.title().as_deref() == Some("Move To..."))
            .expect("move dialog window");

        let mut buttons = Vec::new();
        collect_choice_buttons(dialog.upcast_ref::<gtk4::Widget>(), &mut buttons);
        let labels: Vec<&str> = buttons.iter().map(|(_, text)| text.as_str()).collect();
        assert_eq!(labels, ["Top Level", "Outer", "Outer / Inner", "Cancel"]);

        let (inner_button, _) = buttons
            .iter()
            .find(|(_, text)| text == "Outer / Inner")
            .expect("inner group row");
        inner_button.emit_clicked();
        assert_eq!(*picked.borrow(), Some(Some(inner)));
    }
}

#[cfg(test)]
mod delete_tests {
    use super::{DeleteChoice, delete_choice_from_response};

    fn ok(index: i32) -> Result<i32, gtk4::glib::Error> {
        Ok(index)
    }

    /// Response indexes map to different meanings with and without the lift option.
    #[test]
    fn delete_responses_map_to_the_pressed_button() {
        assert_eq!(
            delete_choice_from_response(true, ok(1)),
            DeleteChoice::LiftContents
        );
        assert_eq!(
            delete_choice_from_response(true, ok(2)),
            DeleteChoice::DeleteContents
        );
        assert_eq!(
            delete_choice_from_response(false, ok(1)),
            DeleteChoice::DeleteContents
        );
        assert_eq!(delete_choice_from_response(true, ok(0)), DeleteChoice::Cancel);
        assert_eq!(
            delete_choice_from_response(false, ok(0)),
            DeleteChoice::Cancel
        );
    }

    /// Closing the dialog or an error must cancel, never delete.
    #[test]
    fn dismissing_the_confirmation_deletes_nothing() {
        assert_eq!(
            delete_choice_from_response(true, Err(gtk4::glib::Error::new(
                gtk4::glib::FileError::Failed,
                "dismissed",
            ))),
            DeleteChoice::Cancel
        );
        assert_eq!(
            delete_choice_from_response(false, ok(7)),
            DeleteChoice::Cancel
        );
    }
}
