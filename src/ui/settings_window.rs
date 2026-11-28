//! Application-wide preferences window, opened from `Edit > Settings...`.
//!
//! This window is deliberately separate from the per-node settings page: that one edits
//! the selected Server, Group or Profile, while this one edits the application itself and
//! works with no profile loaded. Preferences apply as they are changed, so there is
//! nothing to confirm and the window simply closes.
//!
//! The dark-theme row must not set the theme itself. It drives the same window action the
//! View menu drives, so both controls read one state and cannot disagree after a restart.

use std::cell::RefCell;

use gtk4::glib;
use gtk4::prelude::*;

use crate::ui::appearance;

thread_local! {
    /// The one open preferences window, so asking twice raises instead of stacking.
    static SETTINGS_WINDOW: RefCell<Option<glib::WeakRef<gtk4::Window>>> =
        const { RefCell::new(None) };
}

/// Open the app-wide settings window, or raise the one that is already open.
pub fn show_app_settings_window(window: &gtk4::ApplicationWindow) {
    if let Some(existing) = SETTINGS_WINDOW.with(|slot| slot.borrow().as_ref().and_then(glib::WeakRef::upgrade)) {
        existing.present();
        return;
    }

    let settings_window = gtk4::Window::builder()
        .transient_for(window)
        .destroy_with_parent(true)
        .title("Settings")
        .default_width(420)
        .build();

    let page = gtk4::Box::new(gtk4::Orientation::Vertical, 12);
    page.set_margin_top(24);
    page.set_margin_bottom(24);
    page.set_margin_start(24);
    page.set_margin_end(24);

    let appearance_heading = gtk4::Label::new(Some("Appearance"));
    appearance_heading.set_xalign(0.0);
    appearance_heading.add_css_class("heading");
    page.append(&appearance_heading);

    let list = gtk4::ListBox::new();
    list.set_selection_mode(gtk4::SelectionMode::None);
    list.add_css_class("boxed-list");

    // The theme switch mirrors `win.toggle-dark`: same action, same state, so the View
    // menu checkmark and this switch can never drift apart.
    let theme_toggle = dark_theme_switch(window);
    list.append(&preference_row("Dark Theme", &theme_toggle));

    let restore_toggle = gtk4::Switch::builder()
        .active(appearance::stored_restore_open_profiles())
        .valign(gtk4::Align::Center)
        .build();
    restore_toggle.connect_state_set(|_, active| {
        appearance::set_restore_open_profiles(active);
        glib::Propagation::Proceed
    });
    list.append(&preference_row("Reopen Profiles at Startup", &restore_toggle));

    let guides_toggle = gtk4::Switch::builder()
        .active(appearance::stored_guide_lines())
        .valign(gtk4::Align::Center)
        .build();
    guides_toggle.connect_state_set(|_, active| {
        appearance::set_guide_lines(active);
        crate::ui::tree_view::repaint_all_trees();
        glib::Propagation::Proceed
    });
    list.append(&preference_row("Tree Guide Lines", &guides_toggle));

    page.append(&list);

    let close_row = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);
    close_row.set_halign(gtk4::Align::End);
    let close_button = gtk4::Button::with_label("Close");
    close_button.connect_clicked({
        // A weak reference: the button lives inside the window, so holding a strong one
        // here would keep the window alive after Close and make it impossible to reopen.
        let closing = settings_window.downgrade();
        move |_| {
            if let Some(window) = closing.upgrade() {
                window.close();
            }
        }
    });
    close_row.append(&close_button);
    page.append(&close_row);

    settings_window.set_child(Some(&page));

    // Forget the window as soon as it starts closing, so the next request builds a fresh
    // one instead of presenting a closed shell.
    settings_window.connect_close_request(|_| {
        SETTINGS_WINDOW.with(|slot| *slot.borrow_mut() = None);
        glib::Propagation::Proceed
    });
    SETTINGS_WINDOW.with(|slot| *slot.borrow_mut() = Some(settings_window.downgrade()));
    settings_window.present();
}

/// Build the switch that drives `win.toggle-dark`, wiring both directions.
fn dark_theme_switch(window: &gtk4::ApplicationWindow) -> gtk4::Switch {
    let switch = gtk4::Switch::builder().valign(gtk4::Align::Center).build();
    let Some(action) = window.lookup_action("toggle-dark")
        .and_downcast::<gtk4::gio::SimpleAction>()
    else {
        // Without the action there is nothing to stay in sync with, so do not pretend.
        switch.set_sensitive(false);
        return switch;
    };

    switch.set_active(dark_state(&action));
    switch.connect_state_set({
        let action = action.clone();
        move |_, active| {
            if dark_state(&action) != active {
                action.activate(None);
            }
            glib::Propagation::Proceed
        }
    });
    action.connect_state_notify({
        let switch = switch.downgrade();
        move |action| {
            let Some(switch) = switch.upgrade() else {
                return;
            };
            let active = dark_state(action);
            if switch.is_active() != active {
                switch.set_active(active);
            }
        }
    });
    switch
}

fn dark_state(action: &gtk4::gio::SimpleAction) -> bool {
    action
        .state()
        .and_then(|state| state.get::<bool>())
        .unwrap_or(false)
}

/// A title plus a control, laid out like the rows of the node settings page.
fn preference_row(title: &str, control: &impl IsA<gtk4::Widget>) -> gtk4::ListBoxRow {
    let row = gtk4::Box::new(gtk4::Orientation::Horizontal, 12);
    row.set_margin_top(10);
    row.set_margin_bottom(10);
    row.set_margin_start(12);
    row.set_margin_end(12);
    let label = gtk4::Label::new(Some(title));
    label.set_xalign(0.0);
    label.set_hexpand(true);
    row.append(&label);
    row.append(control);

    let list_row = gtk4::ListBoxRow::new();
    list_row.set_child(Some(&row));
    list_row.set_activatable(false);
    list_row
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::ui::gtk_suite_support::{find_switch, find_window_titled};

    /// Opted-in GTK check driven from `ui::gtk_suite`.
    ///
    /// The settings switch and the View menu item must read one state, so this drives
    /// the action and then the switch, and asserts both directions.
    pub(crate) fn check_settings_switch_and_view_action_stay_in_step() {
        let app = gtk4::Application::builder()
            .application_id(format!("test.rdpbandit.settings.run{}", uuid::Uuid::new_v4().simple()))
            .flags(gtk4::gio::ApplicationFlags::NON_UNIQUE)
            .build();
        let window = gtk4::ApplicationWindow::builder()
            .application(&app)
            .title("RDP Bandit")
            .build();

        let action = gtk4::gio::SimpleAction::new_stateful(
            "toggle-dark",
            None,
            &false.to_variant(),
        );
        action.connect_activate(|action, _| {
            let dark = !action
                .state()
                .and_then(|state| state.get::<bool>())
                .unwrap_or(false);
            action.set_state(&dark.to_variant());
        });
        window.add_action(&action);

        window.present();
        show_app_settings_window(&window);
        while glib::MainContext::default().iteration(false) {}

        let settings = find_window_titled("Settings").expect("settings window");
        let switch = find_switch(settings.upcast_ref::<gtk4::Widget>()).expect("theme switch");
        assert!(!switch.is_active(), "switch mirrors the initial action state");

        action.activate(None);
        while glib::MainContext::default().iteration(false) {}
        assert!(switch.is_active(), "action change reaches the switch");

        switch.set_active(false);
        assert_eq!(
            action.state().and_then(|state| state.get::<bool>()),
            Some(false),
            "switch change reaches the action"
        );

        // Asking twice raises the open window instead of stacking another one.
        show_app_settings_window(&window);
        while glib::MainContext::default().iteration(false) {}
        let settings_count = gtk4::Window::list_toplevels()
            .into_iter()
            .filter_map(|widget| widget.downcast::<gtk4::Window>().ok())
            .filter(|window| window.title().as_deref() == Some("Settings"))
            .count();
        assert_eq!(settings_count, 1);

        // Closing it must not poison the entry point: the next request has to build a fresh
        // window instead of presenting the closed one.
        settings.close();
        while glib::MainContext::default().iteration(false) {}
        show_app_settings_window(&window);
        while glib::MainContext::default().iteration(false) {}
        let reopened = find_window_titled("Settings").expect("Settings reopens after closing");
        assert!(reopened.is_visible(), "the reopened window is on screen");
        reopened.close();
        window.close();
    }
}
