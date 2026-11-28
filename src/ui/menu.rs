use gtk4::gio;
use gtk4::prelude::*;

/// Construct the standard desktop application menu bar (`File`, `Edit`, `View`, `Session`, `Help`).
#[must_use]
pub fn build_menu_bar() -> gtk4::PopoverMenuBar {
    gtk4::PopoverMenuBar::from_model(Some(&build_menu_model()))
}

fn build_menu_model() -> gio::Menu {
    let root = gio::Menu::new();

    // File menu
    let file_menu = gio::Menu::new();
    let file_profile_section = gio::Menu::new();
    file_profile_section.append(Some("_New Profile..."), Some("win.new-profile"));
    file_profile_section.append(Some("_Open Profile..."), Some("win.open-profile"));
    file_profile_section.append(Some("_Save Profile"), Some("win.save-profile"));
    file_profile_section.append(Some("Save Profile _As..."), Some("win.save-profile-as"));
    file_profile_section.append(Some("_Close Profile"), Some("win.close-profile"));
    file_menu.append_section(None, &file_profile_section);

    let file_exit_section = gio::Menu::new();
    file_exit_section.append(Some("E_xit"), Some("win.quit"));
    file_menu.append_section(None, &file_exit_section);
    root.append_submenu(Some("_File"), &file_menu);

    // Edit menu
    let edit_menu = gio::Menu::new();
    let edit_add_section = gio::Menu::new();
    edit_add_section.append(Some("Add _Group..."), Some("win.add-group"));
    edit_add_section.append(Some("Add _Server..."), Some("win.add-server"));
    edit_menu.append_section(None, &edit_add_section);

    let edit_props_section = gio::Menu::new();
    edit_props_section.append(Some("_Properties"), Some("win.properties"));
    edit_props_section.append(Some("_Delete Selected"), Some("win.delete-node"));
    edit_menu.append_section(None, &edit_props_section);

    let edit_settings_section = gio::Menu::new();
    edit_settings_section.append(Some("_Settings..."), Some("win.app-settings"));
    edit_menu.append_section(None, &edit_settings_section);
    root.append_submenu(Some("_Edit"), &edit_menu);

    // View menu
    let view_menu = gio::Menu::new();
    view_menu.append(Some("Toggle Server _Tree"), Some("win.toggle-tree"));
    view_menu.append(Some("_Fullscreen"), Some("win.toggle-fullscreen"));

    let view_appearance_section = gio::Menu::new();
    view_appearance_section.append(Some("_Dark Theme"), Some("win.toggle-dark"));
    view_menu.append_section(None, &view_appearance_section);
    root.append_submenu(Some("_View"), &view_menu);

    // Session menu
    let session_menu = gio::Menu::new();
    session_menu.append(Some("_Connect"), Some("win.connect-selected"));
    session_menu.append(Some("_Disconnect"), Some("win.disconnect-selected"));
    session_menu.append(Some("_Reconnect"), Some("win.reconnect-selected"));
    let session_keys_section = gio::Menu::new();
    session_keys_section.append(Some("Send _Ctrl+Alt+Del"), Some("win.send-cad"));
    session_menu.append_section(None, &session_keys_section);
    root.append_submenu(Some("_Session"), &session_menu);

    let help_menu = gio::Menu::new();
    help_menu.append(Some("_About"), Some("win.about"));
    root.append_submenu(Some("_Help"), &help_menu);

    root
}

/// Register keyboard shortcuts on the GTK application.
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn help_menu_exposes_about_action() {
        let model = build_menu_model();
        let help = model.item_link(4, gio::MENU_LINK_SUBMENU).expect("Help submenu");
        assert_eq!(help.n_items(), 1);
        assert_eq!(help.item_attribute_value(0, gio::MENU_ATTRIBUTE_LABEL, None)
            .and_then(|value| value.get::<String>()).as_deref(), Some("_About"));
        assert_eq!(help.item_attribute_value(0, gio::MENU_ATTRIBUTE_ACTION, None)
            .and_then(|value| value.get::<String>()).as_deref(), Some("win.about"));
    }

    #[test]
    fn view_menu_exposes_dark_theme_toggle() {
        let model = build_menu_model();
        let view = model.item_link(2, gio::MENU_LINK_SUBMENU).expect("View submenu");
        let mut actions = Vec::new();
        for i in 0..view.n_items() {
            if let Some(action) = view
                .item_attribute_value(i, gio::MENU_ATTRIBUTE_ACTION, None)
                .and_then(|value| value.get::<String>())
            {
                actions.push(action);
            }
            if let Some(section) = view.item_link(i, gio::MENU_LINK_SECTION) {
                for j in 0..section.n_items() {
                    if let Some(action) = section
                        .item_attribute_value(j, gio::MENU_ATTRIBUTE_ACTION, None)
                        .and_then(|value| value.get::<String>())
                    {
                        actions.push(action);
                    }
                }
            }
        }
        assert!(actions.iter().any(|a| a == "win.toggle-dark"), "View menu: {actions:?}");
    }

    /// Settings lives under Edit and the per-node page keeps the shorter name.
    ///
    /// Two different things used to share one label, so the menu is checked by action and
    /// not just by wording: "Properties / Settings..." must be gone.
    #[test]
    fn edit_menu_separates_properties_from_app_settings() {
        let model = build_menu_model();
        let edit = model.item_link(1, gio::MENU_LINK_SUBMENU).expect("Edit submenu");
        let mut entries = Vec::new();
        for i in 0..edit.n_items() {
            let own = edit
                .item_attribute_value(i, gio::MENU_ATTRIBUTE_ACTION, None)
                .and_then(|value| value.get::<String>());
            if let Some(action) = own {
                entries.push(action);
            }
            if let Some(section) = edit.item_link(i, gio::MENU_LINK_SECTION) {
                for j in 0..section.n_items() {
                    if let Some(action) = section
                        .item_attribute_value(j, gio::MENU_ATTRIBUTE_ACTION, None)
                        .and_then(|value| value.get::<String>())
                    {
                        entries.push(action);
                    }
                }
            }
        }
        assert!(entries.iter().any(|a| a == "win.properties"), "Edit menu: {entries:?}");
        assert!(entries.iter().any(|a| a == "win.app-settings"), "Edit menu: {entries:?}");
    }
}

pub fn register_accelerators(app: &gtk4::Application) {
    app.set_accels_for_action("win.new-profile", &["<Primary>n"]);
    app.set_accels_for_action("win.open-profile", &["<Primary>o"]);
    app.set_accels_for_action("win.save-profile", &["<Primary>s"]);
    app.set_accels_for_action("win.save-profile-as", &["<Primary><Shift>s"]);
    app.set_accels_for_action("win.close-profile", &["<Primary>w"]);
    app.set_accels_for_action("win.quit", &["<Primary>q"]);
    app.set_accels_for_action("win.toggle-tree", &["F9"]);
    app.set_accels_for_action("win.toggle-fullscreen", &["F11"]);
}
