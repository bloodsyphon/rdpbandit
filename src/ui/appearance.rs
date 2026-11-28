//! Persisted, app-local appearance choice.
//!
//! GTK's theme name only lives for as long as the process, so the user's dark-mode
//! choice is written to `~/.config/rdpbandit/ui.conf` and re-applied during
//! `GtkApplication` startup, before the first window is realised. Keeping the record
//! here — rather than in `settings.ini` or GSettings — is what makes the choice
//! app-local: no other GTK application is affected, and nothing global is written.
//!
//! Which theme is involved, and why, is documented on [`set_dark`]: GTK 4.24.1 will
//! only resolve a built-in dark theme at runtime, so `Adwaita-dark` is used as the
//! dark side of the toggle and the session's own theme is restored for the light side.

use std::path::PathBuf;
use std::sync::OnceLock;

use gtk4::glib;

/// GTK's own dark theme. It is compiled into GTK, so it resolves on every system
/// regardless of which themes are installed on disk.
const DARK_THEME_NAME: &str = "Adwaita-dark";

const GROUP: &str = "appearance";
const KEY_DARK: &str = "dark";

/// Theme the session started with, remembered before a restore can override it.
static SESSION_THEME: OnceLock<Option<String>> = OnceLock::new();

fn config_file() -> Option<PathBuf> {
    dirs::config_dir().map(|base| base.join("rdpbandit").join("ui.conf"))
}

/// The theme the application started with, which the light side of the toggle restores.
pub fn session_theme() -> Option<String> {
    SESSION_THEME.get().cloned().flatten()
}

/// Whether the user last chose dark mode. Absent preference means "follow the desktop".
pub fn stored_dark() -> bool {
    stored_dark_at(&config_file()).unwrap_or(false)
}

/// Switch this process between the user's desktop theme and GTK's dark theme, and
/// remember the choice.
///
/// Measured on GTK 4.24.1 with the Breeze family installed, by rendering a window and
/// comparing pixels: `gtk-interface-color-scheme` is ignored, `gtk-application-prefer-dark-theme`
/// on its own changes nothing, and assigning a disk theme's dark sibling (`Breeze-Dark`,
/// with or without the prefer-dark flag) never re-parses anything. Only assigning
/// `gtk-theme-name` to a theme GTK can resolve produces an immediate visible change.
/// `Adwaita-dark` is the one dark name that is always resolvable, so the toggle swaps
/// between it and whatever theme the session started with. Nothing is written to
/// `settings.ini`, so other GTK applications are unaffected.
pub fn set_dark(dark: bool) {
    store_dark_at(&config_file(), dark);
    if let Some(settings) = gtk4::Settings::default() {
        let session_theme = session_theme();
        settings.set_gtk_theme_name(if dark {
            Some(DARK_THEME_NAME)
        } else {
            session_theme.as_deref()
        });
    }
}

/// Capture the session theme and re-apply a stored dark preference.
///
/// Must run during `GtkApplication` startup so the first frame is already correct and
/// so `session_theme` records the desktop's own theme rather than an override.
pub fn restore_at_startup() {
    let Some(settings) = gtk4::Settings::default() else {
        return;
    };
    let theme = settings.gtk_theme_name().map(|name| name.to_string());
    let _ = SESSION_THEME.set(theme);
    if stored_dark() {
        settings.set_gtk_theme_name(Some(DARK_THEME_NAME));
    }
}

fn stored_dark_at(path: &Option<PathBuf>) -> Option<bool> {
    let path = path.as_ref()?;
    let key_file = glib::KeyFile::new();
    key_file.load_from_file(path, glib::KeyFileFlags::NONE).ok()?;
    key_file.boolean(GROUP, KEY_DARK).ok()
}

fn store_dark_at(path: &Option<PathBuf>, dark: bool) {
    let Some(path) = path else {
        return;
    };
    if let Some(parent) = path.parent()
        && let Err(error) = std::fs::create_dir_all(parent)
    {
        eprintln!("could not create {}: {error}", parent.display());
        return;
    }
    let key_file = glib::KeyFile::new();
    key_file.set_boolean(GROUP, KEY_DARK, dark);
    if let Err(error) = key_file.save_to_file(path) {
        eprintln!("could not save {}: {error}", path.display());
    }
}

#[cfg(test)]
mod tests {
    use super::{store_dark_at, stored_dark_at};

    fn temp_file(name: &str) -> Option<std::path::PathBuf> {
        let dir = std::env::temp_dir().join(format!("rdpbandit-appearance-{name}"));
        let _ = std::fs::remove_dir_all(&dir);
        Some(dir.join("ui.conf"))
    }

    #[test]
    fn dark_choice_round_trips_and_follows_the_last_write() {
        let path = temp_file("round-trip");
        assert_eq!(stored_dark_at(&path), None, "nothing stored yet");
        store_dark_at(&path, true);
        assert_eq!(stored_dark_at(&path), Some(true));
        store_dark_at(&path, false);
        assert_eq!(stored_dark_at(&path), Some(false));
        store_dark_at(&path, true);
        assert_eq!(stored_dark_at(&path), Some(true));
        if let Some(file) = &path {
            let _ = std::fs::remove_dir_all(file.parent().unwrap());
        }
    }

    #[test]
    fn unreadable_preference_falls_back_to_following_the_desktop() {
        let path = temp_file("garbage");
        if let Some(file) = &path {
            std::fs::create_dir_all(file.parent().unwrap()).unwrap();
            std::fs::write(file, "this is not a key file\n[[[").unwrap();
        }
        assert_eq!(stored_dark_at(&path), None);
        if let Some(file) = &path {
            let _ = std::fs::remove_dir_all(file.parent().unwrap());
        }
    }
}