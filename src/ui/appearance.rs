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

use std::cell::Cell;
use std::path::PathBuf;
use std::sync::OnceLock;

use gtk4::glib;

/// GTK's own dark theme. It is compiled into GTK, so it resolves on every system
/// regardless of which themes are installed on disk.
const DARK_THEME_NAME: &str = "Adwaita-dark";

const GROUP: &str = "appearance";
const KEY_DARK: &str = "dark";
const GROUP_PREFERENCES: &str = "preferences";
const KEY_RESTORE_PROFILES: &str = "restore-open-profiles";
const KEY_OPEN_PROFILES_COUNT: &str = "open-profiles-count";
const KEY_OPEN_PROFILES_PREFIX: &str = "open-profile-";
const KEY_GUIDE_LINES: &str = "show-guide-lines";

thread_local! {
    /// Cached "show guide lines" answer, so the tree painter does not read the file per frame.
    static GUIDE_LINES: Cell<Option<bool>> = const { Cell::new(None) };
}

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
        super::tree_view::repaint_all_trees();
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

/// Whether the tree draws dotted guide lines beside nested rows.
///
/// Absent preference means on: the lines are what make a deep tree readable, and a tree
/// without nested groups has nothing to draw either way.
pub fn stored_guide_lines() -> bool {
    GUIDE_LINES.with(|cached| {
        if let Some(value) = cached.get() {
            return value;
        }
        let value = stored_guide_lines_at(&config_file()).unwrap_or(true);
        cached.set(Some(value));
        value
    })
}

/// Persist the "show guide lines" preference and refresh the cached answer.
pub fn set_guide_lines(show: bool) {
    GUIDE_LINES.with(|cached| cached.set(Some(show)));
    store_boolean_at(&config_file(), GROUP_PREFERENCES, KEY_GUIDE_LINES, show);
}

fn stored_guide_lines_at(path: &Option<PathBuf>) -> Option<bool> {
    stored_boolean_at(path, GROUP_PREFERENCES, KEY_GUIDE_LINES)
}

/// Whether the profiles that were open last time should be reopened at start-up.
///
/// Absent preference means on: restoring is the behaviour a session manager is
/// expected to have, and a fresh install has nothing to restore anyway.
pub fn stored_restore_open_profiles() -> bool {
    stored_restore_open_profiles_at(&config_file()).unwrap_or(true)
}

/// Persist the "reopen profiles" preference.
pub fn set_restore_open_profiles(restore: bool) {
    store_boolean_at(
        &config_file(),
        GROUP_PREFERENCES,
        KEY_RESTORE_PROFILES,
        restore,
    );
}

/// Paths of the profile files that were open when the app last changed them, in order.
///
/// Only paths are remembered: a profile's contents live in its file, and connection state
/// is deliberately not restored. Entries that no longer exist are the caller's problem to
/// filter, because "missing" and "was closed by the user" are indistinguishable here.
pub fn stored_open_profiles() -> Vec<PathBuf> {
    stored_open_profiles_at(&config_file()).unwrap_or_default()
}

/// Persist the set of open profile paths, replacing whatever was stored before.
///
/// The key-file binding has no `set_string_list`, so the paths are written as
/// `open-profile-<index>` keys plus a count. Stale keys past the count are ignored on read.
pub fn set_open_profiles(paths: &[PathBuf]) {
    set_open_profiles_at(&config_file(), paths);
}

fn set_open_profiles_at(path: &Option<PathBuf>, paths: &[PathBuf]) {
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
    let _ = key_file.load_from_file(&path, glib::KeyFileFlags::NONE);
    key_file.set_integer(
        GROUP_PREFERENCES,
        KEY_OPEN_PROFILES_COUNT,
        i32::try_from(paths.len()).unwrap_or(i32::MAX),
    );
    for (index, open) in paths.iter().enumerate() {
        key_file.set_string(
            GROUP_PREFERENCES,
            &format!("{KEY_OPEN_PROFILES_PREFIX}{index}"),
            &open.to_string_lossy(),
        );
    }
    if let Err(error) = key_file.save_to_file(&path) {
        eprintln!("could not save {}: {error}", path.display());
    }
}

fn stored_open_profiles_at(path: &Option<PathBuf>) -> Option<Vec<PathBuf>> {
    let path = path.as_ref()?;
    let key_file = glib::KeyFile::new();
    key_file.load_from_file(path, glib::KeyFileFlags::NONE).ok()?;
    let count = key_file
        .integer(GROUP_PREFERENCES, KEY_OPEN_PROFILES_COUNT)
        .ok()?;
    if count <= 0 {
        return Some(Vec::new());
    }
    // A hand-edited or corrupt file must not make the opener spin over a huge index range.
    let count = count.min(512);
    let mut paths = Vec::new();
    for index in 0..count {
        let key = format!("{KEY_OPEN_PROFILES_PREFIX}{index}");
        if let Ok(value) = key_file.string(GROUP_PREFERENCES, &key) {
            paths.push(PathBuf::from(value.to_string()));
        }
    }
    Some(paths)
}

fn stored_dark_at(path: &Option<PathBuf>) -> Option<bool> {
    stored_boolean_at(path, GROUP, KEY_DARK)
}

fn store_dark_at(path: &Option<PathBuf>, dark: bool) {
    store_boolean_at(path, GROUP, KEY_DARK, dark);
}

fn stored_restore_open_profiles_at(path: &Option<PathBuf>) -> Option<bool> {
    stored_boolean_at(path, GROUP_PREFERENCES, KEY_RESTORE_PROFILES)
}

/// Read one boolean out of the preference file, keeping the other groups intact.
///
/// The file holds more than one preference, so writes load-modify-save instead of
/// rebuilding it; a file that cannot be parsed reads as "no preference" and is
/// replaced on the next write.
fn stored_boolean_at(path: &Option<PathBuf>, group: &str, key: &str) -> Option<bool> {
    let path = path.as_ref()?;
    let key_file = glib::KeyFile::new();
    key_file.load_from_file(path, glib::KeyFileFlags::NONE).ok()?;
    key_file.boolean(group, key).ok()
}

fn store_boolean_at(path: &Option<PathBuf>, group: &str, key: &str, value: bool) {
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
    let _ = key_file.load_from_file(path, glib::KeyFileFlags::NONE);
    key_file.set_boolean(group, key, value);
    if let Err(error) = key_file.save_to_file(path) {
        eprintln!("could not save {}: {error}", path.display());
    }
}

#[cfg(test)]
mod tests {
    use super::{
        GROUP_PREFERENCES, KEY_GUIDE_LINES, set_open_profiles_at, store_boolean_at, store_dark_at,
        stored_dark_at, stored_guide_lines_at, stored_open_profiles_at,
    };
    use std::path::PathBuf;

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
    fn guide_lines_default_to_on_and_remember_being_turned_off() {
        let path = temp_file("guides");
        assert_eq!(stored_guide_lines_at(&path), None, "nothing stored yet");
        store_boolean_at(&path, GROUP_PREFERENCES, KEY_GUIDE_LINES, false);
        assert_eq!(stored_guide_lines_at(&path), Some(false));
        store_boolean_at(&path, GROUP_PREFERENCES, KEY_GUIDE_LINES, true);
        assert_eq!(stored_guide_lines_at(&path), Some(true));
        if let Some(file) = &path {
            let _ = std::fs::remove_dir_all(file.parent().unwrap());
        }
    }

    #[test]
    fn open_profiles_round_trip_in_order_and_replace_the_previous_set() {
        let path = temp_file("profiles");
        assert_eq!(stored_open_profiles_at(&path), None, "nothing stored yet");

        let first = vec![
            PathBuf::from("/work/lab.rdpprof"),
            PathBuf::from("/work/client work.rdpprof"),
        ];
        set_open_profiles_at(&path, &first);
        assert_eq!(stored_open_profiles_at(&path), Some(first));

        let second = vec![PathBuf::from("/work/lab.rdpprof")];
        set_open_profiles_at(&path, &second);
        assert_eq!(
            stored_open_profiles_at(&path),
            Some(second),
            "closing a profile must drop it from the remembered set"
        );

        set_open_profiles_at(&path, &[]);
        assert_eq!(stored_open_profiles_at(&path), Some(Vec::new()));

        if let Some(file) = &path {
            let _ = std::fs::remove_dir_all(file.parent().unwrap());
        }
    }

    /// Writes must not disturb the other preference in the same file.
    #[test]
    fn storing_open_profiles_keeps_the_dark_choice() {
        let path = temp_file("shared-file");
        store_dark_at(&path, true);
        set_open_profiles_at(&path, &[PathBuf::from("/work/lab.rdpprof")]);
        assert_eq!(stored_dark_at(&path), Some(true));
        set_open_profiles_at(&path, &[]);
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