//! Shared RDP Bandit identity and embedded artwork for GTK UI wiring.
//!
//! Follow-on UI code should register this module (`mod branding;`) and use
//! `APP_NAME`, `SLOGAN`, and `banner_texture()` rather than duplicating strings
//! or resolving artwork relative to the process working directory.

use gtk4::gdk;

pub const APP_NAME: &str = "RDP Bandit";
pub const SLOGAN: &str = "Wanted in six sessions";
pub const GTK_APPLICATION_ID: &str = "com.rdpbandit.Manager";
pub const EXECUTABLE_NAME: &str = "rdpbandit";
pub const ICON_NAME: &str = "com.rdpbandit.Manager";

/// Decode the branded banner artwork embedded into the executable.
///
/// The banner is the About window's picture. The embedded bytes keep it
/// available when launched outside the checkout; the desktop launcher
/// separately references the installed icon.
pub fn banner_texture() -> Result<gdk::Texture, gtk4::glib::Error> {
    let bytes = gtk4::glib::Bytes::from_static(include_bytes!("../assets/desert-express.png"));
    gdk::Texture::from_bytes(&bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn branding_identity_is_compatible_and_exact() {
        assert_eq!(APP_NAME, "RDP Bandit");
        assert_eq!(SLOGAN, "Wanted in six sessions");
        assert_eq!(GTK_APPLICATION_ID, "com.rdpbandit.Manager");
        assert_eq!(EXECUTABLE_NAME, "rdpbandit");
        assert_eq!(ICON_NAME, GTK_APPLICATION_ID);
        assert!(include_bytes!("../assets/desert-express.png").starts_with(b"\x89PNG\r\n\x1a\n"));
        assert!(banner_texture().is_ok(), "embedded banner must decode");
    }
}
