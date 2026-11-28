# RDP Bandit desktop icon installation

The canonical artwork is `RDP Bandit Logo.png`; its transparent 1254 x 1254 square source is preserved. The PNG in `data/icons/hicolor/256x256/apps/` is a 256 px aspect-preserving install variant. `src/branding.rs` embeds the original bytes for UI use, so About artwork does not depend on the working directory.

From the repository root, build the existing `rdpbandit` executable, then install per-user integration (no root privileges required):

```sh
cargo build --release
install -Dm644 data/icons/hicolor/256x256/apps/com.rdpbandit.Manager.png "$HOME/.local/share/icons/hicolor/256x256/apps/com.rdpbandit.Manager.png"
install -Dm644 data/com.rdpbandit.Manager.desktop "$HOME/.local/share/applications/com.rdpbandit.Manager.desktop"
install -Dm755 target/release/rdpbandit "$HOME/.local/bin/rdpbandit"
```

Ensure `$HOME/.local/bin` is on `PATH`. The desktop entry preserves the compatible GTK ID/window class `com.rdpbandit.Manager`, executable `rdpbandit`, and matching icon name. Desktop environments may cache launcher metadata; refreshing the desktop/icon cache or logging out and back in may be necessary. These instructions describe installation only and have not been run by the project change.

Follow-on UI wiring: register `mod branding;`, use `branding::APP_NAME` and `branding::SLOGAN` for display text, `branding::GTK_APPLICATION_ID` for the GTK application ID, and `branding::ICON_NAME` as the desktop/window icon name. `branding::logo_texture()` returns the supplied image as a GTK4 `gdk::Texture`; use it for About presentation. Do not change `Cargo.toml`, the package/binary name, or the stable application ID.
