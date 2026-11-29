# RDP Bandit desktop icon installation

`RDP Bandit Logo.png` is the original square artwork. The desktop launcher uses the 256 px icon under `data/icons/hicolor/256x256/apps/`. The About dialog embeds `assets/desert-express.png` and does not depend on the working directory.

From the repository root, build the existing `rdpbandit` executable, then install per-user integration (no root privileges required):

```sh
cargo build --release
install -Dm644 data/icons/hicolor/256x256/apps/com.rdpbandit.Manager.png "$HOME/.local/share/icons/hicolor/256x256/apps/com.rdpbandit.Manager.png"
install -Dm644 data/com.rdpbandit.Manager.desktop "$HOME/.local/share/applications/com.rdpbandit.Manager.desktop"
install -Dm755 target/release/rdpbandit "$HOME/.local/bin/rdpbandit"
```

Ensure `$HOME/.local/bin` is on `PATH`. The desktop entry preserves the compatible GTK ID/window class `com.rdpbandit.Manager`, executable `rdpbandit`, and matching icon name. Desktop environments may cache launcher metadata; refreshing the desktop/icon cache or logging out and back in may be necessary. These instructions describe installation only and have not been run by the project change.
