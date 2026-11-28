<p align="center">
  <img src="assets/desert-express.png" alt="RDP Bandit" width="271">
</p>

<h1 align="center">RDP Bandit</h1>

<p align="center">
  A native RDP session manager for Linux, built in Rust with
  <a href="https://github.com/Devolutions/IronRDP">IronRDP</a> and GTK4.
</p>

<p align="center">
  <img alt="100% vibe coded" src="https://img.shields.io/badge/100%25_vibe_coded-00cfff?style=flat-square&amp;labelColor=01172f">
  <img alt="license: MIT OR Apache-2.0" src="https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue?style=flat-square">
</p>

> [!WARNING]
> **This entire project is vibe coded.** Every line of Rust, every test, and every doc file here was written by AI coding agents — GPT-6.2 Sol, Gemini 4 Neon, and DeepSeek v4.1 Flash.

Organize servers into groups, keep several RDP sessions open at once, and switch between them without reconnecting.

![RDP Bandit main window](assets/screenshot.png)

## Features

- **Hierarchical server tree** — profiles, nested groups, and servers in a collapsible tree, with multiple profiles open side by side.
- **Persistent multi-session switching** — switching servers in the tree does not tear down existing sessions.
- **Settings inheritance** — every setting can be set at profile, group, or server level, with a per-tab "inherit from parent" toggle.
- **Display handling** — match-the-pane sizing with dynamic resize, standard resolution presets, or an arbitrary custom resolution.
- **Experience presets** — LAN / Broadband / Low-speed presets over colour depth, performance flags, and RemoteFX / EGFX codec preference.
- **Portable profiles** — a single self-contained `.rdpprof` file holds the tree, settings, credentials, and certificate trust decisions. No OS keyring, so profiles move between machines freely.
- **Envelope encryption** — a random 256-bit credential key encrypts each password individually with AES-256-GCM; a master password (Argon2id) wraps that key. Optional local key file or in-memory session cache to avoid repeated prompts. Unprotected mode still encrypts passwords, and the UI says plainly that it is obfuscation rather than protection.
- **Certificate trust prompts** — self-signed and untrusted server certificates are inspected before credentials are sent, with trust-for-this-session, trust-forever, or reject.
- **Redirection** — audio, clipboard, drives, printers, and ports, as supported by IronRDP. Smart cards and port redirection are not supported.

## How this was built

This is an AI-generated codebase, deliberately and without apology. The
architecture, the RDP channel handling, the profile encryption, and the GTK
layer were all produced by coding agents under human direction — the human's job
was to decide what to build, run it, and describe what was wrong.

## Requirements

- Linux with GTK 4.14 or newer
- Rust 1.85+ (edition 2024)
- System build dependencies for GTK4 (`libgtk-4-dev` on Debian/Ubuntu, `gtk4-devel` on Fedora)

## Build and run

```sh
cargo build --release
./target/release/rdpbandit
```

To install the desktop entry and icon for the current user, see [docs/branding-install.md](docs/branding-install.md).

To build a `.deb`, see [the packaging instructions](packaging/README.md).

## Profile format

Profiles are JSON documents with a `format_version` header. The format is versioned old-to-new: newer releases open supported older profiles, and a file is only rewritten on an explicit Save. See [docs/profile-format.md](docs/profile-format.md) for the read pipeline, migration rules, and how to evolve the schema.

## Status

Early development. The core connection, session, settings, and profile paths work; expect rough edges in the UI.

## License

Dual-licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in this project by you, as defined in the Apache-2.0 license, shall be dual-licensed as above, without any additional terms or conditions.