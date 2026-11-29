# Portable Profile Format & Schema Evolution

RDP Bandit stores profiles as self-contained JSON `.rdpprof` files with a `format_version` header (`MIN_SUPPORTED_FORMAT_VERSION..=CURRENT_FORMAT_VERSION` in `src/crypto/file_format.rs`, currently `1`).

Compatibility is **old-to-new**: newer releases open supported older profiles, fill defaults for settings that did not exist in the older format, and rewrite the file into the current format only on an explicit Save (or Save As to a new path). Opening a file never modifies its bytes on disk.

## Read & Migration Pipeline

1. **Version & envelope validation (`read_disk_file`)**: Parses the outer JSON, checks `format_version` before interpreting the payload, and enforces that `ProtectionMode` matches the payload kind (`plain` for `Unprotected`, `encrypted` with `kdf` + `wrapped_cek` for protected modes). Unknown newer versions fail with a clear version error.
2. **Unlock & authentication (`try_open_profile*` / `open_profile_with_password*`)**: Unwraps/loads the CEK and decrypts AEAD payloads. Crypto/auth failures, missing required identity fields, or malformed credential blobs fail loudly rather than defaulting to empty values.
3. **Unified payload migration (`decode_and_migrate_payload`)**: Both `plain` and `encrypted` payloads pass through `migrate_payload_json(format_version, raw_payload)` -> `serde_json::from_value::<ProfilePayload>` -> `ProfilePayload::canonicalize()`.

## How to Evolve the Format

### Adding an additive setting (no version bump required)

1. Add the field to the appropriate model struct in `src/model/settings.rs` or `src/model/profile.rs`.
2. Give it a compatible serde default (`#[serde(default)]` on the struct or field, matching `Default::default()`). Never put defaults on required identity (`profile_id`, `GroupNode.id`, `ServerNode.id`, `ServerIdentity.host`) or security material (`EncryptedBlob`, `KdfHeader`, `TrustedCert`).
3. If the field replaces or refines an older field (like `DisplayData::resize_behavior` replacing `dynamic_resize`), keep the old field readable and normalize it in `canonicalize()` so Save writes the canonical form.
4. Update the synthetic v1 compatibility tests in `src/crypto/file_format.rs` to assert the new field receives its documented default when absent in the frozen v1 fixture and survives Save/reopen.

### Resize behavior compatibility

Newly created Match Pane Size configurations store `resize_behavior: "DynamicResize"`, which asks the server to resize the existing session over RDP Display Control. The legacy `dynamic_resize` boolean remains readable as the wire flag for the separate explicit reconnect behavior:

| Saved data | Resolved behavior |
| --- | --- |
| `resize_behavior: "DynamicResize"` | In-place resize; scale locally if the server cannot resize |
| `resize_behavior: "MaintainAspectRatio"` | Keep the saved resolution and scale locally |
| `resize_behavior: "AutoReconnectNewAspectRatio"` | Explicit legacy reconnect at the new pane size |
| only `dynamic_resize: true` | `AutoReconnectNewAspectRatio` |
| only `dynamic_resize: false` | `MaintainAspectRatio` |
| neither resize field | `DynamicResize` for Match Pane Size |

`canonicalize()` writes `dynamic_resize: true` only for the explicit reconnect behavior. The new in-place mode writes `dynamic_resize: false`, so an older build that only understands the legacy flag falls back to local scaling rather than reconnecting. Explicit saved aspect-ratio preservation, fixed presets, and custom dimensions are never reinterpreted as Match Pane Size.

### Making a breaking structural change (version bump required)

1. Bump `CURRENT_FORMAT_VERSION` in `src/crypto/file_format.rs` while keeping `MIN_SUPPORTED_FORMAT_VERSION` at the oldest supported version.
2. Add a deterministic step function (e.g., `migrate_v1_to_v2`) inside `migrate_payload_json` so upgrades chain sequentially (`v1 -> v2 -> ... -> current`).
3. Keep the existing frozen v1 synthetic fixtures unchanged and add a new frozen fixture for the previous version, testing both `plain` and `encrypted` paths, read-only open, explicit Save/Save As, and reopen.
