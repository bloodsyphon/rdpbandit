use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::model::{EncryptedBlob, ProfilePayload};

use super::envelope::{
    Argon2Params, Cek, KdfHeader, decrypt_bytes, derive_kek, encrypt_bytes, unwrap_cek, wrap_cek,
};
use super::local_key;

/// Lowest on-disk `.rdpprof` format version this build can open and upgrade.
pub const MIN_SUPPORTED_FORMAT_VERSION: u32 = 1;
/// Current on-disk `.rdpprof` format version written on Save.
pub const CURRENT_FORMAT_VERSION: u32 = 1;

/// Supported protection modes for self-contained portable profile files.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum ProtectionMode {
    /// Encrypted with master password; always prompt when opening.
    #[default]
    PromptOnOpen,
    /// Encrypted with master password; store a 0600 local key file on this machine
    /// so repeated opens don't prompt (moving file to another PC still prompts!).
    RememberLocalKey,
    /// Encrypted with master password; prompt once per app launch and keep CEK in RAM.
    SessionCache,
    /// Outer file is unencrypted, but embedded passwords remain encrypted under an
    /// embedded CEK to avoid casual plaintext exposure.
    Unprotected,
}

impl ProtectionMode {
    #[must_use]
    pub const fn requires_password(self) -> bool {
        !matches!(self, Self::Unprotected)
    }

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::PromptOnOpen => "Password-protected (prompt every open)",
            Self::RememberLocalKey => "Password-protected (remember on this computer)",
            Self::SessionCache => "Password-protected (cache in memory while app is open)",
            Self::Unprotected => "Unprotected (no file password; obfuscated passwords only)",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", content = "data")]
enum DiskPayload {
    #[serde(rename = "encrypted")]
    Encrypted(EncryptedBlob),
    #[serde(rename = "plain")]
    Plain(ProfilePayload),
}

/// Wire representation used when reading so `format_version` and protection
/// metadata are validated before migrating and deserializing the payload.
#[derive(Debug, Deserialize)]
#[serde(tag = "kind", content = "data")]
enum RawDiskPayload {
    #[serde(rename = "encrypted")]
    Encrypted(EncryptedBlob),
    #[serde(rename = "plain")]
    Plain(serde_json::Value),
}

#[derive(Debug, Deserialize)]
struct RawProfileDiskFile {
    format_version: u32,
    profile_id: Uuid,
    protection: ProtectionMode,
    kdf: Option<KdfHeader>,
    wrapped_cek: Option<EncryptedBlob>,
    unprotected_cek_b64: Option<String>,
    payload: RawDiskPayload,
}

/// On-disk JSON representation of a portable `.rdpprof` profile file.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProfileDiskFile {
    pub format_version: u32,
    pub profile_id: Uuid,
    pub protection: ProtectionMode,
    pub kdf: Option<KdfHeader>,
    pub wrapped_cek: Option<EncryptedBlob>,
    pub unprotected_cek_b64: Option<String>,
    payload: DiskPayload,
}

/// In-memory representation of an opened profile along with its unlocked CEK.
#[derive(Debug, Clone)]
pub struct OpenProfile {
    pub profile_id: Uuid,
    pub path: Option<PathBuf>,
    pub protection: ProtectionMode,
    pub kdf: Option<KdfHeader>,
    pub wrapped_cek: Option<EncryptedBlob>,
    pub cek: Cek,
    pub payload: ProfilePayload,
    pub dirty: bool,
}

/// Result of attempting to open a profile file without a password first.
pub enum OpenOutcome {
    Opened(OpenProfile),
    NeedsPassword { protection: ProtectionMode },
}

impl OpenProfile {
    /// Create a brand-new profile with the chosen protection mode and optional master password.
    pub fn create_new(
        name: impl Into<String>,
        protection: ProtectionMode,
        master_password: Option<&str>,
    ) -> Result<Self> {
        let profile_id = Uuid::new_v4();
        let cek = Cek::generate();
        let mut profile = Self {
            profile_id,
            path: None,
            protection,
            kdf: None,
            wrapped_cek: None,
            cek,
            payload: ProfilePayload::new(name),
            dirty: true,
        };
        profile.apply_protection(protection, master_password, None)?;
        Ok(profile)
    }

    /// Update the protection mode (and optional master password) for this profile.
    pub fn set_protection(
        &mut self,
        protection: ProtectionMode,
        master_password: Option<&str>,
    ) -> Result<()> {
        let keys_dir = local_key::default_keys_dir()?;
        self.apply_protection(protection, master_password, Some(&keys_dir))
    }

    /// Internal protection configuration accepting an optional local-keys directory override.
    pub fn apply_protection(
        &mut self,
        protection: ProtectionMode,
        master_password: Option<&str>,
        keys_dir: Option<&Path>,
    ) -> Result<()> {
        self.protection = protection;
        match protection {
            ProtectionMode::Unprotected => {
                self.kdf = None;
                self.wrapped_cek = None;
                if let Some(dir) = keys_dir {
                    let _ = local_key::delete_local_key_in(dir, self.profile_id);
                }
            }
            ProtectionMode::PromptOnOpen
            | ProtectionMode::RememberLocalKey
            | ProtectionMode::SessionCache => {
                let pw = master_password
                    .filter(|p| !p.is_empty())
                    .ok_or_else(|| anyhow!("master password cannot be empty for protected profiles"))?;
                let kdf = KdfHeader::new_random(Argon2Params::default());
                let kek = derive_kek(pw, &kdf)?;
                let wrapped = wrap_cek(&kek, &self.cek)?;
                self.kdf = Some(kdf);
                self.wrapped_cek = Some(wrapped);
                if let Some(dir) = keys_dir {
                    if protection == ProtectionMode::RememberLocalKey {
                        local_key::save_local_key_in(dir, self.profile_id, &self.cek)?;
                    } else {
                        let _ = local_key::delete_local_key_in(dir, self.profile_id);
                    }
                }
            }
        }
        self.dirty = true;
        Ok(())
    }

    /// Re-encrypt and write this profile to its configured path (or a new path).
    pub fn save_to_path(&mut self, path: &Path) -> Result<()> {
        save_profile_to_path(self, path)?;
        self.path = Some(path.to_path_buf());
        self.dirty = false;
        Ok(())
    }
}

/// Serialize and atomically write an `OpenProfile` to disk.
pub fn save_profile_to_path(profile: &OpenProfile, path: &Path) -> Result<()> {
    let keys_dir = local_key::default_keys_dir()?;
    save_profile_with_keys_dir(profile, path, &keys_dir)
}

/// Variant allowing a custom local key directory for deterministic tests.
pub fn save_profile_with_keys_dir(
    profile: &OpenProfile,
    path: &Path,
    keys_dir: &Path,
) -> Result<()> {
    let disk = build_disk_file(profile)?;
    if profile.protection == ProtectionMode::RememberLocalKey {
        local_key::save_local_key_in(keys_dir, profile.profile_id, &profile.cek)?;
    }
    write_disk_file(path, &disk)
}

fn build_disk_file(profile: &OpenProfile) -> Result<ProfileDiskFile> {
    match profile.protection {
        ProtectionMode::Unprotected => Ok(ProfileDiskFile {
            format_version: CURRENT_FORMAT_VERSION,
            profile_id: profile.profile_id,
            protection: ProtectionMode::Unprotected,
            kdf: None,
            wrapped_cek: None,
            unprotected_cek_b64: Some(profile.cek.to_base64().to_string()),
            payload: DiskPayload::Plain(profile.payload.clone()),
        }),
        ProtectionMode::PromptOnOpen
        | ProtectionMode::RememberLocalKey
        | ProtectionMode::SessionCache => {
            let kdf = profile
                .kdf
                .clone()
                .ok_or_else(|| anyhow!("missing KDF header on protected profile"))?;
            let wrapped_cek = profile
                .wrapped_cek
                .clone()
                .ok_or_else(|| anyhow!("missing wrapped CEK on protected profile"))?;
            let json = serde_json::to_vec(&profile.payload)
                .context("failed to serialize profile payload")?;
            let encrypted_payload = encrypt_bytes(profile.cek.as_bytes(), &json)?;
            Ok(ProfileDiskFile {
                format_version: CURRENT_FORMAT_VERSION,
                profile_id: profile.profile_id,
                protection: profile.protection,
                kdf: Some(kdf),
                wrapped_cek: Some(wrapped_cek),
                unprotected_cek_b64: None,
                payload: DiskPayload::Encrypted(encrypted_payload),
            })
        }
    }
}

fn write_disk_file(path: &Path, disk: &ProfileDiskFile) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create directory {}", parent.display()))?;
    }
    let serialized =
        serde_json::to_vec_pretty(disk).context("failed to serialize portable profile file")?;
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("profile.rdpprof");
    let tmp_path = parent.join(format!(".{file_name}.{}.tmp", Uuid::new_v4()));

    let mut tmp = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&tmp_path)
        .with_context(|| format!("failed to create temp profile {}", tmp_path.display()))?;
    tmp.write_all(&serialized)?;
    tmp.sync_all()?;
    drop(tmp);

    fs::rename(&tmp_path, path).with_context(|| {
        let _ = fs::remove_file(&tmp_path);
        format!("failed to replace profile file {}", path.display())
    })?;
    Ok(())
}

fn read_disk_file(path: &Path) -> Result<RawProfileDiskFile> {
    let raw = fs::read_to_string(path)
        .with_context(|| format!("failed to read profile file {}", path.display()))?;
    let raw_value: serde_json::Value = serde_json::from_str(&raw)
        .with_context(|| format!("invalid portable profile format in {}", path.display()))?;

    let version_u64 = raw_value
        .get("format_version")
        .and_then(serde_json::Value::as_u64)
        .ok_or_else(|| {
            anyhow!(
                "missing or invalid format_version in portable profile {}",
                path.display()
            )
        })?;
    let format_version = u32::try_from(version_u64).map_err(|_| {
        anyhow!(
            "unsupported profile format version {} (max supported: {})",
            version_u64,
            CURRENT_FORMAT_VERSION
        )
    })?;
    if format_version > CURRENT_FORMAT_VERSION {
        return Err(anyhow!(
            "unsupported profile format version {}: this file was created by a newer version of RDP Bandit (max supported: {})",
            format_version,
            CURRENT_FORMAT_VERSION
        ));
    }
    if format_version < MIN_SUPPORTED_FORMAT_VERSION {
        return Err(anyhow!(
            "unsupported profile format version {} (minimum supported: {})",
            format_version,
            MIN_SUPPORTED_FORMAT_VERSION
        ));
    }

    let disk: RawProfileDiskFile = serde_json::from_value(raw_value)
        .with_context(|| format!("invalid portable profile header in {}", path.display()))?;

    match (disk.protection, &disk.payload) {
        (ProtectionMode::Unprotected, RawDiskPayload::Plain(_)) => {}
        (ProtectionMode::Unprotected, RawDiskPayload::Encrypted(_)) => {
            return Err(anyhow!(
                "unprotected profile {} has encrypted payload",
                path.display()
            ));
        }
        (
            ProtectionMode::PromptOnOpen
            | ProtectionMode::RememberLocalKey
            | ProtectionMode::SessionCache,
            RawDiskPayload::Encrypted(_),
        ) => {
            if disk.kdf.is_none() {
                return Err(anyhow!("missing KDF header in protected profile"));
            }
            if disk.wrapped_cek.is_none() {
                return Err(anyhow!("missing wrapped key in protected profile"));
            }
        }
        (
            ProtectionMode::PromptOnOpen
            | ProtectionMode::RememberLocalKey
            | ProtectionMode::SessionCache,
            RawDiskPayload::Plain(_),
        ) => {
            return Err(anyhow!(
                "protected profile {} has unencrypted payload",
                path.display()
            ));
        }
    }

    Ok(disk)
}

/// Attempt to open a profile file without prompting first.
/// Returns `OpenOutcome::NeedsPassword` when a master password is required.
pub fn try_open_profile(path: &Path) -> Result<OpenOutcome> {
    let keys_dir = local_key::default_keys_dir()?;
    try_open_profile_with_keys_dir(path, &keys_dir)
}

/// Testable variant of `try_open_profile` accepting a custom local keys directory.
pub fn try_open_profile_with_keys_dir(path: &Path, keys_dir: &Path) -> Result<OpenOutcome> {
    let disk = read_disk_file(path)?;
    match disk.protection {
        ProtectionMode::Unprotected => {
            let cek_b64 = disk
                .unprotected_cek_b64
                .as_deref()
                .ok_or_else(|| anyhow!("unprotected profile is missing credential key"))?;
            let cek = Cek::from_base64(cek_b64)?;
            let payload = decrypt_disk_payload(&disk, &cek)?;
            Ok(OpenOutcome::Opened(OpenProfile {
                profile_id: disk.profile_id,
                path: Some(path.to_path_buf()),
                protection: disk.protection,
                kdf: None,
                wrapped_cek: None,
                cek,
                payload,
                dirty: false,
            }))
        }
        ProtectionMode::RememberLocalKey => {
            match local_key::load_local_key_in(keys_dir, disk.profile_id) {
                Ok(Some(cek)) => match decrypt_disk_payload(&disk, &cek) {
                    Ok(payload) => {
                        return Ok(OpenOutcome::Opened(OpenProfile {
                            profile_id: disk.profile_id,
                            path: Some(path.to_path_buf()),
                            protection: disk.protection,
                            kdf: disk.kdf,
                            wrapped_cek: disk.wrapped_cek,
                            cek,
                            payload,
                            dirty: false,
                        }));
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "stale local unlock key rejected; removing it");
                        let _ = local_key::delete_local_key_in(keys_dir, disk.profile_id);
                    }
                },
                Ok(None) => {}
                Err(e) => {
                    tracing::warn!(error = %e, "unusable local unlock key; removing it");
                    let _ = local_key::delete_local_key_in(keys_dir, disk.profile_id);
                }
            }
            Ok(OpenOutcome::NeedsPassword {
                protection: disk.protection,
            })
        }
        ProtectionMode::PromptOnOpen | ProtectionMode::SessionCache => {
            Ok(OpenOutcome::NeedsPassword {
                protection: disk.protection,
            })
        }
    }
}

/// Open a password-protected profile using the supplied master password.
/// For `RememberLocalKey` profiles, also saves the unlocked CEK locally on this machine.
pub fn open_profile_with_password(path: &Path, password: &str) -> Result<OpenProfile> {
    let keys_dir = local_key::default_keys_dir()?;
    open_profile_with_password_and_keys_dir(path, password, &keys_dir)
}

/// Testable variant of `open_profile_with_password`.
pub fn open_profile_with_password_and_keys_dir(
    path: &Path,
    password: &str,
    keys_dir: &Path,
) -> Result<OpenProfile> {
    let disk = read_disk_file(path)?;
    if disk.protection == ProtectionMode::Unprotected {
        return match try_open_profile_with_keys_dir(path, keys_dir)? {
            OpenOutcome::Opened(p) => Ok(p),
            OpenOutcome::NeedsPassword { .. } => {
                Err(anyhow!("unprotected profile unexpectedly requires a password"))
            }
        };
    }

    let kdf = disk
        .kdf
        .as_ref()
        .ok_or_else(|| anyhow!("missing KDF header in protected profile"))?;
    let wrapped = disk
        .wrapped_cek
        .as_ref()
        .ok_or_else(|| anyhow!("missing wrapped key in protected profile"))?;

    let kek = derive_kek(password, kdf)?;
    let cek = unwrap_cek(&kek, wrapped)?;
    let payload = decrypt_disk_payload(&disk, &cek)?;

    if disk.protection == ProtectionMode::RememberLocalKey {
        local_key::save_local_key_in(keys_dir, disk.profile_id, &cek)?;
    }

    Ok(OpenProfile {
        profile_id: disk.profile_id,
        path: Some(path.to_path_buf()),
        protection: disk.protection,
        kdf: disk.kdf,
        wrapped_cek: disk.wrapped_cek,
        cek,
        payload,
        dirty: false,
    })
}

fn decrypt_disk_payload(disk: &RawProfileDiskFile, cek: &Cek) -> Result<ProfilePayload> {
    let raw_payload = match &disk.payload {
        RawDiskPayload::Plain(value) => value.clone(),
        RawDiskPayload::Encrypted(blob) => {
            let bytes = decrypt_bytes(cek.as_bytes(), blob)?;
            serde_json::from_slice(&bytes)
                .context("failed to parse decrypted profile payload")?
        }
    };
    decode_and_migrate_payload(disk.format_version, raw_payload)
}

/// Migrate a raw JSON payload from `format_version` to `CURRENT_FORMAT_VERSION`,
/// deserialize with defaults for additive fields, and canonicalize legacy fields.
fn decode_and_migrate_payload(
    format_version: u32,
    raw_payload: serde_json::Value,
) -> Result<ProfilePayload> {
    let migrated = migrate_payload_json(format_version, raw_payload)?;
    let mut payload: ProfilePayload =
        serde_json::from_value(migrated).context("failed to parse profile payload")?;
    payload.canonicalize();
    Ok(payload)
}

/// Apply sequential structural migrations from `from_version` up to `CURRENT_FORMAT_VERSION`.
/// Additive fields with compatible defaults are handled via serde defaults on the model types.
fn migrate_payload_json(
    from_version: u32,
    mut payload: serde_json::Value,
) -> Result<serde_json::Value> {
    if !(MIN_SUPPORTED_FORMAT_VERSION..=CURRENT_FORMAT_VERSION).contains(&from_version) {
        return Err(anyhow!("unsupported profile format version {from_version}"));
    }
    if !payload.is_object() {
        return Err(anyhow!("profile payload must be a JSON object"));
    }
    let mut version = from_version;
    while version < CURRENT_FORMAT_VERSION {
        payload = migrate_payload_step(version, payload)?;
        version += 1;
    }
    Ok(payload)
}

fn migrate_payload_step(
    version: u32,
    payload: serde_json::Value,
) -> Result<serde_json::Value> {
    // Add step migrations here when bumping CURRENT_FORMAT_VERSION:
    // 1 => migrate_v1_to_v2(payload),
    let _ = payload;
    Err(anyhow!(
        "missing migration path from profile format version {version}"
    ))
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use crate::crypto::envelope::{decrypt_secret, encrypt_secret};
    use crate::model::{GroupNode, ServerNode};

    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("rdpbandit_test_{name}_{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn populate_sample(profile: &mut OpenProfile, secret_pw: &str) {
        let mut grp = GroupNode::new("Prod");
        grp.settings.credentials.inherit = false;
        grp.settings.credentials.value.username = "ops".to_owned();
        grp.settings.credentials.value.password =
            Some(encrypt_secret(&profile.cek, secret_pw).unwrap());
        let srv = ServerNode::new("App01", "10.1.2.3", 3389);
        grp.servers.push(srv);
        profile.payload.groups.push(grp);
        profile
            .payload
            .trust_certificate("10.1.2.3", 3389, "11:22:33", "CN=App01");
    }

    #[test]
    fn all_protection_modes_and_no_plaintext_passwords() {
        let dir = temp_dir("modes");
        let keys_dir = dir.join("keys");
        let secret = "SuperSecretRdpPassword!99";

        // 1. PromptOnOpen
        let mut p1 =
            OpenProfile::create_new("LabPrompt", ProtectionMode::PromptOnOpen, Some("Master#1"))
                .unwrap();
        populate_sample(&mut p1, secret);
        let path1 = dir.join("prompt.rdpprof");
        save_profile_with_keys_dir(&p1, &path1, &keys_dir).unwrap();

        let disk_raw = fs::read_to_string(&path1).unwrap();
        assert!(!disk_raw.contains(secret));
        assert!(!disk_raw.contains("App01"));
        assert!(matches!(
            try_open_profile_with_keys_dir(&path1, &keys_dir).unwrap(),
            OpenOutcome::NeedsPassword { .. }
        ));
        assert!(
            open_profile_with_password_and_keys_dir(&path1, "wrong", &keys_dir).is_err()
        );
        let opened1 =
            open_profile_with_password_and_keys_dir(&path1, "Master#1", &keys_dir).unwrap();
        let enc_pw = opened1.payload.groups[0]
            .settings
            .credentials
            .value
            .password
            .as_ref()
            .unwrap();
        assert_eq!(decrypt_secret(&opened1.cek, enc_pw).unwrap().as_str(), secret);

        // 2. RememberLocalKey -> auto-opens locally, 0600 permissions, prompts if moved
        assert!(
            OpenProfile::create_new("LabLocal", ProtectionMode::RememberLocalKey, None).is_err()
        );
        let mut p2 = OpenProfile::create_new(
            "LabLocal",
            ProtectionMode::RememberLocalKey,
            Some("Master#2"),
        )
        .unwrap();
        p2.apply_protection(
            ProtectionMode::RememberLocalKey,
            Some("Master#2"),
            Some(&keys_dir),
        )
        .unwrap();
        populate_sample(&mut p2, secret);
        let path2 = dir.join("local.rdpprof");
        save_profile_with_keys_dir(&p2, &path2, &keys_dir).unwrap();

        let key_file = keys_dir.join(format!("{}.key", p2.profile_id));
        let mode = fs::metadata(&key_file).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        match try_open_profile_with_keys_dir(&path2, &keys_dir).unwrap() {
            OpenOutcome::Opened(opened2) => {
                assert_eq!(opened2.payload.name, "LabLocal");
            }
            OpenOutcome::NeedsPassword { .. } => panic!("expected local key auto-unlock"),
        }

        // Simulate copying file to another machine (different empty keys dir)
        let other_machine_keys = dir.join("other_keys");
        assert!(matches!(
            try_open_profile_with_keys_dir(&path2, &other_machine_keys).unwrap(),
            OpenOutcome::NeedsPassword { .. }
        ));
        let reopened = open_profile_with_password_and_keys_dir(
            &path2,
            "Master#2",
            &other_machine_keys,
        )
        .unwrap();
        assert_eq!(reopened.payload.groups.len(), 1);

        // 2b. SessionCache -> prompts on open, keeps CEK in memory for save round-trip
        let mut p2b =
            OpenProfile::create_new("LabSession", ProtectionMode::SessionCache, Some("Master#2b"))
                .unwrap();
        populate_sample(&mut p2b, secret);
        let path2b = dir.join("session.rdpprof");
        save_profile_with_keys_dir(&p2b, &path2b, &keys_dir).unwrap();
        assert!(matches!(
            try_open_profile_with_keys_dir(&path2b, &keys_dir).unwrap(),
            OpenOutcome::NeedsPassword {
                protection: ProtectionMode::SessionCache
            }
        ));
        let opened2b =
            open_profile_with_password_and_keys_dir(&path2b, "Master#2b", &keys_dir).unwrap();
        save_profile_with_keys_dir(&opened2b, &path2b, &keys_dir).unwrap();
        let reopened2b =
            open_profile_with_password_and_keys_dir(&path2b, "Master#2b", &keys_dir).unwrap();
        let enc_pw2b = reopened2b.payload.groups[0]
            .settings
            .credentials
            .value
            .password
            .as_ref()
            .unwrap();
        assert_eq!(
            decrypt_secret(&reopened2b.cek, enc_pw2b).unwrap().as_str(),
            secret
        );

        // 3. Unprotected -> opens directly, STILL no plaintext password on disk!
        let mut p3 =
            OpenProfile::create_new("LabPlain", ProtectionMode::Unprotected, None).unwrap();
        populate_sample(&mut p3, secret);
        let path3 = dir.join("unprotected.rdpprof");
        save_profile_with_keys_dir(&p3, &path3, &keys_dir).unwrap();

        let disk_raw3 = fs::read_to_string(&path3).unwrap();
        assert!(!disk_raw3.contains(secret));
        let opened3 = match try_open_profile_with_keys_dir(&path3, &keys_dir).unwrap() {
            OpenOutcome::Opened(p) => p,
            OpenOutcome::NeedsPassword { .. } => panic!("unprotected should not prompt"),
        };
        let enc_pw3 = opened3.payload.groups[0]
            .settings
            .credentials
            .value
            .password
            .as_ref()
            .unwrap();
        assert_eq!(decrypt_secret(&opened3.cek, enc_pw3).unwrap().as_str(), secret);

        let _ = fs::remove_dir_all(&dir);
    }

    fn local_test_dir(name: &str) -> PathBuf {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("target/test-artifacts/profile-format-tests")
            .join(format!("{name}_{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Hand-crafted synthetic v1 payload independent of the current writer:
    /// omits newer/additive fields across root, nested group, and nested server,
    /// includes legacy `dynamic_resize: true` without `resize_behavior`,
    /// preserves explicit overrides/inheritance flags, trusted cert, and encrypted secret.
    fn synthetic_v1_payload_json(
        group_id: Uuid,
        server_id: Uuid,
        enc_pw: &EncryptedBlob,
    ) -> serde_json::Value {
        serde_json::json!({
            "name": "Legacy Lab",
            "settings": {
                "credentials": {
                    "inherit": false,
                    "value": {
                        "username": "root_admin",
                        "domain": "CORP"
                    }
                },
                "display": {
                    "inherit": false,
                    "value": {
                        "resolution_mode": "DynamicPane",
                        "dynamic_resize": true
                    }
                }
            },
            "groups": [
                {
                    "id": group_id,
                    "name": "Core Infra",
                    "settings": {
                        "credentials": {
                            "inherit": false,
                            "value": {
                                "username": "grp_ops",
                                "password": {
                                    "nonce_b64": enc_pw.nonce_b64,
                                    "ciphertext_b64": enc_pw.ciphertext_b64
                                }
                            }
                        },
                        "resources": {
                            "inherit": false,
                            "value": {
                                "printers": true
                            }
                        }
                    },
                    "servers": [
                        {
                            "id": server_id,
                            "server": {
                                "host": "10.20.30.40",
                                "port": 3389,
                                "display_name": "DC01"
                            },
                            "settings": {
                                "experience": {
                                    "inherit": false,
                                    "value": {
                                        "preset": "LowSpeedFast",
                                        "color_depth": "Bpp16"
                                    }
                                }
                            }
                        }
                    ]
                }
            ],
            "trusted_certs": [
                {
                    "host": "10.20.30.40",
                    "port": 3389,
                    "sha256_fingerprint": "AA:BB:CC:DD",
                    "subject": "CN=DC01",
                    "trusted_at_utc": "2025-01-01T00:00:00Z"
                }
            ]
        })
    }

    fn assert_synthetic_v1_upgraded(
        opened: &OpenProfile,
        profile_id: Uuid,
        group_id: Uuid,
        server_id: Uuid,
        expected_secret: &str,
    ) {
        use crate::model::{
            AudioMode, CodecPreference, ColorDepth, ExperiencePreset, KeyboardPassthrough,
            ResizeBehavior, ResolutionMode,
        };

        assert_eq!(opened.profile_id, profile_id);
        assert_eq!(opened.payload.name, "Legacy Lab");
        assert!(opened.payload.expanded, "omitted expanded defaults to true");
        assert!(!opened.dirty, "opening an older file does not mark it dirty");

        // Root explicit settings preserved; omitted settings defaulted; legacy dynamic_resize upgraded.
        assert!(!opened.payload.settings.credentials.inherit);
        assert_eq!(opened.payload.settings.credentials.value.username, "root_admin");
        assert_eq!(opened.payload.settings.credentials.value.domain, "CORP");
        assert!(!opened.payload.settings.display.inherit);
        assert_eq!(
            opened.payload.settings.display.value.resolution_mode,
            ResolutionMode::DynamicPane
        );
        assert_eq!(
            opened.payload.settings.display.value.resize_behavior,
            Some(ResizeBehavior::AutoReconnectNewAspectRatio)
        );
        assert!(opened.payload.settings.display.value.dynamic_resize);
        // Omitted tabs default cleanly.
        assert_eq!(
            opened.payload.settings.resources.value.audio_redirection,
            AudioMode::Local
        );
        assert!(opened.payload.settings.resources.value.clipboard);
        assert_eq!(
            opened.payload.settings.experience.value.codec_preference,
            CodecPreference::Auto
        );

        // Nested group preserves ID, explicit override, encrypted password, and defaults missing fields.
        assert_eq!(opened.payload.groups.len(), 1);
        let grp = &opened.payload.groups[0];
        assert_eq!(grp.id, group_id);
        assert_eq!(grp.name, "Core Infra");
        assert!(grp.expanded);
        assert!(!grp.settings.credentials.inherit);
        assert_eq!(grp.settings.credentials.value.username, "grp_ops");
        assert_eq!(grp.settings.credentials.value.domain, "");
        let enc_pw = grp
            .settings
            .credentials
            .value
            .password
            .as_ref()
            .expect("encrypted password preserved");
        assert_eq!(
            decrypt_secret(&opened.cek, enc_pw).unwrap().as_str(),
            expected_secret
        );
        assert!(!grp.settings.resources.inherit);
        assert!(grp.settings.resources.value.printers);
        assert!(grp.settings.resources.value.clipboard, "omitted clipboard defaults to true");
        assert_eq!(
            grp.settings.resources.value.keyboard_passthrough,
            KeyboardPassthrough::RemoteWhenFocused
        );
        assert!(grp.settings.display.inherit, "omitted nested tab keeps inherit=true");

        // Nested server preserves ID, identity, explicit experience fields, and defaults omitted fields.
        assert_eq!(grp.servers.len(), 1);
        let srv = &grp.servers[0];
        assert_eq!(srv.id, server_id);
        assert_eq!(srv.server.host, "10.20.30.40");
        assert_eq!(srv.server.port, 3389);
        assert_eq!(srv.server.display_name, "DC01");
        assert!(!srv.server.show_ip_in_tree, "omitted show_ip_in_tree defaults to false");
        assert!(srv.settings.credentials.inherit);
        assert!(!srv.settings.experience.inherit);
        assert_eq!(srv.settings.experience.value.preset, ExperiencePreset::LowSpeedFast);
        assert_eq!(srv.settings.experience.value.color_depth, ColorDepth::Bpp16);
        assert!(
            srv.settings.experience.value.bitmap_caching,
            "omitted experience field uses current default"
        );

        // Trusted certificate preserved.
        assert_eq!(opened.payload.trusted_certs.len(), 1);
        assert_eq!(opened.payload.trusted_certs[0].sha256_fingerprint, "AA:BB:CC:DD");
    }

    #[test]
    fn synthetic_v1_unprotected_loads_readonly_and_upgrades_on_save_and_save_as() {
        let dir = local_test_dir("v1_plain");
        let keys_dir = dir.join("keys");
        let profile_id = Uuid::new_v4();
        let group_id = Uuid::new_v4();
        let server_id = Uuid::new_v4();
        let cek = Cek::generate();
        let secret = "LegacyPlainSecret!42";
        let enc_pw = encrypt_secret(&cek, secret).unwrap();

        let disk_json = serde_json::json!({
            "format_version": 1,
            "profile_id": profile_id,
            "protection": "Unprotected",
            "kdf": null,
            "wrapped_cek": null,
            "unprotected_cek_b64": cek.to_base64().as_str(),
            "payload": {
                "kind": "plain",
                "data": synthetic_v1_payload_json(group_id, server_id, &enc_pw)
            }
        });
        let original_bytes = serde_json::to_vec_pretty(&disk_json).unwrap();
        let path = dir.join("legacy_plain.rdpprof");
        fs::write(&path, &original_bytes).unwrap();

        // 1. Opening does not modify file bytes on disk.
        let opened = match try_open_profile_with_keys_dir(&path, &keys_dir).unwrap() {
            OpenOutcome::Opened(p) => p,
            OpenOutcome::NeedsPassword { .. } => panic!("unprotected should not prompt"),
        };
        assert_eq!(fs::read(&path).unwrap(), original_bytes);
        assert_synthetic_v1_upgraded(&opened, profile_id, group_id, server_id, secret);

        // 2. Save As writes the upgraded current format to the new path and leaves original untouched.
        let save_as_path = dir.join("upgraded_copy.rdpprof");
        save_profile_with_keys_dir(&opened, &save_as_path, &keys_dir).unwrap();
        assert_eq!(fs::read(&path).unwrap(), original_bytes);

        let copy_raw = fs::read_to_string(&save_as_path).unwrap();
        assert!(!copy_raw.contains(secret), "secret must never be written in plaintext");
        let copy_val: serde_json::Value = serde_json::from_str(&copy_raw).unwrap();
        assert_eq!(copy_val["format_version"], CURRENT_FORMAT_VERSION);
        assert_eq!(copy_val["protection"], "Unprotected");
        assert_eq!(
            copy_val["payload"]["data"]["settings"]["display"]["value"]["resize_behavior"],
            "AutoReconnectNewAspectRatio"
        );
        assert_eq!(
            copy_val["payload"]["data"]["groups"][0]["servers"][0]["server"]["show_ip_in_tree"],
            false
        );

        // 3. Explicit Save (even without any edits / dirty == false) upgrades in place.
        save_profile_with_keys_dir(&opened, &path, &keys_dir).unwrap();
        let saved_raw = fs::read_to_string(&path).unwrap();
        assert_ne!(saved_raw.as_bytes(), original_bytes.as_slice());
        assert!(!saved_raw.contains(secret));
        let reopened = match try_open_profile_with_keys_dir(&path, &keys_dir).unwrap() {
            OpenOutcome::Opened(p) => p,
            OpenOutcome::NeedsPassword { .. } => panic!("unprotected should not prompt"),
        };
        assert_eq!(reopened.protection, ProtectionMode::Unprotected);
        assert_synthetic_v1_upgraded(&reopened, profile_id, group_id, server_id, secret);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn synthetic_v1_encrypted_loads_readonly_and_upgrades_on_save() {
        let dir = local_test_dir("v1_encrypted");
        let keys_dir = dir.join("keys");
        let profile_id = Uuid::new_v4();
        let group_id = Uuid::new_v4();
        let server_id = Uuid::new_v4();
        let master_pw = "MasterPass#2026";
        let secret = "LegacyEncryptedSecret!77";

        let cek = Cek::generate();
        let kdf = KdfHeader::new_random(Argon2Params::default());
        let kek = derive_kek(master_pw, &kdf).unwrap();
        let wrapped_cek = wrap_cek(&kek, &cek).unwrap();
        let enc_pw = encrypt_secret(&cek, secret).unwrap();

        let payload_bytes =
            serde_json::to_vec(&synthetic_v1_payload_json(group_id, server_id, &enc_pw)).unwrap();
        let encrypted_payload = encrypt_bytes(cek.as_bytes(), &payload_bytes).unwrap();

        let disk_json = serde_json::json!({
            "format_version": 1,
            "profile_id": profile_id,
            "protection": "PromptOnOpen",
            "kdf": kdf,
            "wrapped_cek": wrapped_cek,
            "unprotected_cek_b64": null,
            "payload": {
                "kind": "encrypted",
                "data": encrypted_payload
            }
        });
        let original_bytes = serde_json::to_vec_pretty(&disk_json).unwrap();
        let path = dir.join("legacy_protected.rdpprof");
        fs::write(&path, &original_bytes).unwrap();

        // Must still prompt and reject wrong password.
        assert!(matches!(
            try_open_profile_with_keys_dir(&path, &keys_dir).unwrap(),
            OpenOutcome::NeedsPassword {
                protection: ProtectionMode::PromptOnOpen
            }
        ));
        assert!(open_profile_with_password_and_keys_dir(&path, "wrong-pw", &keys_dir).is_err());

        // Correct password opens without mutating bytes on disk.
        let opened =
            open_profile_with_password_and_keys_dir(&path, master_pw, &keys_dir).unwrap();
        assert_eq!(fs::read(&path).unwrap(), original_bytes);
        assert_eq!(opened.protection, ProtectionMode::PromptOnOpen);
        assert_synthetic_v1_upgraded(&opened, profile_id, group_id, server_id, secret);

        // Explicit Save rewrites in current format while preserving encryption and protection mode.
        save_profile_with_keys_dir(&opened, &path, &keys_dir).unwrap();
        let rewritten_raw = fs::read_to_string(&path).unwrap();
        assert!(!rewritten_raw.contains(secret));
        assert!(!rewritten_raw.contains("Legacy Lab"));
        assert!(!rewritten_raw.contains("DC01"));
        let rewritten_val: serde_json::Value = serde_json::from_str(&rewritten_raw).unwrap();
        assert_eq!(rewritten_val["format_version"], CURRENT_FORMAT_VERSION);
        assert_eq!(rewritten_val["protection"], "PromptOnOpen");
        assert_eq!(rewritten_val["payload"]["kind"], "encrypted");

        let reopened =
            open_profile_with_password_and_keys_dir(&path, master_pw, &keys_dir).unwrap();
        assert_eq!(reopened.protection, ProtectionMode::PromptOnOpen);
        assert_synthetic_v1_upgraded(&reopened, profile_id, group_id, server_id, secret);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_unsupported_versions_corrupt_required_fields_and_failed_save_preserves_original() {
        let dir = local_test_dir("v1_errors");
        let keys_dir = dir.join("keys");
        let cek = Cek::generate();

        // 1. Future format version fails with clear version error even if schema differs.
        let future_path = dir.join("future_v99.rdpprof");
        fs::write(
            &future_path,
            r#"{"format_version":99,"brand_new_envelope":true}"#,
        )
        .unwrap();
        let err = try_open_profile_with_keys_dir(&future_path, &keys_dir)
            .err()
            .expect("future version must fail");
        assert!(
            err.to_string().contains("newer version") || err.to_string().contains("99"),
            "unexpected error: {err:#}"
        );

        // 2. Version 0 rejected.
        let v0_path = dir.join("v0.rdpprof");
        fs::write(&v0_path, r#"{"format_version":0}"#).unwrap();
        assert!(try_open_profile_with_keys_dir(&v0_path, &keys_dir).is_err());

        // 3. Protected profile with plain payload rejected (no silent downgrade).
        let downgrade_path = dir.join("downgrade.rdpprof");
        let kdf = KdfHeader::new_random(Argon2Params::default());
        let kek = derive_kek("pw", &kdf).unwrap();
        let wrapped = wrap_cek(&kek, &cek).unwrap();
        fs::write(
            &downgrade_path,
            serde_json::to_vec(&serde_json::json!({
                "format_version": 1,
                "profile_id": Uuid::new_v4(),
                "protection": "PromptOnOpen",
                "kdf": kdf,
                "wrapped_cek": wrapped,
                "unprotected_cek_b64": null,
                "payload": { "kind": "plain", "data": { "name": "Tampered" } }
            }))
            .unwrap(),
        )
        .unwrap();
        assert!(try_open_profile_with_keys_dir(&downgrade_path, &keys_dir).is_err());

        // 4. Missing required identity (GroupNode.id) rejected.
        let missing_id_path = dir.join("missing_group_id.rdpprof");
        fs::write(
            &missing_id_path,
            serde_json::to_vec(&serde_json::json!({
                "format_version": 1,
                "profile_id": Uuid::new_v4(),
                "protection": "Unprotected",
                "kdf": null,
                "wrapped_cek": null,
                "unprotected_cek_b64": cek.to_base64().as_str(),
                "payload": {
                    "kind": "plain",
                    "data": {
                        "name": "Bad Group",
                        "groups": [{ "name": "No ID" }]
                    }
                }
            }))
            .unwrap(),
        )
        .unwrap();
        assert!(try_open_profile_with_keys_dir(&missing_id_path, &keys_dir).is_err());

        // 5. Malformed encrypted password blob rejected instead of defaulting to None.
        let bad_pw_path = dir.join("bad_pw_blob.rdpprof");
        fs::write(
            &bad_pw_path,
            serde_json::to_vec(&serde_json::json!({
                "format_version": 1,
                "profile_id": Uuid::new_v4(),
                "protection": "Unprotected",
                "kdf": null,
                "wrapped_cek": null,
                "unprotected_cek_b64": cek.to_base64().as_str(),
                "payload": {
                    "kind": "plain",
                    "data": {
                        "name": "Bad Creds",
                        "settings": {
                            "credentials": {
                                "inherit": false,
                                "value": {
                                    "username": "ops",
                                    "password": { "nonce_b64": "only-nonce" }
                                }
                            }
                        }
                    }
                }
            }))
            .unwrap(),
        )
        .unwrap();
        assert!(try_open_profile_with_keys_dir(&bad_pw_path, &keys_dir).is_err());

        // 6. Tampered AEAD ciphertext fails authentication.
        let tampered_path = dir.join("tampered.rdpprof");
        let mut p =
            OpenProfile::create_new("AuthCheck", ProtectionMode::PromptOnOpen, Some("pw123"))
                .unwrap();
        save_profile_with_keys_dir(&p, &tampered_path, &keys_dir).unwrap();
        let mut tampered_val: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&tampered_path).unwrap()).unwrap();
        tampered_val["payload"]["data"]["ciphertext_b64"] =
            serde_json::Value::String("AAAA".to_owned());
        fs::write(&tampered_path, serde_json::to_vec(&tampered_val).unwrap()).unwrap();
        assert!(open_profile_with_password_and_keys_dir(&tampered_path, "pw123", &keys_dir).is_err());

        // 7. Failed save does not replace an existing file.
        let intact_path = dir.join("intact.rdpprof");
        let sentinel = b"original-profile-bytes-must-survive";
        fs::write(&intact_path, sentinel).unwrap();
        // Corrupt the in-memory profile's KDF header so build_disk_file fails before write.
        p.kdf = None;
        assert!(save_profile_with_keys_dir(&p, &intact_path, &keys_dir).is_err());
        assert_eq!(fs::read(&intact_path).unwrap(), sentinel);

        // 8. Migration helper rejects non-object payloads and out-of-range versions.
        assert!(migrate_payload_json(0, serde_json::json!({})).is_err());
        assert!(migrate_payload_json(CURRENT_FORMAT_VERSION + 1, serde_json::json!({})).is_err());
        assert!(migrate_payload_json(1, serde_json::json!(["not-an-object"])).is_err());

        let _ = fs::remove_dir_all(&dir);
    }
}
