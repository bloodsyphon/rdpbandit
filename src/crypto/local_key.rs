use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow};
use uuid::Uuid;

use super::envelope::Cek;

/// Default directory for machine-local profile unlock keys (`~/.config/rdpbandit/keys`).
/// Completely isolated from Linux system keyrings so profile files stay self-contained.
pub fn default_keys_dir() -> Result<PathBuf> {
    let base = dirs::config_dir()
        .ok_or_else(|| anyhow!("unable to determine XDG config directory"))?;
    Ok(base.join("rdpbandit").join("keys"))
}

fn ensure_secure_dir(dir: &Path) -> Result<()> {
    fs::create_dir_all(dir)
        .with_context(|| format!("failed to create key directory {}", dir.display()))?;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
        .with_context(|| format!("failed to chmod 0700 {}", dir.display()))?;
    Ok(())
}

fn key_path_in(dir: &Path, profile_id: Uuid) -> PathBuf {
    dir.join(format!("{profile_id}.key"))
}

/// Save a machine-local unlock key inside a specified directory (testable).
pub fn save_local_key_in(dir: &Path, profile_id: Uuid, cek: &Cek) -> Result<()> {
    ensure_secure_dir(dir)?;
    let path = key_path_in(dir, profile_id);
    let encoded = cek.to_base64();
    // Write atomically: temp file (0600) then rename over the destination.
    let tmp = dir.join(format!(".{profile_id}.{}.tmp", Uuid::new_v4()));
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&tmp)
        .with_context(|| format!("failed to open key file {}", tmp.display()))?;
    let res = file
        .write_all(encoded.as_bytes())
        .and_then(|()| file.sync_all());
    drop(file);
    if let Err(e) = res {
        let _ = fs::remove_file(&tmp);
        return Err(e).context("failed to write local key");
    }
    fs::rename(&tmp, &path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        anyhow!("failed to install key file {}: {e}", path.display())
    })?;
    Ok(())
}

/// Attempt to load a machine-local unlock key from a specified directory (testable).
pub fn load_local_key_in(dir: &Path, profile_id: Uuid) -> Result<Option<Cek>> {
    let path = key_path_in(dir, profile_id);
    if !path.exists() {
        return Ok(None);
    }
    let contents = fs::read_to_string(&path)
        .with_context(|| format!("failed to read local key {}", path.display()))?;
    let cek = Cek::from_base64(&contents)?;
    Ok(Some(cek))
}

/// Remove a machine-local unlock key inside a specified directory (testable).
pub fn delete_local_key_in(dir: &Path, profile_id: Uuid) -> Result<()> {
    let path = key_path_in(dir, profile_id);
    if path.exists() {
        fs::remove_file(&path)
            .with_context(|| format!("failed to remove key file {}", path.display()))?;
    }
    Ok(())
}
