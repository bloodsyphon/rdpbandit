use zeroize::Zeroizing;

use crate::crypto::{OpenProfile, decrypt_secret, encrypt_secret};
use crate::model::{EffectiveSettings, NodeId, ResizeBehavior, ServerNode};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PreparationError {
    MissingServer,
    EmptyHost,
    NeedsCredentials {
        profile_id: uuid::Uuid,
        server_label: String,
        host: String,
        initial_domain: String,
    },
}

pub fn resolve_server<'a>(
    profiles: &'a [OpenProfile],
    server_id: NodeId,
) -> Option<(&'a OpenProfile, &'a ServerNode, EffectiveSettings)> {
    profiles.iter().find_map(|profile| {
        profile
            .payload
            .find_server_with_chain(server_id)
            .map(|(server, chain)| {
                (
                    profile,
                    server,
                    crate::model::resolve_effective_settings(&chain),
                )
            })
    })
}

pub fn resize_enabled(profiles: &[OpenProfile], server_id: NodeId) -> bool {
    resolve_server(profiles, server_id).is_some_and(|(_, _, settings)| {
        settings.display.effective_resize_behavior()
            == ResizeBehavior::AutoReconnectNewAspectRatio
    })
}

pub fn prepare_launch(
    profiles: &[OpenProfile],
    server_id: NodeId,
    pane_size: (u16, u16),
    prompted: Option<(String, String, String)>,
) -> Result<crate::rdp::client::SessionLaunchParams, PreparationError> {
    // Wrap the owned prompt secret before lookup or host validation can return early.
    let prompted = prompted.map(|(username, domain, password)| {
        (username, domain, Zeroizing::new(password))
    });
    let (profile, server, mut settings) =
        resolve_server(profiles, server_id).ok_or(PreparationError::MissingServer)?;
    if server.server.host.trim().is_empty() {
        return Err(PreparationError::EmptyHost);
    }
    let password = if let Some((username, domain, password)) = prompted {
        settings.credentials.username = username;
        settings.credentials.domain = domain;
        password
    } else {
        if settings.credentials.username.trim().is_empty() {
            return Err(PreparationError::NeedsCredentials {
                profile_id: profile.profile_id,
                server_label: server.server.tree_label().to_owned(),
                host: server.server.host.clone(),
                initial_domain: settings.credentials.domain.clone(),
            });
        }
        settings
            .credentials
            .password
            .as_ref()
            .map(|blob| {
                decrypt_secret(&profile.cek, blob)
                    .unwrap_or_else(|_| Zeroizing::new(String::new()))
            })
            .unwrap_or_else(|| Zeroizing::new(String::new()))
    };
    let (initial_width, initial_height) = settings
        .display
        .resolution_mode
        .resolve_dimensions(pane_size.0, pane_size.1);
    let trusted_fingerprints = profile
        .payload
        .trusted_certs
        .iter()
        .filter(|cert| {
            cert.host.eq_ignore_ascii_case(&server.server.host)
                && cert.port == server.server.port
        })
        .map(|cert| cert.sha256_fingerprint.clone())
        .collect();
    Ok(crate::rdp::client::SessionLaunchParams {
        profile_id: profile.profile_id,
        server_id: server.id,
        host: server.server.host.clone(),
        port: server.server.port,
        initial_width,
        initial_height,
        settings,
        decrypted_password: password,
        trusted_fingerprints,
    })
}

pub fn save_prompted_credentials(
    profile: &mut OpenProfile,
    server_id: NodeId,
    username: &str,
    domain: &str,
    password: &str,
) -> bool {
    let cek = profile.cek.clone();
    let Some(server) = profile.payload.find_server_mut(server_id) else {
        return false;
    };
    server.settings.credentials.inherit = false;
    server.settings.credentials.value.username = username.to_owned();
    server.settings.credentials.value.domain = domain.to_owned();
    server.settings.credentials.value.password = if password.is_empty() {
        None
    } else {
        encrypt_secret(&cek, password).ok()
    };
    profile.dirty = true;
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::ProtectionMode;
    use crate::crypto::file_format::{
        open_profile_with_password_and_keys_dir, save_profile_with_keys_dir,
    };
    use crate::model::{GroupNode, NodeSettings, ResolutionMode};

    fn profile_with_nested_server(host: &str) -> (OpenProfile, NodeId, NodeId) {
        let mut profile = OpenProfile::create_new("synthetic", ProtectionMode::Unprotected, None).unwrap();
        let group = GroupNode::new("group");
        let group_id = group.id;
        let mut server = ServerNode::new("server", host, 3389);
        let server_id = server.id;
        server.settings.credentials.inherit = false;
        profile.payload.settings = NodeSettings::root_default();
        profile.payload.add_group(None, group);
        profile.payload.add_server(Some(group_id), server.clone());
        (profile, server_id, group_id)
    }

    #[test]
    fn nested_overrides_and_prompt_credentials_are_isolated_and_transient() {
        let (mut profile, id, group_id) = profile_with_nested_server("rdp.invalid");
        profile.payload.settings.credentials.value.username = "root-user".into();
        profile.payload.settings.resources.value.keyboard_passthrough = crate::model::KeyboardPassthrough::RemoteAlways;
        let group = profile.payload.find_group_mut(group_id).unwrap();
        group.settings.resources.inherit = false;
        group.settings.resources.value.keyboard_passthrough = crate::model::KeyboardPassthrough::Local;
        let mut sibling = ServerNode::new("sibling", "sibling.invalid", 3389);
        let sibling_id = sibling.id;
        sibling.settings.credentials.inherit = false;
        sibling.settings.credentials.value.username = "sibling-user".into();
        profile.payload.add_server(Some(group_id), sibling);

        let dirty = profile.dirty;
        let launch = prepare_launch(&[profile.clone()], id, (1024, 768), Some(("once".into(), "domain".into(), "secret".into()))).unwrap();
        assert_eq!(launch.settings.credentials.username, "once");
        assert_eq!(launch.settings.credentials.domain, "domain");
        assert_eq!(&*launch.decrypted_password, "secret");
        assert_eq!(launch.settings.resources.keyboard_passthrough, crate::model::KeyboardPassthrough::Local);
        let sibling_launch = prepare_launch(&[profile.clone()], sibling_id, (1024, 768), Some(("other".into(), String::new(), String::new()))).unwrap();
        assert_eq!(sibling_launch.settings.credentials.username, "other");
        assert_eq!(profile.dirty, dirty);
        assert!(matches!(prepare_launch(&[], id, (1024, 768), None), Err(PreparationError::MissingServer)));
    }

    #[test]
    fn configured_credentials_trust_and_resize_use_current_resolved_data() {
        let (mut profile, id, group_id) = profile_with_nested_server("Example.invalid");
        profile.payload.settings.display.value.resolution_mode = ResolutionMode::DynamicPane;
        profile.payload.find_server_mut(id).unwrap().settings.credentials.inherit = true;
        profile.payload.settings.credentials.value.username = "ancestor-user".into();
        profile.payload.settings.credentials.value.password = Some(encrypt_secret(&profile.cek, "configured-secret").unwrap());
        profile.payload.trusted_certs.push(crate::model::TrustedCert { host: "example.INVALID".into(), port: 3389, sha256_fingerprint: "match".into(), subject: String::new(), trusted_at_utc: String::new() });
        profile.payload.trusted_certs.push(crate::model::TrustedCert { host: "example.invalid".into(), port: 3390, sha256_fingerprint: "wrong-port".into(), subject: String::new(), trusted_at_utc: String::new() });
        let launch = prepare_launch(&[profile.clone()], id, (801, 601), None).unwrap();
        assert_eq!(launch.settings.credentials.username, "ancestor-user");
        assert_eq!(&*launch.decrypted_password, "configured-secret");
        assert_eq!(launch.trusted_fingerprints, ["match"]);
        assert_eq!((launch.initial_width, launch.initial_height), (800, 601));
        assert!(!resize_enabled(&[profile.clone()], id));

        profile.payload.find_server_mut(id).unwrap().settings.display.inherit = true;
        profile.payload.settings.display.value.resolution_mode = ResolutionMode::Custom { width: 1001, height: 701 };
        profile.payload.settings.credentials.value.username = "edited-ancestor".into();
        let changed = prepare_launch(&[profile.clone()], id, (801, 601), None).unwrap();
        assert_eq!(changed.settings.credentials.username, "edited-ancestor");
        assert_eq!((changed.initial_width, changed.initial_height), (1000, 701));
        let group = profile.payload.find_group_mut(group_id).unwrap();
        group.settings.display.inherit = false;
        group.settings.display.value.resize_behavior = Some(ResizeBehavior::AutoReconnectNewAspectRatio);
        assert!(resize_enabled(&[profile.clone()], id));
        let changed = prepare_launch(&[profile], id, (801, 601), None).unwrap();
        assert_eq!(changed.settings.display.resize_behavior, Some(ResizeBehavior::AutoReconnectNewAspectRatio));
    }

    #[test]
    fn saving_prompted_credentials_encrypts_and_subsequent_preparation_uses_them() {
        let (mut profile, id, _) = profile_with_nested_server("rdp.invalid");
        assert!(save_prompted_credentials(&mut profile, id, "saved-user", "saved-domain", "saved-secret"));
        assert!(profile.dirty);
        let server = profile.payload.find_server_with_chain(id).unwrap().0;
        assert!(!server.settings.credentials.inherit);
        let encrypted = server.settings.credentials.value.password.as_ref().unwrap();
        assert_eq!(&*decrypt_secret(&profile.cek, encrypted).unwrap(), "saved-secret");
        let reopened_launch = prepare_launch(&[profile.clone()], id, (900, 700), None).unwrap();
        assert_eq!(reopened_launch.settings.credentials.username, "saved-user");
        assert_eq!(reopened_launch.settings.credentials.domain, "saved-domain");
        assert_eq!(&*reopened_launch.decrypted_password, "saved-secret");

        let base = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("target/test-artifacts")
            .join(format!("connection-preparation-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&base).unwrap();
        let path = base.join("synthetic.rdpprof");
        let keys = base.join("keys");
        save_profile_with_keys_dir(&profile, &path, &keys).unwrap();
        let reopened = open_profile_with_password_and_keys_dir(&path, "", &keys).unwrap();
        let persisted_launch = prepare_launch(&[reopened], id, (900, 700), None).unwrap();
        assert_eq!(persisted_launch.settings.credentials.username, "saved-user");
        assert_eq!(persisted_launch.settings.credentials.domain, "saved-domain");
        assert_eq!(&*persisted_launch.decrypted_password, "saved-secret");
        std::fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn missing_host_and_blank_username_prompt_are_characterized() {
        let (profile, id, _) = profile_with_nested_server("   ");
        assert!(matches!(prepare_launch(&[profile], id, (800, 600), None), Err(PreparationError::EmptyHost)));

        let (mut profile, id, _) = profile_with_nested_server("rdp.invalid");
        let server = profile.payload.find_server_mut(id).unwrap();
        server.settings.credentials.inherit = false;
        server.settings.credentials.value.username.clear();
        assert!(matches!(prepare_launch(&[profile], id, (800, 600), None), Err(PreparationError::NeedsCredentials { .. })));
    }

    #[test]
    fn malformed_saved_password_blob_falls_back_to_empty_password() {
        let (mut profile, id, _) = profile_with_nested_server("rdp.invalid");
        let server = profile.payload.find_server_mut(id).unwrap();
        server.settings.credentials.value.username = "configured-user".into();
        server.settings.credentials.value.password = Some(crate::model::EncryptedBlob {
            nonce_b64: "not-base64".into(),
            ciphertext_b64: "not-base64".into(),
        });

        let launch = prepare_launch(&[profile], id, (800, 600), None).unwrap();
        assert_eq!(launch.settings.credentials.username, "configured-user");
        assert!(launch.decrypted_password.is_empty());
    }

    #[test]
    fn removed_server_after_prompt_is_a_safe_noop_and_save_does_not_touch_profile() {
        let (mut profile, id, _) = profile_with_nested_server("rdp.invalid");
        profile.payload.delete_node(id);
        let dirty = profile.dirty;
        assert!(!save_prompted_credentials(&mut profile, id, "user", "", "secret"));
        assert_eq!(profile.dirty, dirty);
        assert!(matches!(prepare_launch(&[profile], id, (800, 600), Some(("u".into(), "".into(), "p".into()))), Err(PreparationError::MissingServer)));
    }
}
