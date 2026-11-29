use std::fmt;

use crate::model::{CredentialLocation, ProfilePayload};

use super::envelope::{Cek, decrypt_secret};

/// A stored credential blob that cannot be read with the Profile's unlocked key.
///
/// The reason never contains password text, key material, or credential ciphertext.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialError {
    pub location: CredentialLocation,
    pub reason: String,
}

impl fmt::Display for CredentialError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "the stored credential for {} could not be read: {}",
            self.location, self.reason
        )
    }
}

impl std::error::Error for CredentialError {}

/// Decrypt every stored password blob in a payload, including inactive overrides.
///
/// Call this before admitting an opened Profile. A failure is deliberately a typed error so
/// callers never confuse damaged credential data with an incorrect master password.
pub fn validate_stored_credentials(cek: &Cek, payload: &ProfilePayload) -> Result<(), CredentialError> {
    for stored in payload.stored_credentials() {
        if let Err(error) = decrypt_secret(cek, stored.password) {
            let mut reason = format!("{error:#}");
            // The AEAD helper cannot tell a bad key from damaged data. The Profile key has
            // already unlocked the payload, so callers must not see "wrong password" here.
            if reason.contains("wrong password") {
                reason = "authentication failed (credential data is damaged)".to_owned();
            }
            return Err(CredentialError {
                location: stored.location,
                reason,
            });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{encrypt_secret, envelope::encrypt_bytes};
    use crate::model::{GroupNode, ServerNode};

    #[test]
    fn validates_inactive_and_effective_credentials_with_locations() {
        let cek = Cek::generate();
        let mut payload = ProfilePayload::new("Lab");
        payload.settings.credentials.value.password =
            Some(encrypt_secret(&cek, "root-secret").unwrap());
        let mut inactive_group = GroupNode::new("Inactive");
        inactive_group.settings.credentials.value.password =
            Some(encrypt_secret(&cek, "inactive-secret").unwrap());
        payload.groups.push(inactive_group);
        payload.servers.push(ServerNode::new("Web01", "10.0.0.10", 3389));

        assert!(validate_stored_credentials(&cek, &payload).is_ok());

        payload.settings.credentials.value.password = Some(crate::model::EncryptedBlob {
            nonce_b64: "not-base64".to_owned(),
            ciphertext_b64: "not-base64".to_owned(),
        });
        let error = validate_stored_credentials(&cek, &payload).unwrap_err();
        assert_eq!(
            error.location,
            CredentialLocation::Profile {
                name: "Lab".to_owned()
            }
        );
        assert!(!error.to_string().contains("root-secret"));
    }

    #[test]
    fn an_authentic_but_wrong_key_blob_is_reported() {
        let cek = Cek::generate();
        let other = Cek::generate();
        let mut payload = ProfilePayload::new("Lab");
        payload.servers.push(ServerNode::new("DB01", "10.0.0.11", 3389));
        payload.servers[0].settings.credentials.inherit = false;
        payload.servers[0].settings.credentials.value.password = Some(
            encrypt_bytes(other.as_bytes(), b"secret").expect("encrypt with another key"),
        );

        let error = validate_stored_credentials(&cek, &payload).unwrap_err();
        assert_eq!(
            error.location,
            CredentialLocation::Server {
                display_name: "DB01".to_owned(),
                host: "10.0.0.11".to_owned(),
            }
        );
    }
}