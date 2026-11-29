//! TLS upgrade with an asynchronous certificate decision.
//!
//! IronRDP's stock callback is synchronous: it is invoked from inside the rustls
//! handshake and would have to block a runtime worker until the user answers.
//! This module separates the two concerns instead:
//!
//! 1. The verifier performs ordinary platform-root and server-name validation.
//! 2. If that validation fails, it records the presented certificate and lets the
//!    handshake continue provisionally.
//! 3. After the handshake, the caller asks the UI for a decision asynchronously,
//!    racing the answer against the attempt's [`CancelToken`].
//!
//! Nothing secret is sent before the caller makes its decision: the provisional
//! handshake is followed by the decision wait before RDP authentication begins.
//! Cancelling the wait simply drops the TLS stream, so no synchronous callback
//! has to be released by dropping a task.

use std::io;
use std::sync::{Arc, Mutex};

use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{
    HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier,
};
use rustls::crypto::{CryptoProvider, ring};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, Error, RootCertStore, SignatureScheme};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio_rustls::TlsConnector;

pub type TlsStream<S> = tokio_rustls::client::TlsStream<S>;

/// A server certificate that failed normal validation, captured for the prompt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InspectedCertificate {
    pub der: Vec<u8>,
    pub validation_error: String,
}

/// Shared slot where the verifier records the first certificate that failed
/// validation. The slot is per handshake; a valid certificate leaves it empty.
#[derive(Debug, Clone, Default)]
pub struct CertificateInspector {
    slot: Arc<Mutex<Option<InspectedCertificate>>>,
}

impl CertificateInspector {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Take the failed certificate, if the handshake presented one.
    pub fn take(&self) -> Option<InspectedCertificate> {
        self.slot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
    }

    fn record(&self, der: &[u8], error: &Error) {
        let mut slot = self
            .slot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if slot.is_none() {
            *slot = Some(InspectedCertificate {
                der: der.to_vec(),
                validation_error: error.to_string(),
            });
        }
    }
}

struct InspectingVerifier {
    inner: Arc<dyn ServerCertVerifier>,
    inspector: CertificateInspector,
}

impl std::fmt::Debug for InspectingVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("InspectingVerifier")
    }
}

impl ServerCertVerifier for InspectingVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        match self.inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        ) {
            Ok(verified) => Ok(verified),
            Err(error) => {
                // The user decides after the handshake. Approval is pinned to
                // this exact leaf certificate by the trust prompt.
                self.inspector.record(end_entity.as_ref(), &error);
                Ok(ServerCertVerified::assertion())
            }
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        // Never bypass the proof that the peer owns the certificate key.
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

fn platform_roots() -> io::Result<RootCertStore> {
    let native_certificates = rustls_native_certs::load_native_certs();
    let mut roots = RootCertStore::empty();
    let (added, _) = roots.add_parsable_certificates(native_certificates.certs);
    if added == 0 {
        return Err(io::Error::other(
            "the platform certificate store contains no usable roots",
        ));
    }
    Ok(roots)
}

fn client_config(inspector: &CertificateInspector) -> io::Result<ClientConfig> {
    let provider: Arc<CryptoProvider> = Arc::new(ring::default_provider());
    let roots = platform_roots()?;
    let inner = WebPkiServerVerifier::builder_with_provider(
        Arc::new(roots),
        Arc::clone(&provider),
    )
    .build()
    .map_err(io::Error::other)?;
    let verifier = Arc::new(InspectingVerifier {
        inner,
        inspector: inspector.clone(),
    });

    let mut config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(io::Error::other)?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    config.key_log = Arc::new(rustls::KeyLogFile::new());
    config.resumption = rustls::client::Resumption::disabled();
    Ok(config)
}

/// Upgrade `stream` to TLS, recording a certificate that failed validation in
/// `inspector` instead of blocking the handshake for a user decision.
///
/// The caller must inspect the result before sending RDP credentials, and must
/// race the wait against cancellation.
pub async fn upgrade<S>(
    stream: S,
    server_name: &str,
    inspector: &CertificateInspector,
) -> io::Result<(TlsStream<S>, x509_cert::Certificate)>
where
    S: Unpin + AsyncRead + AsyncWrite,
{
    let config = client_config(inspector)?;
    let domain = ServerName::try_from(server_name.to_owned()).map_err(io::Error::other)?;
    let mut tls_stream = TlsConnector::from(Arc::new(config))
        .connect(domain, stream)
        .await?;
    tls_stream.flush().await?;

    let tls_cert = {
        use x509_cert::der::Decode as _;

        let cert = tls_stream
            .get_ref()
            .1
            .peer_certificates()
            .and_then(|certificates| certificates.first())
            .ok_or_else(|| io::Error::other("peer certificate is missing"))?;
        x509_cert::Certificate::from_der(cert).map_err(io::Error::other)?
    };

    Ok((tls_stream, tls_cert))
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use rustls::CertificateError;

    use super::*;

    #[derive(Debug)]
    struct RejectingVerifier;

    impl ServerCertVerifier for RejectingVerifier {
        fn verify_server_cert(
            &self,
            _end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp_response: &[u8],
            _now: UnixTime,
        ) -> Result<ServerCertVerified, Error> {
            Err(Error::InvalidCertificate(CertificateError::UnknownIssuer))
        }

        fn verify_tls12_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            Ok(HandshakeSignatureValid::assertion())
        }

        fn verify_tls13_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            Ok(HandshakeSignatureValid::assertion())
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            vec![SignatureScheme::ED25519]
        }
    }

    #[test]
    fn failed_validation_is_recorded_for_an_async_decision() {
        let inspector = CertificateInspector::new();
        let verifier = InspectingVerifier {
            inner: Arc::new(RejectingVerifier),
            inspector: inspector.clone(),
        };
        let der = CertificateDer::from(vec![0x30, 0x01, 0x02]);
        let name = ServerName::try_from("rdp.invalid").expect("server name");

        verifier
            .verify_server_cert(
                &der,
                &[],
                &name,
                &[],
                UnixTime::since_unix_epoch(Duration::from_secs(0)),
            )
            .expect("certificate is accepted provisionally");

        let captured = inspector.take().expect("failed certificate was captured");
        assert_eq!(captured.der, der.as_ref());
        assert!(captured.validation_error.contains("certificate"));
        assert!(inspector.take().is_none(), "capture is consumed once");
    }

    #[test]
    fn signature_schemes_are_delegated_to_the_strict_verifier() {
        let verifier = InspectingVerifier {
            inner: Arc::new(RejectingVerifier),
            inspector: CertificateInspector::new(),
        };
        assert_eq!(
            verifier.supported_verify_schemes(),
            vec![SignatureScheme::ED25519],
            "the provisional accept must not widen accepted signature schemes"
        );
    }
}