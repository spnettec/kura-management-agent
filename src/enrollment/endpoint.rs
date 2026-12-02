//! Prove continuity of the currently trusted center before publishing a new hostname.
use super::{Secret, Store, crypto, own, present};
use anyhow::{Context, Result, ensure};
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::server::ParsedCertificate;
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, Error, RootCertStore, SignatureScheme,
};
use serde_json::{Value, json};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

fn key_digest(leaf: &CertificateDer<'_>) -> Result<String, Error> {
    let certificate = ParsedCertificate::try_from(leaf)?;
    Ok(crate::durable::hash(
        certificate.subject_public_key_info().as_ref(),
    ))
}

#[derive(Debug)]
struct SameServerKey {
    webpki: Arc<WebPkiServerVerifier>,
    sha256: String,
}

impl ServerCertVerifier for SameServerKey {
    fn verify_server_cert(
        &self,
        leaf: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        name: &ServerName<'_>,
        ocsp: &[u8],
        time: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let verified = self
            .webpki
            .verify_server_cert(leaf, intermediates, name, ocsp, time)?;
        if key_digest(leaf)? != self.sha256 {
            return Err(Error::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ));
        }
        Ok(verified)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        sig: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.webpki.verify_tls12_signature(message, cert, sig)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        sig: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.webpki.verify_tls13_signature(message, cert, sig)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.webpki.supported_verify_schemes()
    }
}

async fn inspect_peer(
    address: &str,
    verifier: Arc<dyn ServerCertVerifier>,
    config: &crate::transport::Config,
) -> Result<String> {
    let host = crate::runtime_identity::endpoint_host(address)?;
    let host = host.trim_matches(['[', ']']);
    let name = ServerName::try_from(host.to_owned())?;
    let endpoint = tonic::transport::Endpoint::from_shared(address.to_owned())?;
    let port = endpoint.uri().port_u16().unwrap_or(443);
    let chain = own(Path::new(&config.cert), 65536)?;
    let chain = CertificateDer::pem_slice_iter(&chain).collect::<Result<Vec<_>, _>>()?;
    let key = Secret(own(Path::new(&config.key), 65536)?);
    let normalized = Secret(crypto::tls_private_key(&key.0)?);
    let key = PrivateKeyDer::from_pem_slice(&normalized.0)?;
    let mut tls =
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()?
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_client_auth_cert(chain, key)?;
    tls.alpn_protocols = vec![b"h2".to_vec()];
    let connector = TlsConnector::from(Arc::new(tls));
    let stream = tokio::time::timeout(Duration::from_secs(8), async {
        let tcp = TcpStream::connect((host, port)).await?;
        connector.connect(name, tcp).await
    })
    .await
    .context("TLS authority proof timed out")??;
    let session = stream.get_ref().1;
    ensure!(
        session.alpn_protocol() == Some(b"h2"),
        "Center gRPC TLS authority required"
    );
    let leaf = session
        .peer_certificates()
        .and_then(|chain| chain.first())
        .context("Missing peer certificate")?;
    Ok(key_digest(leaf)?)
}

pub(crate) async fn verify_transport_authority(current: &str, target: &str) -> Result<Value> {
    let (root, kura_uid) = crate::runtime_identity::retained_enrollment_scope()?;
    let store = Store {
        root: root.into(),
        grant: None,
        kura_uid,
        native_reader: None,
    };
    ensure!(
        !present(&store.pending())? && !store.renewal_blocked()?,
        "Unsettled native identity"
    );
    let decision: Value =
        serde_json::from_slice(&own(&root.join("remote-management.json"), 8192)?)?;
    ensure!(
        decision.get("enabled").and_then(Value::as_bool) == Some(false),
        "Remote channel must be off"
    );
    let config = store
        .load("")?
        .context("Original native identity required")?;
    ensure!(
        config.endpoint == current,
        "Original effective transport endpoint changed"
    );
    let ca = own(Path::new(&config.ca), 65536)?;
    let mut roots = RootCertStore::empty();
    for certificate in CertificateDer::pem_slice_iter(&ca) {
        roots.add(certificate?)?;
    }
    let webpki = WebPkiServerVerifier::builder_with_provider(
        Arc::new(roots),
        Arc::new(rustls::crypto::ring::default_provider()),
    )
    .build()?;
    let sha256 = inspect_peer(current, webpki.clone(), &config)
        .await
        .context("Current center TLS proof failed")?;
    // The target presents and proves the same server key before rustls sends the gateway certificate.
    let pinned = Arc::new(SameServerKey {
        webpki,
        sha256: sha256.clone(),
    });
    inspect_peer(target, pinned, &config)
        .await
        .context("Proposed center TLS proof failed")?;
    Ok(json!({"currentEndpoint":current, "targetEndpoint":target, "serverKeySha256":sha256}))
}
