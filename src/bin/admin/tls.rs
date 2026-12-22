// SPDX-License-Identifier: EPL-2.0
//! Verified point-to-point TLS. No redirects, ambient proxies, ambient trust
//! roots or registration credentials in the bootstrap request.
use super::common::*;
use http_body_util::{BodyExt, Full, Limited};
use hyper::{Request, body::Bytes, client::conn::http1};
use hyper_util::rt::TokioIo;
use rustls::{
    ClientConfig, RootCertStore,
    pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject},
};
use std::sync::Arc;
use tokio::net::TcpStream;
use tokio_rustls::{TlsConnector, client::TlsStream};

pub fn authority(origin: &str, explicit: bool) -> Result<(&str, &str, u16)> {
    let expected = "expected HTTPS origin without credentials or path";
    let raw = origin.strip_prefix("https://").context(expected)?;
    let authority = if explicit {
        raw.strip_suffix('/').unwrap_or(raw)
    } else {
        raw
    };
    ensure!(
        authority.len() <= 300
            && authority
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b".-:[]".contains(&c)),
        "{expected}"
    );
    let a = authority
        .parse::<hyper::http::uri::Authority>()
        .context(expected)?;
    let host = authority.get(..a.host().len()).context(expected)?;
    let host = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    ServerName::try_from(host).map_err(|_| anyhow::anyhow!(expected))?;
    let port = if authority == a.host() && !explicit {
        443
    } else {
        a.port_u16().filter(|v| *v > 0).context(expected)?
    };
    Ok((authority, host, port))
}
pub fn roots(ca: &[u8]) -> Result<RootCertStore> {
    let mut roots = RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(ca) {
        roots.add(cert?)?
    }
    ensure!(!roots.is_empty(), "no CA certificates");
    Ok(roots)
}
pub fn fingerprint(cert: &[u8]) -> Result<String> {
    Ok(sha(CertificateDer::from_pem_slice(cert)?))
}
async fn connect(
    origin: &str,
    ca: &[u8],
    identity: Option<(&[u8], &[u8])>,
) -> Result<TlsStream<TcpStream>> {
    let (_, host, port) = authority(origin, identity.is_some())?;
    let server = ServerName::try_from(host.to_string())?;
    let builder =
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots(ca)?);
    let config = if let Some((cert, key)) = identity {
        let chain =
            CertificateDer::pem_slice_iter(cert).collect::<std::result::Result<Vec<_>, _>>()?;
        let key = PrivateKeyDer::from_pem_slice(key)?;
        let mut config = builder.with_client_auth_cert(chain, key)?;
        config.alpn_protocols = vec![b"h2".to_vec()];
        config
    } else {
        builder.with_no_client_auth()
    };
    let tcp = TcpStream::connect((host, port)).await?;
    let conn = TlsConnector::from(Arc::new(config))
        .connect(server, tcp)
        .await?;
    if identity.is_some() {
        ensure!(
            conn.get_ref().1.alpn_protocol() == Some(b"h2"),
            "expected gRPC center"
        )
    }
    Ok(conn)
}
pub fn probe(endpoint: &str, ca: &[u8], cert: &[u8], key: &[u8]) -> Result<()> {
    bounded(10, async {
        connect(endpoint, ca, Some((cert, key))).await?;
        Ok(())
    })
}
pub fn post(origin: &str, ca: &[u8], action: &str, mut data: Json) -> Result<Json> {
    let (host, _, _) = authority(origin, false)?;
    ensure!(matches!(action, "redeem" | "leave"), "invalid operation");
    bounded(if action == "leave" { 3 } else { 20 }, async {
        let tls = connect(origin, ca, None).await?;
        if action == "redeem" {
            data["ip"] = json!(tls.get_ref().0.local_addr()?.ip().to_string())
        }
        let (mut client, conn) = http1::handshake(TokioIo::new(tls)).await?;
        tokio::spawn(conn);
        let req = Request::post(format!("/api/v1/join/{action}"))
            .header("Host", host)
            .header("Content-Type", "application/json")
            .header("Connection", "close")
            .body(Full::new(Bytes::from(serde_json::to_vec(&data)?)))?;
        let reply = client.send_request(req).await?;
        match reply.status().as_u16() {
            200 => {}
            403 => bail!("Invalid, disabled, expired or used authorization key."),
            409 => bail!("Retry the original registration key."),
            429 => bail!("Center busy. Retry the same key."),
            code => bail!("Registration failed (HTTP {code}). Retry the original operation."),
        }
        let body = Limited::new(reply.into_body(), 65536)
            .collect()
            .await
            .map_err(|_| anyhow::anyhow!("invalid response body"))?
            .to_bytes();
        decode(body)
    })
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_authority_and_alpn_endpoint() {
        assert_eq!(
            authority("https://[::1]:18444/", true).unwrap(),
            ("[::1]:18444", "::1", 18444)
        );
        assert_eq!(authority("https://center:443", true).unwrap().2, 443);
        assert_eq!(authority("https://center", false).unwrap().2, 443);
        for invalid in [
            "https://center",
            "https://a:0",
            "https://x:70001",
            "http://host:123",
            "https://a@b:4",
            "https://a:3?",
            "https://a:3//",
            "https://a:1#foo",
            "https://a:",
            "https://:443",
        ] {
            assert!(authority(invalid, true).is_err(), "{invalid}");
        }
        assert!(roots(b"junk").is_err());
    }
}
