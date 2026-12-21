//! Shared, read-only identity and remote switch for Agent companions.
use anyhow::{Result, ensure};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
    time::Duration,
};
use tonic::transport::{Certificate, ClientTlsConfig, Endpoint, Identity};
use uuid::Uuid;
const PAIR: &str = "/etc/yofc-agent-pair";
pub(super) const STATE: &str = "/var/lib/kura-management-agent-runtime";
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Pair {
    initialization_id: Uuid,
    gateway: String,
    endpoint: String,
    ca_sha256: String,
    cert_sha256: String,
    key_sha256: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Switch {
    version: u32,
    revision: Uuid,
    enabled: bool,
    #[serde(rename = "actor")]
    _actor: String,
}

fn read_file(path: &Path, uid: u32, mode: u32) -> Result<Vec<u8>> {
    let f = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let m = f.metadata()?;
    ensure!(
        m.is_file()
            && m.nlink() == 1
            && m.uid() == uid
            && m.mode() & 0o7777 == mode
            && m.len() <= 65536,
        "file identity"
    );
    let mut buf = Vec::new();
    f.take(65537).read_to_end(&mut buf)?;
    ensure!(buf.len() <= 65536, "file too large");
    Ok(buf)
}
pub(super) fn enabled(state: &Path) -> Result<Uuid> {
    for pending in [
        "remote-management-pending.json",
        "remote-management-resolution.json",
    ] {
        ensure!(
            matches!(fs::symlink_metadata(state.join(pending)), Err(e) if e.kind()==std::io::ErrorKind::NotFound),
            "pending"
        );
    }
    let s: Switch = serde_json::from_slice(&read_file(
        &state.join("remote-management.json"),
        unsafe { libc::geteuid() },
        0o600,
    )?)?;
    ensure!(s.version == 1 && s.enabled, "disabled");
    Ok(s.revision)
}
pub(super) fn identity() -> Result<(String, Endpoint)> {
    let dir = Path::new(PAIR);
    let m = fs::symlink_metadata(dir)?;
    ensure!(
        m.is_dir() && m.uid() == 0 && m.mode() & 0o7777 == 0o750,
        "pair directory"
    );
    let pair: Pair = serde_json::from_slice(&read_file(&dir.join("pair.json"), 0, 0o644)?)?;
    let proof: serde_json::Value = serde_json::from_slice(&read_file(
        Path::new("/etc/kura-management-runtime/continuity.json"),
        0,
        0o644,
    )?)?;
    ensure!(
        proof["operationId"] == pair.initialization_id.to_string()
            && proof["schemaVersion"] == 1
            && pair.endpoint.starts_with("https://")
            && (1..=128).contains(&pair.gateway.len())
            && pair
                .gateway
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b)),
        "invalid pair"
    );
    let checked = |name: &str, uid, mode, digest: &str| -> Result<Vec<u8>> {
        let buf = read_file(&dir.join(name), uid, mode)?;
        ensure!(
            format!("{:x}", Sha256::digest(&buf)) == digest,
            "changed pair"
        );
        Ok(buf)
    };
    let ca = checked("ca.pem", 0, 0o644, &pair.ca_sha256)?;
    let cert = checked("client.pem", 0, 0o644, &pair.cert_sha256)?;
    let key = checked(
        "client.key",
        unsafe { libc::geteuid() },
        0o400,
        &pair.key_sha256,
    )?;
    let tls = ClientTlsConfig::new()
        .ca_certificate(Certificate::from_pem(ca))
        .identity(Identity::from_pem(cert, key));
    Ok((
        pair.gateway,
        Endpoint::from_shared(pair.endpoint)?
            .tls_config(tls)?
            .connect_timeout(Duration::from_secs(5)),
    ))
}
