// SPDX-License-Identifier: EPL-2.0
//! Compatibility controller for installations that predate the dedicated
//! Agent UID. It cannot adopt a native profile or a different center.
use super::*;
use host::{LEGACY as DIR, OLD_STATE as DATA, OLD_UNIT as SERVICE};
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;
const SETTINGS: &str = "/etc/kura-management-agent/agent.env";
const DECISION: &str = "/var/lib/kura-management-agent/remote-management.json";
const MANAGED: &str = "/var/lib/kura-management-agent/enrollment/identity.json";
const SIGNER: &str = "/etc/kura-management-agent/transfer-signer.pem";
const TRUST: &str = "/etc/kura-management-agent/ca.pem";
const CERT: &str = "/etc/kura-management-agent/agent.pem";
const KEY: &str = "/etc/kura-management-agent/agent.key";
const INSTALLING: &str = "/etc/kura-management-agent/.identity-installing";
const TRANSFERRING: &str = "/etc/kura-management-agent/.identity-transferring";
const BACKUP: &str = "/etc/kura-management-agent/local-enrollment-before.env";
const REQUESTS: &str = "/var/lib/kura-management-agent/certificate-requests";
const ENROLLMENT: &str = "/etc/kura-management-agent/enrollment-reader-grant.json";
const AUTH: &str = "/var/lib/kura-management-agent/local-authorizations";
const PENDING_AUTH: &str = "/etc/kura-management-agent/.local-authorization-installing";
const CONTROL: &str = "/etc/kura-management-agent/.system-control-installing";
const MARK: &str = "/var/lib/kura-management-agent/.package-v1";
const FIREWALL: &str = "kura-management-firewall-boot.service";
const FENCE: &str = "kura-management-nm-fence@.service";
const FENCE_SOCKET: &str = "kura-management-nm-fence-reader.socket";
const SOCKET: &str = "/run/kura-management-enrollment-reader.sock";
const LOCAL: &str = "AGENT_KURA_UID";
const END: &str = "AGENT_CONSOLE_ENDPOINT";
const ID: &str = "AGENT_GATEWAY_ID";
const GENERATION: &str = "AGENT_BINDING_GENERATION";
const UNSET: &str = "4294967295";
const BINDING: [&str; 6] = [END, ID, GENERATION, "AGENT_CA", "AGENT_CERT", "AGENT_KEY"];
const ROOT_KEYS: [&str; 3] = ["AGENT_STATE_DB", "AGENT_SOCKET", "AGENT_ADMIN_UID"];
type Settings = BTreeMap<String, String>;
fn etc(name: &str) -> PathBuf {
    Path::new(DIR).join(name)
}
fn data(name: &str) -> PathBuf {
    Path::new(DATA).join(name)
}
fn epoch() -> Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}
fn openssl(args: &[&str], input: &[u8]) -> Result<Vec<u8>> {
    run(cmd("/usr/bin/openssl").args(args), input, MAX_RECORD, 60)
}
fn input(path: &Path, secret: bool, max: usize) -> Result<Vec<u8>> {
    read_stable(path, max, |m| {
        ensure!(
            m.is_file() && m.nlink() == 1 && m.mode() & if secret { 0o7077 } else { 0o7022 } == 0,
            "unsafe identity input"
        );
        Ok(())
    })
}
fn operator(value: &str) -> Result<&str> {
    ensure!(
        (1..=128).contains(&value.chars().count()) && !value.contains(['\n', '\r', '\0']),
        "invalid operator name"
    );
    Ok(value)
}
fn bounded_generation(value: &str) -> Result<u64> {
    ensure!(
        (1..=18).contains(&value.len())
            && !value.starts_with('0')
            && value.bytes().all(|c| c.is_ascii_digit()),
        "invalid binding generation"
    );
    Ok(value.parse()?)
}
fn gateway(id: &str) -> Result<&str> {
    ensure!(
        (1..=128).contains(&id.len())
            && id.as_bytes()[0].is_ascii_alphanumeric()
            && id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b)),
        "invalid gateway identifier"
    );
    Ok(id)
}
fn spki(pem: &[u8]) -> Result<Vec<u8>> {
    use base64::{Engine, engine::general_purpose::STANDARD};
    ensure!(pem.len() <= 1024, "oversized transfer signer");
    let lines = std::str::from_utf8(pem)?
        .lines()
        .filter(|l| !l.trim().is_empty())
        .collect::<Vec<_>>();
    ensure!(
        lines.len() >= 3
            && lines[0] == "-----BEGIN PUBLIC KEY-----"
            && lines.last() == Some(&"-----END PUBLIC KEY-----"),
        "public Ed25519 key required"
    );
    let bytes = STANDARD.decode(lines[1..lines.len() - 1].join(""))?;
    ensure!(
        bytes.len() == 44
            && bytes.starts_with(&[
                0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00
            ]),
        "public Ed25519 key required"
    );
    Ok(bytes)
}
fn public_key(path: &Path) -> Result<Vec<u8>> {
    let raw = read_stable(path, 1024, |m| {
        ensure!(
            m.uid() == 0 && m.is_file() && m.nlink() == 1 && m.mode() & 0o7022 == 0,
            "unsafe transfer signer"
        );
        Ok(())
    })?;
    spki(&raw)?;
    Ok(raw)
}
fn parse(raw: &[u8]) -> Result<Settings> {
    let mut map = Settings::new();
    for line in std::str::from_utf8(raw)?
        .lines()
        .filter(|v| !v.is_empty() && !v.starts_with('#'))
    {
        let (key, value) = line.split_once('=').context("invalid Agent setting")?;
        ensure!(
            !key.is_empty()
                && key.bytes().all(|c| c.is_ascii_uppercase() || c == b'_')
                && !value.contains(['\0', '\r'])
                && map.insert(key.into(), value.into()).is_none(),
            "duplicate or invalid Agent setting"
        );
    }
    Ok(map)
}
fn serialize(map: &Settings) -> String {
    map.iter().map(|(k, v)| format!("{k}={v}\n")).collect()
}
fn settings() -> Result<Settings> {
    parse(&private(SETTINGS)?)
}
fn value<'a>(map: &'a Settings, key: &str) -> Result<&'a str> {
    map.get(key)
        .map(String::as_str)
        .with_context(|| format!("required setting {key}"))
}
fn local() -> Settings {
    Settings::from([
        ("AGENT_STATE_DB".into(), format!("{DATA}/results.sqlite")),
        (
            "AGENT_SOCKET".into(),
            "/run/kura-management-agent/control.sock".into(),
        ),
        (LOCAL.into(), UNSET.into()),
        ("AGENT_ADMIN_UID".into(), "0".into()),
        ("AGENT_KURA_NETWORK_INTERFACES".into(), String::new()),
        ("AGENT_NETWORK_INTERFACES".into(), String::new()),
        ("AGENT_NETWORK_ALLOW_VIRTUAL_FIXTURE".into(), "0".into()),
        ("AGENT_FIREWALL_WRITE".into(), "0".into()),
        ("AGENT_REMOTE_ENABLED".into(), "0".into()),
        ("AGENT_SYSTEM_CONTROL_REMOTE".into(), "0".into()),
        ("AGENT_KURA_REMOTE_MANAGEMENT".into(), "0".into()),
        ("RUST_LOG".into(), "info".into()),
    ])
}
fn identity(endpoint: &str, id: &str, generation: &str) -> Result<Settings> {
    tls::authority(endpoint.strip_suffix('/').unwrap_or(endpoint), false)?;
    gateway(id)?;
    bounded_generation(generation)?;
    let mut settings = local();
    for (k, v) in BINDING
        .into_iter()
        .zip([endpoint, id, generation, TRUST, CERT, KEY])
    {
        settings.insert(k.into(), v.into());
    }
    Ok(settings)
}
fn paths(settings: &Settings, expected: &Settings, bound: bool) -> Result<()> {
    for key in ROOT_KEYS {
        ensure!(
            settings.get(key) == expected.get(key),
            "unexpected Agent state or socket"
        );
    }
    if bound {
        for key in ["AGENT_CA", "AGENT_CERT", "AGENT_KEY"] {
            ensure!(
                settings.get(key) == expected.get(key),
                "unexpected identity path"
            );
            let _key = Zeroizing::new(private(&expected[key])?);
        }
    }
    Ok(())
}
fn unbound() -> Result<()> {
    no_paths(&[
        BACKUP,
        "/etc/kura-management-agent/.local-enrollment-before.env.record-new",
    ])
}
fn remote(map: &Settings, bound: bool, required: bool) -> Result<()> {
    for k in [
        "AGENT_REMOTE_ENABLED",
        "AGENT_KURA_REMOTE_MANAGEMENT",
        "AGENT_SYSTEM_CONTROL_REMOTE",
    ] {
        ensure!(
            map.get(k).is_none_or(|v| matches!(v.as_str(), "0" | "1")),
            "remote settings require 0 or 1"
        );
    }
    if exists(DECISION)? {
        let d = decode(state_bytes(DECISION, 4096)?)?;
        keys(&d, &["version", "revision", "actor", "enabled"])?;
        uuid(field(&d, "revision")?)?;
        ensure!(
            d["version"] == 1
                && d["actor"].is_string()
                && d["enabled"].is_boolean()
                && (bound || d["enabled"] == false),
            "invalid remote decision"
        );
    } else {
        ensure!(
            !bound || !required || map.contains_key("AGENT_REMOTE_ENABLED"),
            "migrate remote control explicitly"
        );
    }
    ensure!(
        bound || map.get("AGENT_REMOTE_ENABLED").is_none_or(|s| s == "0"),
        "remote management requires a bound identity"
    );
    Ok(())
}
fn raw_bounded(path: impl AsRef<Path>, limit: usize) -> Result<Vec<u8>> {
    host::asset(path, 0o600, limit)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn settings_preserve_local_permissions_and_reject_duplicates() {
        let local = local();
        assert_eq!(parse(serialize(&local).as_bytes()).unwrap(), local);
        for bad in ["A=1\nA=2", "A=\0", "a=1", "=2", "A", "A=1\rB=1"] {
            assert!(parse(bad.as_bytes()).is_err())
        }
        assert_eq!(parse(b"# note\nA=one=two\n").unwrap()["A"], "one=two");
        assert_eq!(local[LOCAL], UNSET);
    }
    #[test]
    fn identity_only_accepts_https_origin_and_positive_generation() {
        for e in ["https://localhost", "https://[::1]:18444/"] {
            identity(e, "gw-1", "1").unwrap();
        }
        for e in [
            "http://localhost",
            "https://host:0",
            "https://user@host",
            "https://host/x",
            "https://host//",
        ] {
            assert!(identity(e, "gw-1", "1").is_err())
        }
        for v in ["0", "01", "-1", "1000000000000000000"] {
            assert!(bounded_generation(v).is_err())
        }
    }
    #[test]
    fn transfer_signer_cannot_contain_private_key_material() {
        for raw in [
            b"-----BEGIN PRIVATE KEY-----\nAQ==\n-----END PRIVATE KEY-----".as_slice(),
            b"-----BEGIN PUBLIC KEY-----\nAQ==\n-----END PUBLIC KEY-----",
        ] {
            assert!(spki(raw).is_err());
        }
        let pem = openssl(&["genpkey", "-algorithm", "ED25519"], b"").unwrap();
        assert!(spki(&pem).is_err());
        assert_eq!(
            spki(&openssl(&["pkey", "-pubout"], &pem).unwrap())
                .unwrap()
                .len(),
            44
        );
    }
}
mod auth;
mod credentials;
mod evidence;
mod imports;
mod writer;
fn state_bytes(path: impl AsRef<Path>, limit: usize) -> Result<Vec<u8>> {
    let group = fs::symlink_metadata(DATA)?.gid();
    host::parents(&path)?;
    read_stable(path, limit, |m| {
        ensure!(
            m.uid() == 0 && (m.gid() == 0 || m.gid() == group) && m.mode() & 0o7777 == 0o600,
            "unsafe retained Agent record"
        );
        Ok(())
    })
}
mod fence;
pub mod package;
mod rotate;
mod token;
