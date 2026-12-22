// SPDX-License-Identifier: EPL-2.0
//! The only exports from local key generation are a CSR and public hashes.
//! Never extract a caller-provided archive into a privileged directory.
use super::*;
const SCHEMA: &str = "yofc.agent.certificate-request.v1";
pub const BUNDLE: &str = "/etc/kura-management-agent/legacy-identity.tar";
pub struct Credentials {
    pub ca: Vec<u8>,
    pub cert: Vec<u8>,
    pub key: Zeroizing<Vec<u8>>,
}
pub struct Request {
    pub id: String,
    pub digest: String,
    pub key: Zeroizing<Vec<u8>>,
}
pub fn fingerprint(pem: &[u8]) -> Result<String> {
    use base64::{Engine, engine::general_purpose::STANDARD};
    let lines = std::str::from_utf8(pem)?
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect::<Vec<_>>();
    ensure!(
        lines.len() >= 3
            && lines[0] == "-----BEGIN CERTIFICATE-----"
            && lines.last() == Some(&"-----END CERTIFICATE-----"),
        "expected one public certificate"
    );
    let der = STANDARD.decode(lines[1..lines.len() - 1].join(""))?;
    ensure!(!der.is_empty(), "empty certificate");
    Ok(sha(der))
}
impl Credentials {
    pub fn from_files(ca: &Path, certificate: &Path, key: &Path) -> Result<Self> {
        Ok(Self {
            ca: read(ca, MAX_RECORD)?,
            cert: read(certificate, MAX_RECORD)?,
            key: Zeroizing::new(private(key)?),
        })
    }
    pub fn verify(&self) -> Result<()> {
        let dir = tempfile::Builder::new()
            .prefix("agent-verify-")
            .tempdir_in("/run")?;
        let root = dir.path().join("ca.pem");
        create(&root, &self.ca)?;
        run(
            cmd("/usr/bin/openssl")
                .args(["verify", "-purpose", "sslclient", "-CAfile"])
                .arg(root),
            &self.cert,
            4096,
            30,
        )?;
        let public = openssl(&["x509", "-pubkey", "-noout"], &self.cert)?;
        ensure!(
            public == openssl(&["pkey", "-pubout"], &self.key)?,
            "certificate and private key do not match"
        );
        Ok(())
    }
    pub fn signed_digest(&self, csr: &str, endpoint: &str) -> Result<String> {
        Ok(sha(serde_json::to_vec(&json!([
            csr,
            endpoint,
            fingerprint(&self.ca)?,
            fingerprint(&self.cert)?
        ]))?))
    }
}
pub struct Bundle {
    pub manifest: Json,
    pub credentials: Credentials,
    pub digest: String,
}
impl Bundle {
    pub fn parse(raw: &[u8]) -> Result<Self> {
        ensure!(raw.len() <= MAX_RECORD, "oversized identity bundle");
        let mut archive = tar::Archive::new(raw);
        let mut items = BTreeMap::new();
        for entry in archive.entries()?.raw(true) {
            let item = entry?;
            let n = std::str::from_utf8(&item.path_bytes())?.to_owned();
            let limit = match n.as_str() {
                "manifest.json" => 16384,
                "ca.pem" | "agent.pem" | "agent.key" => 65536,
                _ => bail!("unexpected identity bundle member"),
            };
            ensure!(
                item.header().entry_type().is_file()
                    && item.size() <= limit
                    && !items.contains_key(&n),
                "invalid identity bundle member"
            );
            let mut value = Zeroizing::new(vec![]);
            item.take(limit + 1).read_to_end(&mut value)?;
            items.insert(n, value);
        }
        ensure!(items.len() == 4, "incomplete identity bundle");
        let manifest = decode(&*items["manifest.json"])?;
        ensure!(
            manifest["schemaVersion"] == 1,
            "unsupported identity bundle"
        );
        let id = gateway(field(&manifest, "gatewayId")?)?;
        match field(&manifest, "purpose")? {
            "identity" => {
                identity(field(&manifest, "endpoint")?, id, "1")?;
            }
            "rotation" => assert_digest(&manifest, "previousCertificateSha256")?,
            _ => bail!("invalid identity bundle purpose"),
        }
        if !manifest["previousCertificateSha256"].is_null() {
            assert_digest(&manifest, "previousCertificateSha256")?;
        }
        ensure!(
            fingerprint(&items["ca.pem"])? == manifest["caFingerprint"]
                && fingerprint(&items["agent.pem"])? == manifest["certificateFingerprint"],
            "identity bundle certificates differ"
        );
        let credentials = Credentials {
            ca: items["ca.pem"].to_vec(),
            cert: items["agent.pem"].to_vec(),
            key: items.remove("agent.key").context("missing key")?,
        };
        Ok(Self {
            manifest,
            credentials,
            digest: sha(raw),
        })
    }
    pub fn retained() -> Result<Self> {
        let bundle = Self::parse(&Zeroizing::new(raw_bounded(BUNDLE, MAX_RECORD)?))?;
        ensure!(
            bundle.manifest["purpose"] == "identity",
            "local identity bundle required"
        );
        Ok(bundle)
    }
    pub fn public(&self) -> Json {
        let v = &self.manifest;
        json!({"gatewayId":v["gatewayId"],"endpoint":v["endpoint"],"fingerprint":v["certificateFingerprint"],
            "caFingerprint":v["caFingerprint"],"bundleSha256":self.digest})
    }
}
fn generate(id: &str) -> Result<(Zeroizing<Vec<u8>>, Vec<u8>, Json)> {
    gateway(id)?;
    let key = Zeroizing::new(openssl(
        &[
            "genpkey",
            "-algorithm",
            "EC",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-pkeyopt",
            "ec_param_enc:named_curve",
        ],
        &[],
    )?);
    let csr = openssl(
        &[
            "req",
            "-new",
            "-sha256",
            "-key",
            "/dev/stdin",
            "-subj",
            &format!("/CN={id}"),
        ],
        &key,
    )?;
    let public = openssl(&["pkey", "-pubout"], &key)?;
    let meta = json!({"schema":SCHEMA,"gatewayId":id,"publicKeySha256":sha(public),"createdAtUnixMs":SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis()});
    Ok((key, csr, meta))
}
pub fn csr(id: &str, output: &Path) -> Result<()> {
    host::stopped(SERVICE)?;
    ensure!(
        !exists(SETTINGS)? || !settings()?.contains_key(END),
        "rotate the existing identity instead"
    );
    ensure!(
        !exists(data("enrollment"))? && !exists(output)? && !exists(REQUESTS)?,
        "retain original enrollment, request and export"
    );
    let parent = output
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let folder = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(parent)?;
    let before = folder.metadata()?;
    let (key, csr, meta) = generate(id)?;
    if !exists(DATA)? {
        mkdir(DATA)?;
    }
    fs::DirBuilder::new().mode(0o700).create(REQUESTS)?;
    sync(DATA)?;
    let dir = Path::new(REQUESTS);
    create(dir.join("agent.key"), &*key)?;
    create(dir.join("request.csr"), &csr)?;
    save(dir.join("pending.json"), &meta)?;
    let now = fs::symlink_metadata(parent)?;
    ensure!(
        now.is_dir() && (now.dev(), now.ino()) == (before.dev(), before.ino()),
        "CSR export directory changed"
    );
    let path = Path::new("/proc/self/fd")
        .join(folder.as_raw_fd().to_string())
        .join(output.file_name().context("missing CSR export name")?);
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    file.write_all(&csr)?;
    file.set_permissions(fs::Permissions::from_mode(0o644))?;
    file.sync_all()?;
    folder.sync_all()?;
    println!(
        "Certificate request written to {}\nPublic key SHA-256 {}",
        output.display(),
        field(&meta, "publicKeySha256")?
    );
    Ok(())
}
pub fn retained() -> Result<Request> {
    let dir = Path::new(REQUESTS);
    let v = decode(raw_bounded(dir.join("pending.json"), 4096)?)?;
    ensure!(v["schema"] == SCHEMA, "original local CSR required");
    let id = gateway(field(&v, "gatewayId")?)?;
    let path = dir.join("request.csr");
    let mode = fs::symlink_metadata(&path)?.mode() & 0o7777;
    ensure!(matches!(mode, 0o600 | 0o644), "unsafe CSR");
    let csr = host::asset(path, mode, 16384)?;
    let key = Zeroizing::new(raw_bounded(dir.join("agent.key"), 65536)?);
    verify_request(&v, &key, &csr)?;
    Ok(Request {
        id: id.into(),
        digest: sha(&csr),
        key,
    })
}
fn verify_request(v: &Json, key: &[u8], csr: &[u8]) -> Result<()> {
    let public = openssl(&["req", "-pubkey", "-noout"], csr)?;
    ensure!(
        v["publicKeySha256"] == sha(&public) && public == openssl(&["pkey", "-pubout"], key)?,
        "pending CSR no longer matches local key"
    );
    Ok(())
}
use std::os::unix::fs::DirBuilderExt;
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn local_request_is_bound_to_retained_key() {
        let (key, csr, meta) = generate("gw-1").unwrap();
        verify_request(&meta, &key, &csr).unwrap();
        let other = generate("gw-2").unwrap();
        assert!(verify_request(&meta, &other.0, &csr).is_err());
        assert!(generate("bad/subject").is_err());
    }
    #[test]
    fn bundle_has_no_extractable_paths_or_secrets_in_preview() {
        let cert = b"-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----\n";
        let hash = fingerprint(cert).unwrap();
        let mf=encode(&json!({"schemaVersion":1,"purpose":"identity","endpoint":"https://host","gatewayId":"gw","caFingerprint":hash,"certificateFingerprint":hash})).unwrap();
        for extra in [
            None,
            Some("agent.key"),
            Some("other"),
            Some("folder/agent.key"),
        ] {
            let mut builder = tar::Builder::new(vec![]);
            let entries = [
                ("manifest.json", mf.as_slice()),
                ("ca.pem", cert.as_slice()),
                ("agent.pem", cert.as_slice()),
                ("agent.key", b"secret".as_slice()),
            ];
            for (p, bytes) in entries
                .into_iter()
                .chain(extra.map(|n| (n, b"x".as_slice())))
            {
                let mut h = tar::Header::new_ustar();
                h.set_size(bytes.len() as u64);
                h.set_cksum();
                builder.append_data(&mut h, p, bytes).unwrap();
            }
            let parsed = Bundle::parse(&builder.into_inner().unwrap());
            if extra.is_none() {
                assert!(!parsed.unwrap().public().to_string().contains("secret"));
            } else {
                assert!(parsed.is_err());
            }
        }
        assert!(fingerprint(&[cert.as_slice(), cert.as_slice()].concat()).is_err());
    }
}
