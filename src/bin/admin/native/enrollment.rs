// SPDX-License-Identifier: EPL-2.0
//! Re-inspect committed candidate bytes. Never manufacture a missing receipt,
//! adopt a pending identity, or run a renewal as part of code maintenance.
use super::*;
use assets::{Capture, Scope};
use base64::{Engine, engine::general_purpose::STANDARD};
use zeroize::Zeroizing;
const BASE: &str = "/var/lib/kura-management-agent-runtime/enrollment";
pub const ACTIVE: &str = "/var/lib/kura-management-agent-runtime/enrollment/identity.json";
pub const PENDING_ID: &str =
    "/var/lib/kura-management-agent-runtime/identity-enrollment-pending.json";
const ORIGINAL: [&str; 5] = [
    "private.pk8",
    "public.der",
    "request.pem",
    "gateway.id",
    "complete",
];
const CERTS: [&str; 5] = [
    "client-chain.pem",
    "issuer-ca.pem",
    "console-ca.pem",
    "manifest.json",
    "complete",
];
pub fn source(local: &Json) -> Result<PathBuf> {
    let home = Path::new("/opt/eclipse/kura");
    host::parents(home)?;
    let st = fs::symlink_metadata(home)?;
    let path = if st.file_type().is_symlink() {
        let target = fs::read_link(home)?;
        let raw = target.to_str().context("unexpected Core path")?;
        let name = raw.strip_prefix("/opt/eclipse/").unwrap_or(raw);
        ensure!(
            st.uid() == 0
                && st.gid() == 0
                && st.nlink() == 1
                && name.starts_with("kura_")
                && name.len() > 5
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._+~:-".contains(&b)),
            "unsafe versioned Core home"
        );
        Path::new("/opt/eclipse").join(name)
    } else {
        home.to_owned()
    };
    let data = path.join("data");
    host::parents(&data)?;
    let root = data.join("management-enrollment");
    for path in [&data, &root] {
        if exists(path)? {
            check_dir(
                path,
                grant::uid(local, "kuraUid")?,
                grant::uid(local, "kuraGid")?,
                0o700,
            )?;
        }
    }
    Ok(root)
}
pub fn stopped(local: &Json, retained: bool) -> Result<()> {
    host::stopped(UNIT)?;
    host::stopped(CORE)?;
    if host::systemd() {
        for name in [profile::READ_SOCKET, profile::RELAY_SOCKET] {
            let p = host::properties(name, "ActiveState,NConnections")?;
            ensure!(
                p.len() == 2
                    && host::prop(&p, "ActiveState") == "inactive"
                    && host::prop(&p, "NConnections") == "0",
                "stop and drain {name}"
            );
        }
    }
    ensure!(
        retained || !exists(source(local)?)?,
        "retained enrollment requires joint maintenance"
    );
    Ok(())
}
pub fn gateway(name: &str) -> bool {
    (1..=128).contains(&name.len())
        && name.as_bytes()[0].is_ascii_alphanumeric()
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_.-".contains(&c))
}
pub fn validate_receipt(v: &Json, uid: u32, renewed: bool) -> Result<()> {
    let fields = &[
        "schema",
        "candidateId",
        "requestId",
        "stageSha256",
        "material",
        "bindingGeneration",
        "sourceUid",
        "actor",
        "operator",
        "acceptedAtUnixMs",
    ];
    let generation = v["bindingGeneration"]
        .as_i64()
        .context("missing binding generation")?;
    let next = renewed && generation > 1;
    matches_fields(v, fields, if next { &[&["renewal"]] } else { &[&[]] })?;
    let operator = field(v, "operator")?;
    ensure!(
        (next || generation == 1)
            && v["schema"]
                == if next {
                    "yofc.agent.enrollment.v2"
                } else {
                    "yofc.agent.enrollment.v1"
                }
            && v["sourceUid"] == uid
            && v["actor"] == format!("kura-uid:{uid}")
            && (1..=128).contains(&operator.len())
            && !operator.chars().any(char::is_control)
            && v["acceptedAtUnixMs"].as_u64().is_some_and(|n| n > 0),
        "unreviewed retained identity"
    );
    id(v)?;
    valid_id(v, "candidateId")?;
    Ok(())
}
fn certificates(raw: &[u8]) -> Result<Vec<&[u8]>> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----\n";
    const END: &str = "-----END CERTIFICATE-----\n";
    let mut rest = std::str::from_utf8(raw)?;
    let mut result = vec![];
    while !rest.is_empty() {
        let s = rest
            .strip_prefix(BEGIN)
            .context("invalid certificate header")?;
        let (body, next) = s.split_once(END).context("invalid certificate footer")?;
        ensure!(
            result.len() < 8 && !STANDARD.decode(body.replace('\n', ""))?.is_empty(),
            "invalid retained certificates"
        );
        result.push(&rest.as_bytes()[..rest.len() - next.len()]);
        rest = next;
    }
    ensure!(!result.is_empty(), "no retained certificate");
    Ok(result)
}
fn verify_certificate(
    map: &BTreeMap<String, Zeroizing<Vec<u8>>>,
    pem: &[u8],
    leaf: &[u8],
    material: &Json,
) -> Result<()> {
    let ssl = |args: &[&str], raw: &[u8]| run(cmd("/usr/bin/openssl").args(args), raw, 65536, 5);
    let public = |v: &[u8]| ssl(&["pkey", "-pubin", "-outform", "DER"], v);
    let expected = map["public.der"].as_slice();
    let request = &map["request.pem"];
    ensure!(
        ssl(
            &["pkey", "-inform", "DER", "-pubout", "-outform", "DER"],
            &map["private.pk8"]
        )? == expected
            && ssl(&["pkey", "-pubout", "-outform", "DER"], pem)? == expected
            && public(&ssl(&["req", "-pubkey", "-noout"], request)?)? == expected
            && public(&ssl(&["x509", "-pubkey", "-noout"], leaf)?)? == expected,
        "retained key, CSR and certificate differ"
    );
    let name = format!("subject=CN={}", field(material, "gatewayId")?);
    for (args, value) in [
        (
            &[
                "req", "-verify", "-noout", "-subject", "-nameopt", "RFC2253",
            ][..],
            request.as_slice(),
        ),
        (
            &["x509", "-noout", "-subject", "-nameopt", "RFC2253"][..],
            leaf,
        ),
    ] {
        let output = String::from_utf8(ssl(args, value)?)?;
        ensure!(
            output
                .lines()
                .filter(|s| s.starts_with("subject="))
                .eq([name.as_str()]),
            "CSR or certificate subject differs"
        );
    }
    let expiry = String::from_utf8(ssl(
        &["x509", "-noout", "-enddate", "-dateopt", "iso_8601"],
        leaf,
    )?)?;
    let reported = expiry
        .trim()
        .strip_prefix("notAfter=")
        .context("certificate expiry unavailable")?
        .replace(' ', "T");
    ensure!(
        reported == field(material, "notAfter")?,
        "retained certificate expiry differs"
    );
    Ok(())
}

pub struct Inventory<'a> {
    desc: &'a Json,
    local: &'a Json,
    assets: Capture,
}
impl<'a> Inventory<'a> {
    fn register(&mut self, path: &Path, directory: bool) -> Result<(u32, u32)> {
        let name = path.to_str().context("invalid enrollment path")?;
        if let Ok(rel) = path.strip_prefix(STATE) {
            let rel = rel.to_str().context("unexpected runtime path")?.to_owned();
            if directory {
                self.assets.dirs.insert(rel);
            } else {
                self.assets.files.insert(rel);
            }
            Ok((grant::uid(self.desc, "uid")?, grant::uid(self.desc, "gid")?))
        } else {
            let owner = (
                grant::uid(self.local, "kuraUid")?,
                grant::uid(self.local, "kuraGid")?,
            );
            self.assets.paths.insert(name.to_owned());
            self.assets.owners.insert(name.to_owned(), owner);
            Ok(owner)
        }
    }
    fn directory(&mut self, path: &Path, entries: Option<BTreeSet<String>>) -> Result<()> {
        let (uid, gid) = self.register(path, true)?;
        check_dir(path, uid, gid, 0o700)?;
        if let Some(expected) = entries {
            ensure!(names(path)? == expected, "unreviewed enrollment entries");
        }
        Ok(())
    }
    fn read(&mut self, path: impl AsRef<Path>, limit: usize) -> Result<Vec<u8>> {
        let path = path.as_ref();
        let (uid, gid) = self.register(path, false)?;
        let mut file = state::open(path)?;
        let m = file.metadata()?;
        ensure!(
            m.uid() == uid
                && m.gid() == gid
                && m.is_file()
                && m.nlink() == 1
                && m.mode() & 0o7777 == 0o600
                && m.len() <= limit as u64,
            "unsafe retained enrollment file"
        );
        let mut data = Vec::new();
        (&mut file).take(limit as u64 + 1).read_to_end(&mut data)?;
        ensure!(m.len() == data.len() as u64, "incomplete retained data");
        state::stable(path, &file, &m)?;
        let previous = self.assets.verified.insert(
            path.to_string_lossy().into(),
            business::file_row(&m, json!(sha(&data))),
        );
        if let Some(row) = previous {
            ensure!(
                row == business::file_row(&m, json!(sha(&data))),
                "enrollment file changed between reads"
            );
        }
        Ok(data)
    }
    fn renewals(&mut self, active: &[u8], report: &Json) -> Result<Vec<(Json, Vec<u8>)>> {
        transition::lineage(report)?;
        let base = Path::new(BASE);
        let operations = base.join("renewals");
        let renewals = object(&report["renewals"])?;
        self.directory(&operations, Some(renewals.keys().cloned().collect()))?;
        for (op, expected) in renewals {
            let folder = operations.join(uuid(op)?);
            let limits = [
                ("request.json", 32768),
                ("request-complete", 65),
                ("result.json", 16384),
            ];
            self.directory(
                &folder,
                Some(limits.iter().map(|(n, _)| n.to_string()).collect()),
            )?;
            let mut hashes = String::new();
            for (name, limit) in limits {
                hashes.push_str(&sha(self.read(folder.join(name), limit)?));
            }
            ensure!(
                sha(hashes) == *expected,
                "original renewal operation changed"
            );
        }
        let mut candidates = Vec::new();
        for v in report["candidates"]
            .as_array()
            .context("missing renewal candidates")?
        {
            keys(
                v,
                &[
                    "candidateId",
                    "requestId",
                    "receiptSha256",
                    "bindingGeneration",
                ],
            )?;
            let parent = base.join("candidates");
            let folder = parent.join(uuid(field(v, "candidateId")?)?);
            self.directory(&parent, None)?;
            self.directory(&folder, None)?;
            let bytes = self.read(folder.join("receipt.json"), 16384)?;
            let receipt = decode(&bytes)?;
            ensure!(
                sha(&bytes) == v["receiptSha256"]
                    && ["candidateId", "requestId", "bindingGeneration"]
                        .iter()
                        .all(|k| receipt[*k] == v[*k]),
                "changed renewal receipt"
            );
            candidates.push((receipt, bytes));
        }
        ensure!(
            candidates.first().is_some_and(|(_, data)| data == active),
            "changed current enrollment receipt"
        );
        Ok(candidates)
    }

    fn candidate(&mut self, core: &Path, v: &Json, receipt: &[u8]) -> Result<()> {
        let request = id(v)?;
        let candidate = uuid(field(v, "candidateId")?)?;
        let material = &v["material"];
        keys(
            material,
            &[
                "schema",
                "requestId",
                "gatewayId",
                "endpoint",
                "publicKeySha256",
                "clientCertificateSha256",
                "issuerCaSha256",
                "consoleCaSha256",
                "notAfter",
            ],
        )?;
        let gateway_id = field(material, "gatewayId")?;
        ensure!(
            material["schema"] == "yofc.kura.remote.certificates.v1"
                && id(material)? == request
                && gateway(gateway_id),
            "unreviewed retained manifest"
        );
        for k in [
            "publicKeySha256",
            "clientCertificateSha256",
            "issuerCaSha256",
            "consoleCaSha256",
        ] {
            assert_digest(material, k)?;
        }
        tls::authority(
            field(material, "endpoint")?
                .strip_suffix('/')
                .unwrap_or(field(material, "endpoint")?),
            false,
        )?;
        let owned = Path::new(BASE).join("candidates").join(candidate);
        let slot = core.join(request);
        let mut expected = set(&ORIGINAL);
        expected.insert("certificates".into());
        self.directory(&slot, Some(expected.clone()))?;
        self.directory(&slot.join("certificates"), Some(set(&CERTS)))?;
        let mut values = BTreeMap::new();
        for path in ORIGINAL
            .iter()
            .map(|n| n.to_string())
            .chain(CERTS.iter().map(|n| format!("certificates/{n}")))
        {
            values.insert(
                path.clone(),
                Zeroizing::new(self.read(slot.join(path), 65536)?),
            );
        }
        let manifest = &values["certificates/manifest.json"];
        let stage = sha(manifest.as_slice());
        ensure!(
            decode(manifest.as_slice())? == *material
                && v["stageSha256"] == stage
                && values["certificates/complete"].as_slice() == format!("{stage}\n").as_bytes()
                && values["gateway.id"].as_slice() == gateway_id.as_bytes()
                && values["complete"].as_slice() == b"kura.remote.identity.v1\n"
                && sha(values["public.der"].as_slice()) == material["publicKeySha256"],
            "identity differs from original Core stage"
        );
        let mut derived = BTreeMap::new();
        for (name, pin) in [
            ("client-chain.pem", None),
            ("issuer-ca.pem", Some("issuerCaSha256")),
            ("console-ca.pem", Some("consoleCaSha256")),
        ] {
            let pem = &values[&format!("certificates/{name}")];
            if let Some(k) = pin {
                ensure!(
                    sha(pem.as_slice()) == material[k],
                    "trust material fingerprint differs"
                );
            }
            for (i, block) in certificates(pem)?.into_iter().enumerate() {
                derived.insert(format!("{name}-{i}.certificate.pem"), block);
                if pin.is_some() {
                    derived.insert(format!("{name}-{i}.anchor.pem"), block);
                }
            }
        }
        let leaf = derived["client-chain.pem-0.certificate.pem"];
        ensure!(
            tls::fingerprint(leaf)? == material["clientCertificateSha256"],
            "client fingerprint differs"
        );
        expected.extend(set(&[
            "agent-key.pem",
            "receipt.json",
            "identity-complete",
            "completed-intent.json",
        ]));
        expected.extend(derived.keys().cloned());
        self.directory(&owned, Some(expected))?;
        self.directory(&owned.join("certificates"), Some(set(&CERTS)))?;
        for (name, original) in &values {
            let copy = Zeroizing::new(self.read(owned.join(name), 65536)?);
            let a = fs::symlink_metadata(owned.join(name))?;
            let b = fs::symlink_metadata(slot.join(name))?;
            ensure!(
                *copy == **original && (a.dev(), a.ino()) != (b.dev(), b.ino()),
                "material is not an independent unchanged copy"
            );
        }
        for (name, bytes) in derived {
            ensure!(
                self.read(owned.join(name), 65536)? == bytes,
                "derived certificate differs"
            );
        }
        for name in ["receipt.json", "completed-intent.json"] {
            ensure!(
                self.read(owned.join(name), 16384)? == receipt,
                "identity completion receipt differs"
            );
        }
        ensure!(
            self.read(owned.join("identity-complete"), 65)?
                == format!("{}\n", sha(receipt)).as_bytes(),
            "identity completion marker differs"
        );
        let key = Zeroizing::new(self.read(owned.join("agent-key.pem"), 65536)?);
        verify_certificate(&values, &key, leaf, material)
    }
    fn inspect(&mut self, policy: &Options<'_>) -> Result<Json> {
        no_paths(&[PENDING_ID])?;
        let base = Path::new(BASE);
        self.directory(base, None)?;
        let raw = self.read(ACTIVE, 16384)?;
        let receipt = decode(&raw)?;
        let renew = (policy.allow_renewed || policy.retain) && exists(base.join("renewals"))?;
        let mut lineage = None;
        let candidates = if renew {
            self.directory(
                base,
                Some(set(&["identity.json", "candidates", "renewals"])),
            )?;
            let reviewed = if policy.retain && policy.publishing {
                policy.expected.and_then(|v| v.get("renewalLineage"))
            } else {
                None
            };
            let report = if let Some(v) = reviewed {
                v.clone()
            } else {
                business::reader(
                    &business::installed_image(self.desc)?,
                    self.desc,
                    &["inspect-retained-enrollment"],
                )?
            };
            let rows = self.renewals(&raw, &report)?;
            if policy.retain {
                lineage = Some(report);
            }
            rows
        } else {
            self.directory(base, Some(set(&["identity.json", "candidates"])))?;
            vec![(receipt.clone(), raw.clone())]
        };
        let mut ids = BTreeSet::new();
        let mut requests = BTreeSet::new();
        for (v, _) in &candidates {
            validate_receipt(v, grant::uid(self.local, "kuraUid")?, renew)?;
            ensure!(
                ids.insert(field(v, "candidateId")?.to_owned())
                    && requests.insert(id(v)?.to_owned()),
                "repeated candidate or request in enrollment history"
            );
        }
        self.directory(&base.join("candidates"), Some(ids))?;
        let root = source(self.local)?;
        let data = root.parent().context("missing enrollment parent")?;
        self.directory(data, None)?;
        let context = self.read(data.join("management-enrollment-context-v1"), 128)?;
        let op = std::str::from_utf8(&context)?
            .strip_prefix("yofc.kura.remote-request-context.v1\n")
            .and_then(|s| s.strip_suffix('\n'))
            .context("invalid enrollment context")?;
        uuid(op)?;
        requests.insert(".enrollment.lock".into());
        self.directory(&root, Some(requests))?;
        self.read(root.join(".enrollment.lock"), 0)?;
        for (v, bytes) in candidates {
            self.candidate(&root, &v, &bytes)?;
        }
        let mut value = json!({"schemaVersion":1,"requestId":receipt["requestId"],"candidateId":receipt["candidateId"],
       "identityReceiptSha256":sha(&raw),"stageSha256":receipt["stageSha256"],"coreContextSha256":sha(&context),"bindingGeneration":receipt["bindingGeneration"]});
        if let Some(lineage) = lineage {
            value["renewalLineage"] = lineage;
        }
        transition::summary(&value, policy.allow_renewed, policy.retain)?;
        ensure!(
            policy.request.is_none_or(|op| value["requestId"] == op)
                && policy.expected.is_none_or(|v| *v == value),
            "retained enrollment changed"
        );
        Ok(value)
    }
}
#[derive(Default)]
pub struct Options<'a> {
    pub scope: Scope,
    pub expected: Option<&'a Json>,
    pub request: Option<&'a str>,
    pub allow_renewed: bool,
    pub retain: bool,
    pub publishing: bool,
    pub extra: &'a [&'a str],
    pub report: Option<&'a Json>,
}
pub fn snapshot(desc: &Json, local: &Json, options: Options<'_>) -> Result<(Json, Json)> {
    assets::stopped()?;
    stopped(local, true)?;
    let _locks = state::locks(desc)?;
    let mut inventory = Inventory {
        desc,
        local,
        assets: Capture::default(),
    };
    let summary = inventory.inspect(&options)?;
    inventory.assets.paths.extend(set(options.extra));
    let scope = Scope {
        relay: true,
        ..options.scope
    };
    let actor = format!("kura-uid:{}", grant::uid(local, "kuraUid")?);
    let state = inventory
        .assets
        .snapshot(desc, &actor, scope, options.report)?;
    Ok((state, summary))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_certificate_framing_has_no_trailing_junk() {
        let block = b"-----BEGIN CERTIFICATE-----\nAQ==\n-----END CERTIFICATE-----\n";
        assert_eq!(certificates(&block.repeat(8)).unwrap().len(), 8);
        assert!(certificates(&block.repeat(9)).is_err());
        assert!(certificates(&[&block[..], b"\n"].concat()).is_err());
        assert!(
            certificates(b"-----BEGIN CERTIFICATE-----\n!?\n-----END CERTIFICATE-----\n").is_err()
        );
    }
    #[test]
    fn enrollment_receipt_must_be_tied_to_kura_uid_and_generation() {
        let mut v = json!({"schema":"yofc.agent.enrollment.v1","candidateId":new_id(),"requestId":new_id(),"stageSha256":sha(b"x"),"material":{},"bindingGeneration":1,
    "sourceUid":2,"actor":"kura-uid:2","operator":"gateway","acceptedAtUnixMs":2});
        assert!(validate_receipt(&v, 2, false).is_ok());
        assert!(validate_receipt(&v, 3, true).is_err());
        v["bindingGeneration"] = json!(2);
        assert!(validate_receipt(&v, 2, true).is_err());
        v["schema"] = json!("yofc.agent.enrollment.v2");
        v["renewal"] = json!({});
        assert!(validate_receipt(&v, 2, true).is_ok());
        assert!(validate_receipt(&v, 2, false).is_err());
    }
}
