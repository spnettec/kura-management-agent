// SPDX-License-Identifier: EPL-2.0
//! Bind offline identity installation to the exact local directories,
//! remote decision, material and original settings seen by the operator.
use super::*;
use credentials::{BUNDLE, Bundle, Credentials, fingerprint};
const RECEIPT: &str = "/etc/kura-management-agent/.identity-installed.json";
const IMPORT: &str = "yofc.legacy-import.v2";
const CSR: &str = "yofc.legacy-import.v3";
fn fence() -> Result<Json> {
    let machine = String::from_utf8(read("/etc/machine-id", 128)?)?;
    let machine = machine.trim();
    ensure!(
        machine.len() == 32 && digest(&machine.repeat(2)),
        "missing original machine identity"
    );
    let mut directories = vec![];
    for dir in ["/", DIR, DATA] {
        let m = fs::symlink_metadata(dir)?;
        ensure!(
            m.is_dir() && m.uid() == 0 && m.mode() & 0o022 == 0,
            "unsafe installation directory"
        );
        directories.push([m.dev(), m.ino()]);
    }
    let decision = exists(DECISION)?
        .then(|| state_bytes(DECISION, 4096).map(sha))
        .transpose()?;
    Ok(json!({"machine":machine,"directories":directories,"remoteDecision":decision}))
}
fn historical_scope(v: &Json) -> Result<String> {
    // These three fields are ASCII and cannot contain punctuation. Keep
    // the whitespace used by historical sort_keys receipts.
    let mut ordered = v.clone();
    ordered.sort_all_objects();
    Ok(sha(serde_json::to_string(&ordered)?
        .replace(',', ", ")
        .replace(':', ": ")))
}
pub fn scope() -> Result<Json> {
    Ok(
        json!({"scopeSha256":historical_scope(&fence()?)?,"stateGid":fs::symlink_metadata(DATA)?.gid()}),
    )
}
fn original() -> Result<(Json, bool)> {
    let pending = exists(INSTALLING)?;
    ensure!(!pending || !exists(RECEIPT)?, "conflicting import records");
    let doc = decode(raw_bounded(
        if pending { INSTALLING } else { RECEIPT },
        8192,
    )?)?;
    ensure!(
        [IMPORT, CSR].contains(&field(&doc, "schema")?) && doc["fence"] == fence()?,
        "original local import required"
    );
    installation(&doc)?;
    for name in ["bundleSha256", "originalEnv", "targetEnv", "fingerprint"] {
        assert_digest(&doc, name)?;
    }
    if doc["schema"] == CSR {
        assert_digest(&doc, "csrSha256")?;
    }
    Ok((doc, pending))
}
pub fn status() -> Result<Json> {
    let (v, pending) = original()?;
    let mut summary = json!({"operationId":v["operationId"],"gatewayId":v["gatewayId"],"endpoint":v["endpoint"],"fingerprint":v["fingerprint"],
        "bundleSha256":v["bundleSha256"],"state":if pending{"PENDING"}else{"COMPLETE"}});
    if has(&v, "csrSha256") {
        summary["csrSha256"] = v["csrSha256"].clone();
    }
    Ok(summary)
}
fn target(before: &[u8], bound: &Settings) -> Result<Vec<u8>> {
    // Existing import hashes cover the original insertion order.
    let local = parse(before)?;
    ensure!(
        BINDING.iter().all(|key| !local.contains_key(*key)),
        "local settings already bound"
    );
    let mut result = String::new();
    for line in std::str::from_utf8(before)?
        .lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
    {
        result.push_str(line);
        result.push('\n');
    }
    for key in BINDING {
        result.push_str(&format!("{key}={}\n", value(bound, key)?));
    }
    Ok(result.into_bytes())
}
fn complete(doc: &Json, credentials: &Credentials, requested: &[u8], resume: bool) -> Result<()> {
    ensure!(
        sha(requested) == doc["targetEnv"] && original()? == (doc.clone(), true),
        "reviewed import or target changed"
    );
    let current = private(SETTINGS)?;
    let final_env = current == requested;
    ensure!(
        final_env || sha(&current) == doc["originalEnv"],
        "original settings changed"
    );
    let mut missing = Vec::new();
    for (name, expected) in [
        ("local-enrollment-before.env", current.as_slice()),
        ("ca.pem", &credentials.ca),
        ("agent.pem", &credentials.cert),
        ("agent.key", &credentials.key),
    ] {
        let path = etc(name);
        ensure!(
            !exists(etc(&format!(".{name}.record-new")))?,
            "review interrupted publication"
        );
        if !exists(&path)? {
            missing.push((path, expected));
        } else {
            let value = Zeroizing::new(raw_bounded(&path, MAX_RECORD)?);
            ensure!(
                missing.is_empty()
                    && if path == Path::new(BACKUP) {
                        sha(&*value) == doc["originalEnv"]
                    } else {
                        value.as_slice() == expected
                    },
                "unexpected identity publication order"
            );
        }
    }
    ensure!(
        !final_env || missing.is_empty(),
        "settings precede identity"
    );
    let staged = etc(".agent.env.transfer-new");
    if exists(&staged)? {
        ensure!(
            missing.is_empty() && !final_env && resume,
            "interrupted settings publication"
        );
        let bytes = raw_bounded(&staged, requested.len())?;
        ensure!(
            bytes.is_empty() || bytes == requested,
            "changed staged settings"
        );
        if bytes.is_empty() {
            put(&staged, requested)?;
        }
        let f = file(&staged)?;
        f.sync_all()?;
        host::pin(&staged, &f)?;
        fs::rename(staged, SETTINGS)?;
    } else {
        for (path, bytes) in missing {
            create(path, bytes)?;
        }
        if !final_env {
            put(SETTINGS, requested)?;
        }
    }
    sync(DIR)?;
    ensure!(
        private(SETTINGS)? == requested && original()? == (doc.clone(), true),
        "import changed before completion"
    );
    fs::rename(INSTALLING, RECEIPT)?;
    sync(DIR)
}
pub fn finish(op: &str) -> Result<Json> {
    writer::stopped()?;
    let (doc, pending) = original()?;
    ensure!(installation(&doc)? == uuid(op)?, "use original import ID");
    if pending {
        no_paths(&[TRANSFERRING, SIGNER])?;
        ensure!(!exists(data("enrollment"))?, "conflicting managed identity");
        let endpoint = field(&doc, "endpoint")?;
        let id = field(&doc, "gatewayId")?;
        let credentials = if doc["schema"] == CSR {
            no_paths(&[BUNDLE])?;
            let request = credentials::retained()?;
            let base = Path::new(REQUESTS);
            let material = Credentials {
                ca: raw_bounded(base.join("signed-ca.pem"), MAX_RECORD)?,
                cert: raw_bounded(base.join("signed-leaf.pem"), MAX_RECORD)?,
                key: request.key,
            };
            ensure!(
                request.id == id
                    && request.digest == doc["csrSha256"]
                    && material.signed_digest(&request.digest, endpoint)? == doc["bundleSha256"]
                    && fingerprint(&material.cert)? == doc["fingerprint"],
                "original signed CSR material required"
            );
            material
        } else {
            no_paths(&[REQUESTS])?;
            let bundle = Bundle::retained()?;
            ensure!(
                bundle.digest == doc["bundleSha256"]
                    && bundle.manifest["gatewayId"] == id
                    && bundle.manifest["endpoint"] == endpoint,
                "different original bundle"
            );
            bundle.credentials
        };
        credentials.verify()?;
        let before = private(if exists(BACKUP)? { BACKUP } else { SETTINGS })?;
        ensure!(
            sha(&before) == doc["originalEnv"],
            "original import backup differs"
        );
        complete(
            &doc,
            &credentials,
            &target(&before, &identity(endpoint, id, "1")?)?,
            true,
        )?;
    }
    Ok(json!({"operationId":op,"state":"COMPLETE"}))
}
fn settled(map: &Settings, csr: bool) -> Result<bool> {
    writer::firewall()?;
    writer::transactions(false, None)?;
    Ok([ID, "AGENT_NETWORK_INTERFACES", "AGENT_NM_CONFIG"]
        .iter()
        .all(|k| map.get(*k).is_none_or(String::is_empty))
        && !exists(data("enrollment"))?
        && !exists(data("nm/transaction.json"))?
        && !exists(RECEIPT)?
        && !exists(if csr { BUNDLE } else { REQUESTS })?)
}
pub fn review(csr: bool) -> Result<Json> {
    let current = scope()?;
    let load = || {
        if csr {
            Ok(json!(credentials::retained()?.digest))
        } else {
            Bundle::retained().map(|b| b.public())
        }
    };
    let proof = load()?;
    let map = auth::check(true)?;
    let remote = if exists(DECISION)? {
        decode(state_bytes(DECISION, 4096)?)?["enabled"].clone()
    } else {
        Json::Null
    };
    let ready = settled(&map, csr).unwrap_or(false);
    let executions = writer::counts().ok();
    ensure!(
        load()? == proof && scope()? == current && settings()? == map,
        "gateway changed during maintenance review"
    );
    Ok(
        json!({"scope":current,(if csr{"csrSha256"}else{"bundle"}):proof,"remoteEnabled":remote,"transactionsSettled":ready,"executions":executions}),
    )
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn resumed_import_uses_original_setting_order() {
        let map = identity("https://example.test", "gw-1", "1").unwrap();
        let data = target(b"# original\nZ=last\nA=first\n", &map).unwrap();
        assert!(data.starts_with(b"Z=last\nA=first\nAGENT_CONSOLE_ENDPOINT=https://example.test\nAGENT_GATEWAY_ID=gw-1\n"));
        assert!(target(&data, &map).is_err());
    }
    #[test]
    fn scope_matches_legacy_json_whitespace() {
        let v = json!({"machine":"abc","remoteDecision":null,"directories":[[1,2],[3,4]]});
        assert_eq!(
            historical_scope(&v).unwrap(),
            sha(br#"{"directories": [[1, 2], [3, 4]], "machine": "abc", "remoteDecision": null}"#)
        );
    }
}

fn already(
    map: &Settings,
    requested: &Settings,
    credentials: &Credentials,
    signer: Option<&[u8]>,
) -> Result<()> {
    no_paths(&[INSTALLING])?;
    for (name, expected) in requested {
        if !matches!(
            name.as_str(),
            LOCAL
                | "AGENT_NETWORK_INTERFACES"
                | "AGENT_NETWORK_ALLOW_VIRTUAL_FIXTURE"
                | "AGENT_REMOTE_ENABLED"
                | "AGENT_KURA_REMOTE_MANAGEMENT"
        ) {
            ensure!(
                map.get(name) == Some(expected),
                "different installed identity or permissions"
            );
        }
    }
    ensure!(
        private(TRUST)? == credentials.ca
            && private(CERT)? == credentials.cert
            && Zeroizing::new(private(KEY)?) == credentials.key,
        "explicit transfer or recovery required"
    );
    if let Some(raw) = signer {
        ensure!(
            public_key(Path::new(SIGNER))? == raw,
            "existing signer differs"
        );
    }
    Ok(())
}
fn install(
    endpoint: &str,
    id: &str,
    credentials: &Credentials,
    signer: Option<&[u8]>,
    bundle: Option<&str>,
    csr: Option<&str>,
) -> Result<()> {
    host::stopped(SERVICE)?;
    ensure!(
        !exists(data("enrollment"))?,
        "retained managed identity requires recovery or transfer"
    );
    let requested = identity(endpoint, id, "1")?;
    credentials.verify()?;
    if let Some(raw) = signer {
        spki(raw)?;
    }
    mkdir(DIR)?;
    let previous = if exists(SETTINGS)? {
        let map = settings()?;
        if BINDING.iter().any(|k| map.contains_key(*k)) {
            return already(&map, &requested, credentials, signer);
        }
        writer::stopped()?;
        ensure!(auth::check(true)? == map, "local settings changed");
        Some(private(SETTINGS)?)
    } else {
        unbound()?;
        None
    };
    no_paths(&[TRUST, CERT, KEY, SIGNER, INSTALLING, TRANSFERRING])?;
    let new = if let Some(local) = &previous {
        target(local, &requested)?
    } else {
        serialize(&requested).into_bytes()
    };
    if let (Some(digest), Some(old)) = (bundle, &previous) {
        no_paths(&[RECEIPT])?;
        let mut v = json!({"schema":if csr.is_some(){CSR}else{IMPORT},"operationId":new_id(),"bundleSha256":digest,"gatewayId":id,"endpoint":endpoint,
            "fingerprint":fingerprint(&credentials.cert)?,"originalEnv":sha(old),"targetEnv":sha(&new),"fence":fence()?});
        if let Some(digest) = csr {
            v["csrSha256"] = json!(digest);
        }
        create(INSTALLING, encode(&v)?)?;
        return complete(&v, credentials, &new, false);
    }
    create(INSTALLING, b"v1\n")?;
    if let Some(old) = &previous {
        create(BACKUP, old)?;
    }
    create(TRUST, &credentials.ca)?;
    create(CERT, &credentials.cert)?;
    create(KEY, &*credentials.key)?;
    if let Some(raw) = signer {
        publish(SIGNER, raw, 0, 0, 0o644, false)?;
    }
    publish(SETTINGS, &new, 0, 0, 0o600, previous.is_some())?;
    remove(INSTALLING)
}
pub fn import(
    endpoint: &str,
    id: &str,
    material: &Credentials,
    signer: Option<&Path>,
) -> Result<()> {
    no_paths(&[REQUESTS])?;
    let key = signer.map(public_key).transpose()?;
    install(endpoint, id, material, key.as_deref(), None, None)
}
pub fn bundle(bundle: &Bundle, expected: Option<&str>) -> Result<()> {
    no_paths(&[REQUESTS])?;
    let v = &bundle.manifest;
    ensure!(
        v["purpose"] == "identity" && expected.is_none_or(|s| s == bundle.digest),
        "use the originally reviewed identity bundle"
    );
    install(
        field(v, "endpoint")?,
        field(v, "gatewayId")?,
        &bundle.credentials,
        None,
        expected,
        None,
    )
}
pub fn activate(
    endpoint: &str,
    ca: &Path,
    certificate: &Path,
    original: Option<&str>,
    maintenance: Option<&str>,
) -> Result<()> {
    host::stopped(SERVICE)?;
    let dir = Path::new(REQUESTS);
    let signed_ca = dir.join("signed-ca.pem");
    let signed_cert = dir.join("signed-leaf.pem");
    ensure!(
        !exists(&signed_ca)? && !exists(&signed_cert)?,
        "retain original signed CSR operation"
    );
    let request = credentials::retained()?;
    ensure!(
        original.is_none_or(|v| v == request.digest),
        "different original certificate request"
    );
    let material = Credentials {
        ca: read(ca, MAX_RECORD)?,
        cert: read(certificate, MAX_RECORD)?,
        key: request.key,
    };
    identity(endpoint, &request.id, "1")?;
    material.verify()?;
    let mut csr = None;
    if let Some(expected) = maintenance {
        ensure!(
            original == Some(request.digest.as_str())
                && material.signed_digest(&request.digest, endpoint)? == expected
                && !exists(BUNDLE)?,
            "original reviewed signed CSR required"
        );
        writer::stopped()?;
        ensure!(
            !auth::check(true)?.contains_key(ID),
            "original local-only Agent required"
        );
        create(&signed_ca, &material.ca)?;
        create(&signed_cert, &material.cert)?;
        csr = Some(request.digest.as_str());
    } else {
        ensure!(
            names(dir)? == set(&["pending.json", "agent.key", "request.csr"]),
            "unexpected request material"
        );
    }
    install(endpoint, &request.id, &material, None, maintenance, csr)?;
    if maintenance.is_none() {
        for name in ["pending.json", "request.csr", "agent.key"] {
            remove(dir.join(name))?;
        }
        fs::remove_dir(dir)?;
        sync(DATA)?;
    }
    println!("Activated locally generated identity for {}", request.id);
    Ok(())
}
