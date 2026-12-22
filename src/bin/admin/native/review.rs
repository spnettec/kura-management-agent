// SPDX-License-Identifier: EPL-2.0
//! Read-only maintenance review. A busy SQLite copy can be unavailable,
//! whereas changes to permissions, transactions or identity reject the view.
use super::*;
fn directory_fd(path: impl AsRef<Path>) -> std::io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
}
fn record(root: &File, name: &str, desc: &Json) -> Result<Option<Vec<u8>>> {
    let mut parent = root.try_clone()?;
    let mut parts = name.split('/').peekable();
    while let Some(part) = parts.next() {
        ensure!(
            !part.is_empty() && part != "." && part != "..",
            "invalid record name"
        );
        let p = Path::new("/proc/self/fd")
            .join(parent.as_raw_fd().to_string())
            .join(part);
        if parts.peek().is_none() {
            if !exists(&p)? {
                return Ok(None);
            }
            return Ok(Some(state::runtime_file(p, desc, MAX_RECORD as u64)?));
        }
        parent = match directory_fd(p) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
    }
    bail!("missing runtime record")
}
#[derive(PartialEq)]
struct View {
    pending: Json,
    records: BTreeMap<String, Option<Vec<u8>>>,
}
fn label(present: bool) -> Json {
    json!(if present { "PENDING" } else { "ABSENT" })
}
fn transaction(v: &Json) -> Result<&str> {
    let value = field(v, "state")?;
    ensure!(
        (1..=48).contains(&value.len())
            && value.as_bytes()[0].is_ascii_uppercase()
            && value
                .bytes()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == b'_'),
        "invalid gateway transaction state"
    );
    Ok(value)
}
fn view(desc: &Json) -> Result<View> {
    let mut pending = json!({});
    for (name, j) in [
        ("sourceUpdate", SOURCES),
        ("peerAuthorization", PEERS),
        ("materialAuthorization", MATERIAL),
        ("switchAuthorization", SWITCH),
        ("transport", ENDPOINT),
        ("retainedRemoval", REMOVALS),
    ] {
        pending[name] = label(exists(j.pending)?);
    }
    let root = directory_fd(STATE)?;
    let m = root.metadata()?;
    state::owned(&m, desc)?;
    ensure!(
        m.mode() & 0o7777 == 0o700,
        "unsafe gateway runtime directory"
    );
    let mut records = BTreeMap::new();
    for (name, path) in [
        ("enrollment", "identity-enrollment-pending.json"),
        ("renewal", "enrollment/renewal-pending.json"),
        ("remoteSwitch", "remote-management-pending.json"),
        ("remoteRecovery", "remote-management-resolution.json"),
        ("firewallBootRestore", "firewall/boot-restore/pending.json"),
    ] {
        let value = record(&root, path, desc)?;
        pending[name] = label(value.is_some());
        records.insert(name.to_owned(), value);
    }
    for name in [
        "network",
        "firewall",
        "recovery",
        "ordinary-boot",
        "system-control",
    ] {
        let value = record(&root, &format!("{name}/transaction.json"), desc)?;
        pending[name] = if let Some(row) = &value {
            json!(transaction(&decode(row)?)?)
        } else {
            json!("ABSENT")
        };
        records.insert(name.to_owned(), value);
    }
    for (name, path) in [
        ("identity", "enrollment/identity.json"),
        ("remote", "remote-management.json"),
    ] {
        records.insert(name.to_owned(), record(&root, path, desc)?);
    }
    Ok(View { pending, records })
}
fn identity(raw: &[u8]) -> Result<Json> {
    let doc = decode(raw)?;
    let v = &doc["material"];
    let name = field(v, "gatewayId")?;
    assert_digest(v, "clientCertificateSha256")?;
    ensure!(
        (1..=128).contains(&name.len())
            && name.as_bytes()[0].is_ascii_alphanumeric()
            && name
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"_.-".contains(&c)),
        "invalid gateway identity"
    );
    let generation = doc["bindingGeneration"]
        .as_i64()
        .filter(|n| *n > 0)
        .context("invalid enrollment generation")?;
    Ok(
        json!({"gatewayId":name,"bindingGeneration":generation.to_string(),"certificateSha256":v["clientCertificateSha256"]}),
    )
}
pub fn maintenance() -> Result<Json> {
    let (desc, init) = history::namespace(None, true)?;
    let snapshot = view(&desc)?;
    let nm = business::nm(&desc);
    let name = snapshot.records["identity"]
        .as_deref()
        .map(identity)
        .transpose()?;
    let remote = snapshot.records["remote"]
        .as_ref()
        .map(|bytes| {
            decode(bytes)?["enabled"]
                .as_bool()
                .context("invalid remote decision")
        })
        .transpose()?;
    let execution = business::installed_image(&desc)
        .and_then(|image| business::inspect(&image, &desc, installation(&init)?))
        .ok()
        .map(|report| report["inventory"]["executionStates"].clone());
    ensure!(
        snapshot == view(&desc)?
            && nm == business::nm(&desc)
            && history::namespace(None, true)? == (desc, init.clone()),
        "gateway changed during maintenance review"
    );
    let mut states = snapshot.pending;
    states
        .as_object_mut()
        .context("invalid transactions")?
        .extend(object(&nm)?.clone());
    Ok(
        json!({"schemaVersion":1,"initializationId":init["operationId"],"identity":name,"remoteEnabled":remote,"transactions":states,"executions":execution}),
    )
}
pub fn local() -> Result<Json> {
    let (desc, init) = history::namespace(None, true)?;
    let mut out = json!({"schemaVersion":1,"profile":desc["profile"],"initializationId":init["operationId"],"sourceManifestSha256":desc["sourceManifestSha256"],
        "nativeUid":desc["uid"],"controlGid":desc["gid"],"permission":"NONE","requestId":null,"readiness":"REFUSED"});
    if let Some(t) = SWITCH.pending()? {
        let grant = &t["grant"];
        approval::validate_grant(grant)?;
        ensure!(
            grant["initializationId"] == init["operationId"] && id(&t)? == id(grant)?,
            "pending grant belongs to another installation"
        );
        out["permission"] = json!("PENDING");
        out["requestId"] = grant["requestId"].clone();
    } else {
        if let Some(grant) = approval::check_switch(&desc, false)? {
            ensure!(
                grant["initializationId"] == init["operationId"],
                "remote permission belongs to another installation"
            );
            out["permission"] = json!("GRANTED");
            out["requestId"] = grant["requestId"].clone();
        }
        if approval::check(false).is_ok() {
            out["readiness"] = json!("READY");
        }
    }
    Ok(out)
}
pub fn writes(init: &str, enabled: Option<bool>) -> Result<Json> {
    history::namespace(Some(init), true)?;
    if enabled.is_some() {
        host::stopped(UNIT)?;
    }
    let desc = approval::check(false)?;
    let current = profile::writes(init)?;
    if let Some(enabled) = enabled
        && current != enabled
    {
        ensure!(
            !enabled || approval::peer(&desc, false)?.is_some(),
            "configuration writes require paired Kura"
        );
        replace(WRITE, profile::write_policy(init, enabled)?, 0o644)?;
        ensure!(
            profile::writes(init)? == enabled,
            "configuration write policy changed"
        );
    }
    Ok(
        json!({"schemaVersion":1,"initializationId":init,"enabled":enabled.unwrap_or(current),"unitStarted":false}),
    )
}
pub fn status(op: &str) -> Result<Json> {
    let pending = exists(INIT_PENDING)?;
    let value = load(if pending { INIT_PENDING } else { INIT })?;
    ensure!(
        installation(&value)? == uuid(op)?,
        "use original initialization UUID"
    );
    if pending {
        return Ok(json!({"schemaVersion":1,"requestId":op,"state":"UNKNOWN","replayed":false}));
    }
    let ready = if approval::check(false).is_ok() {
        "READY"
    } else {
        "REFUSED"
    };
    Ok(
        json!({"schemaVersion":1,"requestId":op,"state":"APPLIED","currentReadiness":ready,"replayed":false}),
    )
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn generation_is_lossless_in_the_browser() {
        let mut v = json!({"bindingGeneration":i64::MAX,"material":{"gatewayId":"g.1","clientCertificateSha256":"a".repeat(64),"privateKey":"omitted"}});
        let public = identity(&encode(&v).unwrap()).unwrap();
        assert_eq!(public["bindingGeneration"], i64::MAX.to_string());
        assert_eq!(object(&public).unwrap().len(), 3);
        v["bindingGeneration"] = json!(0);
        assert!(identity(&encode(&v).unwrap()).is_err());
    }
    #[test]
    fn no_free_text_in_transaction_states() {
        for value in ["", "a", "A a", "01", "PENDING\n", "☁"] {
            assert!(transaction(&json!({"state":value})).is_err())
        }
        assert_eq!(transaction(&json!({"state":"PROOF_1"})).unwrap(), "PROOF_1");
    }
}
