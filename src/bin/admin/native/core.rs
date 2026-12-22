// SPDX-License-Identifier: EPL-2.0
//! Authenticate the already-installed Core and its effective service before
//! granting a new IPC peer. Only ExecStartPre may resume an interrupted upgrade.
use super::*;
use host::{prop, properties};
use transition as tr;
pub const UNIT_PATH: &str = "/usr/lib/systemd/system/kura.service";
pub const NET_PATH: &str = "/usr/lib/systemd/system/kura.service.d/kura-networking.conf";
pub const GENERATION: &str = "/etc/systemd/system/kura.service.d/40-kura-key-generations.conf";
pub const NM: &str = "/etc/systemd/system/kura.service.d/60-kura-nm-startup.conf";
pub const ASSERTION: &str =
    "/run/systemd/generator.early/kura.service.d/90-kura-deployment-maintenance.conf";
const TRANSITION: &str = "/opt/eclipse/kura-deployment-main-gate/transition.json";
const NM_TEMPLATE: &str = "/usr/share/kura-management-agent/kura-nm-startup.conf";
const NM_ARGS: &str = "/etc/kura-startup/nm-owner.jvm.args";
const NM_PIN: &str = "c60c93b40ef3df85c0e4a6977892b6740f706d8f152d4269f3c9c0c55212edd3";
const GEN_PIN: &str = "1bd470f1d538623fb3c02201a52feb21f25b57e49bb7c2e7d45b8511802adb45";
pub const NET_TEMPLATE: &str = "/opt/eclipse/kura/libexec/addons/networking/kura-networking.conf";
const NET_REMOVED: &str = "/var/lib/kura-networking/capabilities-removed";
const UPGRADE: &str = "/opt/eclipse/.kura-preserve";
const KEY_SERVICE: &str = "/var/lib/kura-key-service";
const CONFIGURE: &str = "/var/lib/kura-package-configure";
const POSTINST: &str = "/var/lib/dpkg/info/kura-core.postinst";

pub(super) fn signed(bytes: &[u8], key: &[u8], domain: &[u8]) -> Result<Json> {
    use ring::hmac;
    let mut v = decode(bytes)?;
    let tag = v
        .as_object_mut()
        .and_then(|o| o.remove("tag"))
        .context("missing Core record tag")?;
    let tag = tag.as_str().context("invalid Core record tag")?;
    ensure!(digest(tag), "invalid Core record tag");
    let mut canonical = encode(&v)?;
    canonical.pop();
    hmac::verify(
        &hmac::Key::new(hmac::HMAC_SHA256, key),
        &[domain, &canonical].concat(),
        &hex::decode(tag)?,
    )
    .map_err(|_| anyhow::anyhow!("invalid signed Core upgrade record"))?;
    Ok(v)
}
fn head(records: &BTreeMap<String, Json>) -> Result<(&str, &str)> {
    let parents = records
        .values()
        .filter_map(|v| v["previousMaintenanceId"].as_str())
        .collect::<BTreeSet<_>>();
    let mut heads = records.keys().filter(|k| !parents.contains(k.as_str()));
    let head = heads.next().context("missing Core upgrade head")?;
    ensure!(heads.next().is_none(), "forked Core package history");
    let mut visited = BTreeSet::new();
    let mut next = Some(head.as_str());
    while let Some(op) = next {
        ensure!(visited.insert(op), "cycle in Core package history");
        let record = records.get(op).context("interrupted Core history")?;
        next = record["previousMaintenanceId"].as_str();
    }
    let record = &records[head];
    ensure!(
        visited.len() == records.len() && record["firstAction"] == "upgrade",
        "not a released Core upgrade"
    );
    assert_digest(record, "manifestSha256")?;
    Ok((head, field(record, "manifestSha256")?))
}
pub(super) fn released() -> Result<(String, String)> {
    let folder = Path::new(KEY_SERVICE).join("package-history");
    check_dir(&folder, 0, 0, 0o700)?;
    let mut records = BTreeMap::new();
    for name in names(&folder)? {
        let op = uuid(
            name.strip_suffix(".json")
                .context("unexpected Core history entry")?,
        )?;
        let v = load(folder.join(&name))?;
        ensure!(
            v["maintenanceId"] == op
                && matches!(v["schema"].as_u64(), Some(1 | 2))
                && has(&v, "previousMaintenanceId"),
            "invalid package history"
        );
        if !v["previousMaintenanceId"].is_null() {
            valid_id(&v, "previousMaintenanceId")?;
        }
        records.insert(op.to_owned(), v);
    }
    let (op, manifest) = head(&records)?;
    no_paths(&[&format!("{UPGRADE}.retired.{op}"), "/var/lib/kura-retained"])?;
    Ok((op.to_owned(), manifest.to_owned()))
}
fn upgrade() -> Result<()> {
    let state = host::dpkg("kura-core", "${Status}\t${Version}")?.context("Core not installed")?;
    let (status, version) = state.split_once('\t').context("no Core package version")?;
    let configuring = status == "install ok half-configured";
    ensure!(
        !version.is_empty()
            && (configuring
                || matches!(status, "install ok half-installed" | "install ok unpacked")),
        "configured Core required for peer authorization"
    );
    check_dir(KEY_SERVICE, 0, 0, 0o700)?;
    let key = zeroize::Zeroizing::new(raw(format!("{KEY_SERVICE}/journal.key"), 0o600)?);
    ensure!(key.len() == 32, "missing original Core key");
    let staged = exists(UPGRADE)?;
    let marker = optional(format!("{KEY_SERVICE}/maintenance.json"), 0o600)?;
    let (op, manifest) = if let Some(v) = &marker {
        let op = uuid(field(v, "id")?)?;
        ensure!(
            *v == json!({"schema":1,"id":op,"state":"MAINTENANCE","firstAction":"upgrade"}),
            "invalid Core maintenance fence"
        );
        (op.to_owned(), None)
    } else {
        ensure!(configuring && !staged, "missing Core upgrade fence");
        let (op, hash) = released()?;
        (op, Some(hash))
    };
    let (path, stage) = if staged {
        check_dir(UPGRADE, 0, 0, 0o700)?;
        let st = fs::symlink_metadata(UPGRADE)?;
        (
            format!("{UPGRADE}/.capture.json"),
            json!({"device":st.dev(),"inode":st.ino()}),
        )
    } else {
        ensure!(configuring, "missing original Core recovery copy");
        check_dir(CONFIGURE, 0, 0, 0o700)?;
        let dir = format!("{CONFIGURE}/{op}");
        check_dir(&dir, 0, 0, 0o700)?;
        let ready = signed(
            &raw(format!("{dir}/ready.json"), 0o600)?,
            &key,
            b"kura-core-postinst-v1\0",
        )?;
        let recovery = &ready["recovery"];
        keys(recovery, &["mode", "device", "inode"])?;
        ensure!(
            ready["schema"] == 1
                && ready["maintenanceId"] == op
                && ready["phase"] == "ready"
                && ready["packageVersion"] == version
                && ready["postinstSha256"] == sha(host::asset(POSTINST, 0o755, 2 * MAX_RECORD)?)
                && manifest.is_none_or(|m| ready["manifestSha256"] == m)
                && recovery["mode"] == "upgrade",
            "original Core READY receipt changed"
        );
        (
            format!("{dir}/upgrade-capture.json"),
            json!({"device":recovery["device"],"inode":recovery["inode"]}),
        )
    };
    let proof = signed(&raw(path, 0o600)?, &key, b"kura-core-preinst-capture-v1\0")?;
    let root = tr::root()?;
    ensure!(
        proof["schema"] == 2
            && proof["maintenanceId"] == op
            && proof["root"] == json!({"device":root["device"],"inode":root["inode"]})
            && proof["stage"] == stage
            && proof["bootId"] == root["boot"]
            && (proof["newVersion"] == version || (staged && proof["oldVersion"] == version)),
        "original Core upgrade differs from this package, root or boot"
    );
    let p = properties(CORE, "MainPID,ControlPID,NeedDaemonReload")?;
    ensure!(
        prop(&p, "NeedDaemonReload") == "no"
            && (marker.is_none()
                || (p.len() == 3 && prop(&p, "MainPID") == "0" && prop(&p, "ControlPID") == "0")),
        "Core maintenance requires synchronized systemd"
    );
    Ok(())
}
fn template(home: &Path, rel: &str) -> Result<String> {
    let gid = group_opt("kura-key-control")?.unwrap_or(0);
    let path = home.join(rel);
    host::parents(&path)?;
    Ok(sha(read_stable(&path, 4096, |st| {
        ensure!(
            st.uid() == 0
                && ((st.gid() == 0 && st.mode() & 0o7777 == 0o644)
                    || (gid > 0 && st.gid() == gid && st.mode() & 0o7777 == 0o640)),
            "unsafe Core template"
        );
        Ok(())
    })?))
}
pub fn owner(pkg: &str, path: &str) -> Result<()> {
    let value = String::from_utf8(output(cmd("/usr/bin/dpkg-query").args(["-S", path]))?)?;
    ensure!(
        value.trim() == format!("{pkg}: {path}"),
        "unexpected installed template owner"
    );
    Ok(())
}
fn caps(hash: &str, legacy: bool) -> Result<()> {
    let unit = host::asset(UNIT_PATH, 0o644, 65536)?;
    ensure!(
        sha(&unit) == hash,
        "Core unit changed while inspecting capabilities"
    );
    let raw = std::str::from_utf8(&unit)?;
    let f = properties(
        CORE,
        "NeedDaemonReload,AmbientCapabilities,CapabilityBoundingSet",
    )?;
    ensure!(
        f.len() == 3 && prop(&f, "NeedDaemonReload") == "no",
        "Core capability scope not synchronized"
    );
    for key in ["AmbientCapabilities", "CapabilityBoundingSet"] {
        let prefix = format!("{key}=");
        let mut lines = raw.lines().filter_map(|s| s.strip_prefix(&prefix));
        let value = lines
            .next()
            .context("missing Core capability declaration")?;
        ensure!(
            lines.next().is_none()
                && !value.is_empty()
                && value
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_ ".contains(&b)),
            "invalid Core capability declaration"
        );
        let declared = value.split_whitespace().collect::<BTreeSet<_>>();
        ensure!(
            declared == prop(&f, key).split_whitespace().collect()
                && (!legacy
                    || key != "AmbientCapabilities"
                    || (declared.contains("cap_net_admin") && declared.contains("cap_net_raw"))),
            "effective Core capabilities changed"
        );
    }
    Ok(())
}
fn networking(core_hash: &str, home: &Path, starting: bool) -> Result<String> {
    ensure!(
        host::dpkg("kura-networking", "${db:Status-Status}")?.as_deref() == Some("installed"),
        "configured Networking required"
    );
    owner("kura-networking", NET_TEMPLATE)?;
    let rel = NET_TEMPLATE.trim_start_matches("/opt/eclipse/kura/");
    let home = if starting && !exists(home.join(rel))? {
        upgrade()?;
        Path::new(UPGRADE)
    } else {
        home
    };
    let pin = template(home, rel)?;
    ensure!(
        tr::NET_PINS.contains(&pin.as_str()) && sha(host::asset(NET_PATH, 0o644, 4096)?) == pin,
        "unreviewed Networking template"
    );
    caps(core_hash, pin == tr::OLD_NET)?;
    Ok(pin)
}
pub fn removed(observed: &Json, approved: &Json) -> Result<bool> {
    let key = "coreNetworkingDropInSha256";
    if has(observed, key) || approved[key] != tr::NET || exists(NET_PATH)? {
        return Ok(false);
    }
    let mut base = approved.clone();
    base.as_object_mut().context("missing peer")?.remove(key);
    if has(&base, "profile") {
        base["schemaVersion"] = json!(1);
        base["profile"] = json!("local-kura-v1");
    }
    if *observed != base {
        return Ok(false);
    }
    let home = host::require_loader(field(observed, "coreLoaderSha256")?)?;
    if exists(home.join(NET_TEMPLATE.trim_start_matches("/opt/eclipse/kura/")))?
        || !exists(NET_REMOVED)?
    {
        return Ok(false);
    }
    if !matches!(
        host::dpkg("kura-networking", "${Status}")?.as_deref(),
        None | Some(
            "purge ok half-installed"
                | "deinstall ok half-installed"
                | "deinstall ok config-files"
                | "purge ok config-files"
                | "unknown ok not-installed"
        )
    ) {
        return Ok(false);
    }
    let receipt = host::asset(NET_REMOVED, 0o600, 33)?;
    if receipt.len() != 33
        || receipt[32] != b'\n'
        || !receipt[..32]
            .iter()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return Ok(false);
    }
    caps(field(observed, "coreUnitSha256")?, false)?;
    Ok(true)
}

fn nm() -> Result<()> {
    owner(AGENT, NM_TEMPLATE)?;
    for p in [NM_TEMPLATE, NM] {
        host::versioned_file(p, 0o644, 4096, NM_PIN)?;
    }
    host::asset(NM_ARGS, 0o644, 65536)?;
    let v = system(&[
        "show",
        CORE,
        "--all",
        "--property=NeedDaemonReload,Environment,EnvironmentFiles,UnsetEnvironment",
    ])?;
    let mut f = v
        .lines()
        .filter_map(|s| s.split_once('='))
        .collect::<BTreeMap<_, _>>();
    f.entry("EnvironmentFiles").or_insert("");
    let words = |key: &str| {
        shlex::split(f.get(key).context("missing startup property")?)
            .context("invalid startup property")
    };
    let args = words("Environment")?
        .into_iter()
        .filter(|v| v.starts_with("KURA_JVM_ARGS_FILE="))
        .collect::<Vec<_>>();
    let mut unset = words("UnsetEnvironment")?;
    unset.sort();
    ensure!(
        f.len() == 4
            && f.get("NeedDaemonReload") == Some(&"no")
            && f["EnvironmentFiles"].is_empty()
            && args == [format!("KURA_JVM_ARGS_FILE={NM_ARGS}")]
            && unset == ["JAVA_TOOL_OPTIONS", "JDK_JAVA_OPTIONS", "_JAVA_OPTIONS"],
        "effective NM startup arguments differ"
    );
    Ok(())
}
fn deployment() -> Result<()> {
    ensure!(
        host::asset(ASSERTION, 0o644, 64)? == b"[Unit]\nAssertPathExists=!/\n",
        "unreviewed Deployment assertion"
    );
    let v = load(TRANSITION)?;
    let st = fs::metadata("/")?;
    let machine = sha(read_stable("/etc/machine-id", 64, |m| {
        ensure!(
            m.uid() == 0 && m.gid() == 0 && matches!(m.mode() & 0o7777, 0o444 | 0o644),
            "invalid machine ID"
        );
        Ok(())
    })?);
    ensure!(
        v["root"] == format!("{}:{}:{machine}", st.dev(), st.ino())
            && matches!(field(&v, "action")?, "remove" | "replace" | "deconfigure"),
        "deployment transition not bound to this root"
    );
    let f = properties(CORE, "NeedDaemonReload,ActiveState,MainPID,ControlPID")?;
    ensure!(
        matches!(prop(&f, "ActiveState"), "inactive" | "failed")
            && prop(&f, "NeedDaemonReload") == "no"
            && prop(&f, "MainPID") == "0"
            && prop(&f, "ControlPID") == "0",
        "deployment requires stopped Core"
    );
    let asserts = decode(output(cmd("/usr/bin/busctl").args([
        "--system",
        "--json=short",
        "get-property",
        "org.freedesktop.systemd1",
        "/org/freedesktop/systemd1/unit/kura_2eservice",
        "org.freedesktop.systemd1.Unit",
        "Asserts",
    ]))?)?;
    ensure!(
        asserts["type"] == "a(sbbsi)"
            && asserts["data"]
                .as_array()
                .is_some_and(|values| values.iter().any(|a| a[0] == "AssertPathExists"
                    && a[1] == false
                    && a[2] == true
                    && a[3] == "/")),
        "missing enforced deployment assertion"
    );
    Ok(())
}
pub fn members(desc: &Json) -> Result<Vec<String>> {
    let entry = String::from_utf8(output(cmd("/usr/bin/getent").args(["group", host::GROUP]))?)?;
    let parts = entry.trim_end().split(':').collect::<Vec<_>>();
    ensure!(
        parts.len() == 4 && parts[0] == host::GROUP && parts[2].parse::<u32>()? == desc["gid"],
        "native Kura control group changed"
    );
    let mut users = parts[3]
        .split(',')
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect::<Vec<_>>();
    users.sort();
    Ok(users)
}
pub fn inspect(desc: &Json, bridge: &Json, starting: bool) -> Result<Json> {
    let (uid, gid) = user("kurad")?;
    ensure!(
        uid != 0
            && uid != u32::MAX
            && uid != desc["uid"]
            && gid == group("kurad")?
            && gid != 0
            && gid != u32::MAX
            && gid != desc["gid"]
            && gid != desc["readerGid"],
        "dedicated Kura identity required"
    );
    let passwd = String::from_utf8(output(cmd("/usr/bin/getent").arg("passwd"))?)?;
    let mut found = false;
    for line in passwd.lines() {
        let p = line.split(':').collect::<Vec<_>>();
        ensure!(p.len() == 7, "invalid passwd entry");
        if p[2].parse::<u32>()? == uid || p[0] == "kurad" {
            ensure!(
                !found
                    && p[0] == "kurad"
                    && p[2].parse::<u32>()? == uid
                    && p[3].parse::<u32>()? == gid
                    && matches!(p[6], "/sbin/nologin" | "/usr/sbin/nologin"),
                "invalid Core account"
            );
            found = true;
        }
    }
    ensure!(found, "missing Core account");
    if host::core_status()?.as_deref() != Some("installed") {
        ensure!(
            starting,
            "configured Core required for local peer authorization"
        );
        upgrade()?;
    }
    let f = properties(CORE, "LoadState,FragmentPath,DropInPaths,User,Group")?;
    let drops = prop(&f, "DropInPaths")
        .split_whitespace()
        .filter(|p| *p != host::ADAPTER)
        .collect::<Vec<_>>();
    let mut expected = BTreeSet::new();
    for path in [NET_PATH, GENERATION, NM, ASSERTION] {
        if exists(path)? {
            expected.insert(path);
        }
    }
    ensure!(
        prop(&f, "LoadState") == "loaded"
            && prop(&f, "FragmentPath") == UNIT_PATH
            && prop(&f, "User") == "kurad"
            && prop(&f, "Group") == "kurad"
            && drops.len() == expected.len()
            && drops.into_iter().collect::<BTreeSet<_>>() == expected,
        "unreviewed effective Core unit"
    );
    let core_hash = sha(host::asset(UNIT_PATH, 0o644, 65536)?);
    let home = host::require_loader(field(bridge, "coreLoaderSha256")?)?;
    if expected.contains(GENERATION) {
        ensure!(
            template(&home, "share/key-management/key-generations.conf")? == GEN_PIN
                && sha(host::asset(GENERATION, 0o400, 4096)?) == GEN_PIN
                && system(&["show", CORE, "--property=NeedDaemonReload", "--value"])?.trim()
                    == "no",
            "unreviewed generation template"
        );
    }
    if expected.contains(NM) {
        nm()?;
    }
    if expected.contains(ASSERTION) {
        deployment()?;
    }
    let mut v = json!({"kuraUid":uid,"kuraGid":gid,"coreUnitSha256":core_hash,"coreLoaderSha256":bridge["coreLoaderSha256"],"javaBridgeMetadataSha256":bridge["metadataSha256"]});
    if expected.contains(NET_PATH) {
        v["coreNetworkingDropInSha256"] = json!(networking(&core_hash, &home, starting)?);
    }
    Ok(v)
}
pub fn peer(desc: &Json, bridge: &Json, op: &str, init: &str, starting: bool) -> Result<Json> {
    let mut v = inspect(desc, bridge, starting)?;
    let paired = has(&v, "coreNetworkingDropInSha256");
    let (version, name) = if paired {
        (2, "local-kura-v2")
    } else {
        (1, "local-kura-v1")
    };
    v.as_object_mut().context("missing Core fields")?.extend(object(&json!({"schemaVersion":version,"profile":name,"requestId":uuid(op)?,"initializationId":uuid(init)?,
   "nativeIdentitySha256":sha(raw(IDENTITY,0o644)?),"controlGid":desc["gid"]}))?.clone());
    Ok(v)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_single_connected_upgrade_history() {
        let a = new_id();
        let b = new_id();
        let mut records = BTreeMap::new();
        records.insert(a.clone(),json!({"firstAction":"upgrade","manifestSha256":sha(b"x"),"previousMaintenanceId":null}));
        assert!(head(&records).is_ok());
        records.insert(b.clone(), records[&a].clone());
        assert!(head(&records).is_err());
        records.get_mut(&b).unwrap()["previousMaintenanceId"] = json!(a);
        assert_eq!(head(&records).unwrap().0, b);
        records.get_mut(&a).unwrap()["previousMaintenanceId"] = json!(a);
        assert!(head(&records).is_err());
    }
    #[test]
    fn verify_core_signed_record_uses_exact_domain_and_excludes_tag() {
        use ring::hmac;
        let key = [42; 32];
        let tag = hmac::sign(
            &hmac::Key::new(hmac::HMAC_SHA256, &key),
            b"domain\0{\"count\":1}",
        );
        let v = json!({"tag":hex::encode(tag.as_ref()),"count":1}).to_string();
        assert_eq!(signed(v.as_bytes(), &key, b"domain\0").unwrap()["count"], 1);
        assert!(signed(v.as_bytes(), &key, b"other\0").is_err());
    }
}
