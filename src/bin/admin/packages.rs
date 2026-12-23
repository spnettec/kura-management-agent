// SPDX-License-Identifier: EPL-2.0
//! One request per socket worker. The package name and version are read
//! back from a private copy and never trusted from the staging path.
use super::{common::*, host, rights, tls};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

const MODULES: [&str; 14] = [
    "kura-core",
    "kura-networking",
    "kura-management-ui",
    "kura-deployment",
    "kura-wires",
    "kura-artemis",
    "kura-camel",
    "kura-cloud",
    "kura-container",
    "kura-opcua",
    "kura-position",
    "kura-triton",
    "kura-yofc-runtime",
    "kura-firewall-only",
];
const MAX_DEB: u64 = 256 * 1024 * 1024;
const RECEIPT: &str = "/etc/yofc-gateway/agent-update.json";
const UPDATE_KEY: &str = "/etc/yofc-gateway/agent-update.pem";
const ORIGIN: &str = "/etc/yofc-gateway/origin";
const BINDING: &str = "/etc/yofc-agent-pair/pair.json";
const AGENT_LOCK: &str = "/run/yofc-package-update.lock";
const DPKG: &str = "/usr/bin/dpkg";
const DEB: &str = "/usr/bin/dpkg-deb";

type Rows = BTreeMap<String, Json>;
fn error(code: &str) -> Json {
    json!({"error":code})
}
fn command(path: &str) -> Command {
    use std::os::unix::process::CommandExt;
    let mut c = cmd(path);
    c.env("DEBIAN_FRONTEND", "noninteractive");
    if path == DPKG || path == "/usr/bin/apt-get" {
        // Debian maintainer scripts expect 022. The worker's staging files
        // and receipts stay private throughout.
        unsafe {
            c.pre_exec(|| {
                libc::umask(0o022);
                Ok(())
            });
        }
    }
    c
}
fn action(c: &mut Command, seconds: u64) -> Result<bool> {
    Ok(run_status(c, &[], 8 * 1024 * 1024, seconds)?.0.success())
}
fn parse_inventory(raw: &str) -> Result<Rows> {
    let mut rows = Rows::new();
    for line in raw.lines() {
        let fields: Vec<_> = line.split('\t').collect();
        let [name, version, state] = fields.as_slice() else {
            bail!("invalid package inventory")
        };
        if MODULES.contains(name) && !matches!(*state, "not-installed" | "config-files") {
            ensure!(
                rows.insert(
                    name.to_string(),
                    json!({"package":name,"version":version,"state":state})
                )
                .is_none(),
                "duplicate package version"
            );
        }
    }
    Ok(rows)
}
fn inventory() -> Result<Rows> {
    let output = run(
        command("/usr/bin/dpkg-query")
            .args(["-W", "-f=${Package}\t${Version}\t${db:Status-Status}\n"]),
        &[],
        8 * 1024 * 1024,
        15,
    )?;
    parse_inventory(std::str::from_utf8(&output)?)
}
fn staged(path: &Path, root: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|v| v.to_str()) else {
        return false;
    };
    path == root.join(name)
        && name
            .strip_prefix("staged-")
            .and_then(|s| s.strip_suffix(".deb"))
            .is_some_and(|id| uuid(id).is_ok())
}
fn checked_copy(req: &Json, root: &Path, destination: &Path) -> Result<()> {
    let path = Path::new(field(req, "path")?);
    let hash = field(req, "sha256")?;
    let size = req["sizeBytes"].as_u64().context("missing size")?;
    ensure!(
        staged(path, root) && digest(hash) && (1..=MAX_DEB).contains(&size),
        "invalid package request"
    );
    let mut src = file(path)?;
    let before = src.metadata()?;
    ensure!(
        before.is_file() && before.nlink() == 1 && before.len() == size,
        "invalid artifact layout"
    );
    let mut dst = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(destination)?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; 262144];
    let mut remaining = size;
    while remaining > 0 {
        let n = buffer.len().min(remaining as usize);
        src.read_exact(&mut buffer[..n])?;
        ensure!(
            remaining != size || buffer[..n].starts_with(b"!<arch>\n"),
            "invalid package"
        );
        remaining -= n as u64;
        hasher.update(&buffer[..n]);
        dst.write_all(&buffer[..n])?;
    }
    ensure!(
        src.read(&mut buffer[..1])? == 0
            && stamp(&before) == stamp(&src.metadata()?)
            && format!("{:x}", hasher.finalize()) == hash,
        "artifact changed"
    );
    dst.sync_all()?;
    Ok(())
}
pub struct Package {
    pub name: String,
    pub version: String,
    pub architecture: String,
}
pub fn inspect(deb: &Path) -> Result<Package> {
    let data = String::from_utf8(run(
        command(DEB)
            .arg("-f")
            .arg(deb)
            .args(["Package", "Version", "Architecture"]),
        &[],
        8192,
        15,
    )?)?;
    let mut fields = BTreeMap::new();
    for line in data.lines() {
        let (k, v) = line.split_once(": ").context("invalid package metadata")?;
        ensure!(
            fields.insert(k, v).is_none() && !v.is_empty(),
            "ambiguous package metadata"
        );
    }
    let name = fields
        .get("Package")
        .context("missing package")?
        .to_string();
    let version = fields
        .get("Version")
        .context("missing version")?
        .to_string();
    let architecture = fields
        .get("Architecture")
        .context("missing architecture")?
        .to_string();
    ensure!(
        (name == AGENT || MODULES.contains(&name.as_str())) && !version.starts_with('-'),
        "unsupported package"
    );
    let native = String::from_utf8(output(command(DPKG).arg("--print-architecture"))?)?;
    ensure!(
        architecture == "all" || native.trim() == architecture,
        "wrong package architecture"
    );
    Ok(Package {
        name,
        version,
        architecture,
    })
}
fn allowed(action_name: &str, installed: Option<&str>, target: &str) -> Result<bool> {
    match (action_name, installed) {
        ("install" | "install-deb", None) => Ok(true),
        ("reinstall", Some(current)) => Ok(current == target),
        ("upgrade" | "install-deb", Some(current)) => {
            let op = if action_name == "upgrade" { "gt" } else { "ge" };
            action(
                command(DPKG).args(["--compare-versions", target, op, current]),
                15,
            )
        }
        _ => Ok(false),
    }
}
fn preflight(req: &Json, items: &Rows) -> Option<Json> {
    let act = req["action"].as_str()?;
    if !matches!(
        act,
        "inventory" | "remove" | "install" | "upgrade" | "reinstall" | "install-deb"
    ) {
        return Some(error("INVALID_ARGUMENT"));
    }
    if act == "inventory" {
        return Some(json!({"packages":items.values().collect::<Vec<_>>()}));
    }
    if act == "install-deb" {
        return None;
    }
    let name = req["package"].as_str().unwrap_or("");
    if !MODULES.contains(&name) {
        return Some(error("FORBIDDEN"));
    }
    let old = items.get(name);
    if old.and_then(|v| v["version"].as_str()).unwrap_or("") != req["expectedVersion"]
        || old.is_some_and(|v| v["state"] != "installed")
    {
        return Some(error("CONFLICT"));
    }
    if act == "remove" && old.is_none() {
        return Some(error("NOT_FOUND"));
    }
    None
}
fn remove_module(name: &str, exec: impl FnMut(&[&str], u64) -> Result<bool>) -> Result<bool> {
    let mut exec = exec;
    Ok(exec(&["--no-act", "--remove", name], 15)? && exec(&["--remove", name], 220)?)
}
fn target_matches(req: &Json, name: &str) -> bool {
    MODULES.contains(&name) && (req["action"] == "install-deb" || req["package"] == name)
}

// The previous deb's prerm stops Main before the incoming preinst can
// observe it. Remember a running, managed unit here, inside the package lock.
type CoreUnit = BTreeMap<String, String>;
fn core_unit() -> Result<CoreUnit> {
    host::properties(
        CORE,
        "Id,LoadState,FragmentPath,DropInPaths,NeedDaemonReload,UnitFileState,ActiveState,SubState,MainPID,ControlPID,Result",
    )
}
fn core_policy(unit: &CoreUnit) -> Option<&str> {
    host::reviewed_unit(unit, CORE).ok()?;
    let mode = host::prop(unit, "UnitFileState");
    (host::prop(unit, "Id") == CORE
        && host::prop(unit, "NeedDaemonReload") == "no"
        && host::prop(unit, "ControlPID") == "0"
        && matches!(mode, "enabled" | "enabled-runtime" | "disabled"))
    .then_some(mode)
}
fn running_policy(unit: &CoreUnit) -> Option<&str> {
    let mode = core_policy(unit)?;
    (host::prop(unit, "ActiveState") == "active"
        && host::prop(unit, "SubState") == "running"
        && host::prop(unit, "MainPID")
            .parse::<u32>()
            .is_ok_and(|pid| pid > 1))
    .then_some(mode)
}
fn can_resume(unit: &CoreUnit, prior: &str) -> bool {
    core_policy(unit) == Some(prior)
        && host::prop(unit, "ActiveState") == "inactive"
        && host::prop(unit, "SubState") == "dead"
        && host::prop(unit, "Result") == "success"
        && host::prop(unit, "MainPID") == "0"
}
fn resume_core(prior: &str) -> Result<bool> {
    if exists("/var/lib/kura-key-service/maintenance.json")? {
        return Ok(false);
    }
    let after = core_unit()?;
    if !can_resume(&after, prior) {
        return Ok(running_policy(&after) == Some(prior));
    }
    service("start", CORE, 30)?;
    Ok(running_policy(&core_unit()?) == Some(prior))
}
fn modules(req: &Json) -> Result<Json> {
    let Some(act) = req["action"].as_str() else {
        return Ok(error("INVALID_ARGUMENT"));
    };
    let items = inventory()?;
    if let Some(result) = preflight(req, &items) {
        return Ok(result);
    }
    if act == "remove" {
        let name = field(req, "package")?;
        if !remove_module(name, |args, timeout| {
            action(command(DPKG).args(args), timeout)
        })? || inventory()?.contains_key(name)
        {
            return Ok(error("CONFLICT"));
        }
        return Ok(
            json!({"removed":true,"package":name,"action":act,"version":items[name]["version"]}),
        );
    }
    let tmp = tempfile::Builder::new()
        .prefix("yofc-deb-")
        .tempdir_in("/var/tmp")?;
    let path = tmp.path().join("payload.deb");
    if !req["path"]
        .as_str()
        .is_some_and(|s| staged(Path::new(s), Path::new(STATE)))
    {
        return Ok(error("FORBIDDEN"));
    }
    if checked_copy(req, Path::new(STATE), &path).is_err() {
        return Ok(error("INVALID_ARGUMENT"));
    }
    // The transport and its SHA-256 both originate at the center. Authenticate
    // the private copy against the local pin before even asking dpkg-deb to
    // parse its metadata. This also covers the original install-deb action.
    if verify_module(req, &path, Path::new(UPDATE_KEY)).is_err() {
        return Ok(error("FORBIDDEN"));
    }
    let Ok(pkg) = inspect(&path) else {
        return Ok(error("FORBIDDEN"));
    };
    let name = &pkg.name;
    if !target_matches(req, name) {
        return Ok(error("FORBIDDEN"));
    }
    let before = items.get(name).and_then(|v| v["version"].as_str());
    if !allowed(act, before, &pkg.version)? {
        return Ok(error("CONFLICT"));
    }
    let restore = if name == "kura-core" && before.is_some() {
        core_unit()
            .ok()
            .and_then(|u| running_policy(&u).map(str::to_owned))
    } else {
        None
    };
    let installed = if before.is_none() {
        action(
            command("/usr/bin/apt-get")
                .args([
                    "-y",
                    "--no-remove",
                    "--no-install-recommends",
                    "-o",
                    "Dpkg::Options::=--force-confold",
                    "install",
                ])
                .arg(path),
            225,
        )?
    } else {
        action(
            command(DPKG)
                .args(["--install", "--force-confold"])
                .arg(path),
            225,
        )?
    };
    if !installed {
        return Ok(error("INTERNAL"));
    }
    if !inventory()?
        .get(name)
        .is_some_and(|item| item["state"] == "installed" && item["version"] == pkg.version)
    {
        return Ok(error("OUTCOME_UNKNOWN"));
    }
    let mut result = json!({"installed":true,"package":name,"action":act,"version":pkg.version,"architecture":pkg.architecture,"sha256":req["sha256"]});
    if name == "kura-core" && before.is_none() {
        result["serviceActive"] = json!(action(
            command("/usr/bin/systemctl").args(["start", CORE]),
            30
        )?);
    } else if let Some(policy) = restore {
        // The signed deb is already installed. Report startup independently so
        // an operator can investigate it without repeating the package write.
        result["serviceActive"] = json!(resume_core(&policy).unwrap_or(false));
    }
    Ok(result)
}

fn installed_agent() -> Result<(String, String)> {
    let data = host::dpkg(AGENT, "${db:Status-Status} ${Version} ${Architecture}")?
        .context("missing Agent")?;
    let fields: Vec<_> = data.split_whitespace().collect();
    let ["installed", version, arch] = fields.as_slice() else {
        bail!("Agent not configured")
    };
    Ok((version.to_string(), arch.to_string()))
}
fn ready(key: &Path, origin: &Path, pair: &Path, pending: &Path) -> Result<bool> {
    Ok([key, origin, pair].iter().all(|p| {
        fs::symlink_metadata(p)
            .is_ok_and(|m| m.is_file() && m.uid() == 0 && m.nlink() == 1 && m.mode() & 0o022 == 0)
    }) && !exists(pending)?)
}
fn agent_info() -> Result<Json> {
    let (version, arch) = installed_agent()?;
    let can_update = ready(
        Path::new(UPDATE_KEY),
        Path::new(ORIGIN),
        Path::new(BINDING),
        Path::new(PENDING),
    )?;
    let receipt = if exists(RECEIPT)? {
        record(RECEIPT)?
    } else {
        Json::Null
    };
    Ok(json!({"version":version,"architecture":arch,"ready":can_update,"receipt":receipt}))
}
fn update_record(op: &str, state: &str, reason: &str) -> Result<Json> {
    let v = json!({"id":op,"state":state,"error":reason});
    put(RECEIPT, line(&v)?)?;
    Ok(v)
}
fn matches_owner(req: &Json, pair: &Json, switch: &Json) -> bool {
    ["gateway", "endpoint"]
        .iter()
        .all(|k| req[*k].is_string() && req[*k] == pair[*k])
        && switch["enabled"] == true
        && req["revision"].is_string()
        && switch["revision"] == req["revision"]
}
fn same_owner(req: &Json) -> Result<bool> {
    let pair = decode(root_bytes(BINDING, 0o644, 65536)?)?;
    let switch = decode(read(Path::new(STATE).join("remote-management.json"), 4096)?)?;
    Ok(matches_owner(req, &pair, &switch))
}
fn download(folder: &Path) -> Result<PathBuf> {
    let origin = String::from_utf8(private(ORIGIN)?)?;
    let origin = origin.trim();
    tls::authority(origin, false)?;
    for (name, limit) in [("agent.sig", 4096u64), ("agent.deb", 64 * 1024 * 1024)] {
        let path = folder.join(name);
        run(
            command("/usr/bin/curl")
                .args([
                    "-qfsS",
                    "--proto",
                    "=https",
                    "--noproxy",
                    "*",
                    "--cacert",
                    "/etc/yofc-agent-pair/ca.pem",
                    "--max-filesize",
                    &limit.to_string(),
                    "--connect-timeout",
                    "10",
                    "--max-time",
                    "60",
                    "-o",
                ])
                .arg(&path)
                .arg(format!("{origin}/installer/{name}")),
            &[],
            4096,
            65,
        )?;
        let f = file(path)?;
        let m = f.metadata()?;
        ensure!(
            m.is_file() && m.nlink() == 1 && (1..=limit).contains(&m.len()),
            "invalid release"
        );
        own(&f, 0, 0, 0o600)?;
        f.sync_all()?;
    }
    sync(folder)?;
    Ok(folder.join("agent.deb"))
}
fn release_matches(req: &Json, package: &Package, before: &str, arch: &str) -> Result<bool> {
    Ok(package.name == AGENT
        && package.architecture == arch
        && req["target"] == package.version
        && req["expected"] == before
        && allowed("upgrade", Some(before), &package.version)?)
}
fn verify_bytes(deb: &Path, key: &Path, expected: &str) -> Result<()> {
    let raw = root_bytes(deb, 0o600, 64 * 1024 * 1024)?;
    ensure!(sha(raw) == expected, "digest mismatch");
    verify_signature(deb, key)
}
fn verify_module(req: &Json, deb: &Path, key: &Path) -> Result<()> {
    let signature = field(req, "releaseSignature")?;
    ensure!(
        yofc_management_protocol::valid_release_signature(signature),
        "invalid signature encoding"
    );
    publish(
        deb.with_extension("sig"),
        hex::decode(signature)?,
        0,
        0,
        0o600,
        false,
    )?;
    // checked_copy already streamed the hash of the whole module. Do not
    // load another 256 MiB into a short-lived root worker.
    verify_signature(deb, key)
}
fn verify_signature(deb: &Path, key: &Path) -> Result<()> {
    private(key)?;
    run(
        command("/usr/bin/openssl")
            .args(["dgst", "-sha256", "-verify"])
            .arg(key)
            .arg("-signature")
            .arg(deb.with_extension("sig"))
            .arg(deb),
        &[],
        65536,
        30,
    )?;
    Ok(())
}
fn verify_release(req: &Json, deb: &Path) -> Result<()> {
    verify_bytes(deb, Path::new(UPDATE_KEY), field(req, "sha256")?)?;
    let (before, arch) = installed_agent()?;
    ensure!(
        release_matches(req, &inspect(deb)?, &before, &arch)?,
        "unexpected Agent release"
    );
    Ok(())
}
fn service(op: &str, unit: &str, seconds: u64) -> Result<()> {
    run(
        command("/usr/bin/systemctl").args([op, unit]),
        &[],
        65536,
        seconds,
    )?;
    Ok(())
}
fn replace_agent(req: &Json, deb: &Path, reason: &mut &'static str) -> Result<Json> {
    let op = field(req, "id")?;
    let hash = field(req, "sha256")?;
    let incoming = deb.with_file_name("incoming");
    run(
        command(DEB).arg("-x").arg(deb).arg(&incoming),
        &[],
        65536,
        30,
    )?;
    let tool = incoming.join(&TOOL[1..]);
    let initial = record(INIT)?;
    let init = uuid(field(&initial, "operationId")?)?;
    let prepare = if exists(PEER)? {
        "prepare-local-kura-source-update"
    } else {
        "prepare-source-update"
    };
    // A previously paired center cannot race a local logout after download.
    *reason = "CONFLICT";
    let _join = lock(JOIN_LOCK, false)?;
    if !same_owner(req)? || installed_agent()?.0 != req["expected"] || exists(PENDING)? {
        return Ok(error("CONFLICT"));
    }
    let active = String::from_utf8(
        run_status(
            command("/usr/bin/systemctl").args(["is-active", CORE]),
            &[],
            65536,
            15,
        )?
        .1,
    )?;
    let active = active.trim();
    if !matches!(active, "active" | "inactive" | "failed" | "unknown") {
        return Ok(error("CONFLICT"));
    }
    service("is-active", UNIT, 15)?;
    *reason = "PREPARE";
    update_record(op, "RUNNING", "")?;
    let result = (|| -> Result<()> {
        if active == "active" {
            service("stop", CORE, 60)?;
        }
        service("stop", UNIT, 30)?;
        run(
            command(tool.to_str().context("invalid path")?)
                .args([
                    "native",
                    prepare,
                    "--paired-agent",
                    "--initialization-id",
                    init,
                    "--request-id",
                    op,
                    "--package",
                ])
                .arg(deb)
                .args(["--sha256", hash]),
            &[],
            65536,
            45,
        )?;
        *reason = "INSTALL";
        run(command(DPKG).arg("-i").arg(deb), &[], 8 * 1024 * 1024, 120)?;
        run(command(TOOL).args(["native", "check"]), &[], 65536, 30)?;
        ensure!(
            installed_agent()?.0 == req["target"],
            "unexpected installed version"
        );
        Ok(())
    })();
    if !exists(PENDING)? {
        service("start", UNIT, 40)?;
        if active == "active" {
            service("start", CORE, 60)?;
        }
    }
    result?;
    update_record(op, "SUCCEEDED", "")
}
fn agent_upgrade(req: &Json) -> Result<Json> {
    let Some(op) = req["id"].as_str().filter(|v| uuid(v).is_ok()) else {
        return Ok(error("INVALID_ARGUMENT"));
    };
    if !req["sha256"].as_str().is_some_and(digest) {
        return Ok(error("INVALID_ARGUMENT"));
    }
    if exists(PENDING)? || !same_owner(req)? {
        return Ok(error("CONFLICT"));
    }
    if exists(RECEIPT)? {
        let previous = record(RECEIPT)?;
        if previous["id"] == op {
            return Ok(previous);
        }
    }
    let folder = tempfile::Builder::new()
        .prefix("yofc-agent-update-")
        .tempdir_in("/var/lib")?;
    let mut reason = "DOWNLOAD";
    let result = (|| -> Result<Json> {
        let deb = download(folder.path())?;
        reason = "VERIFICATION";
        verify_release(req, &deb)?;
        reason = "PREPARE";
        replace_agent(req, &deb, &mut reason)
    })();
    let pending = exists(PENDING).unwrap_or(true);
    if pending {
        let _retained_for_recovery = folder.keep();
    }
    match result {
        Ok(v) => Ok(v),
        Err(_) => update_record(op, if pending { "UNKNOWN" } else { "FAILED" }, reason),
    }
}
fn handle(s: &UnixStream) -> Result<Json> {
    let uid = rights::peer(s)?.uid;
    if uid != 0 && user_opt(AGENT)?.is_none_or(|(agent, _)| agent != uid) {
        return Ok(error("FORBIDDEN"));
    }
    let mut raw = vec![];
    std::io::BufRead::read_until(&mut std::io::BufReader::new(s).take(4097), b'\n', &mut raw)?;
    if !raw.ends_with(b"\n") || raw.len() > 4096 {
        return Ok(error("INVALID_ARGUMENT"));
    }
    let Ok(req) = decode(raw) else {
        return Ok(error("INVALID_ARGUMENT"));
    };
    let Ok(_lock) = lock(AGENT_LOCK, false) else {
        return Ok(error("CONFLICT"));
    };
    match req["action"].as_str() {
        Some("agent-info") => agent_info(),
        Some("agent-upgrade") => agent_upgrade(&req),
        _ => modules(&req),
    }
}
pub fn serve() -> Result<()> {
    let mut s = rights::accepted(15)?;
    let reply = handle(&s).unwrap_or_else(|_| error("OUTCOME_UNKNOWN"));
    match s.write_all(&line(&reply)?) {
        Ok(()) => Ok(()),
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::BrokenPipe | std::io::ErrorKind::ConnectionReset
            ) =>
        {
            Ok(())
        }
        Err(e) => Err(e.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_a_previously_running_core_with_unchanged_policy_can_resume() {
        let mut unit: CoreUnit = [
            ("Id", CORE),
            ("LoadState", "loaded"),
            ("FragmentPath", "/usr/lib/systemd/system/kura.service"),
            ("DropInPaths", ""),
            ("NeedDaemonReload", "no"),
            ("ControlPID", "0"),
            ("UnitFileState", "enabled"),
            ("ActiveState", "active"),
            ("SubState", "running"),
            ("MainPID", "42"),
            ("Result", "success"),
        ]
        .into_iter()
        .map(|(k, v)| (k.into(), v.into()))
        .collect();
        for mode in ["enabled", "enabled-runtime", "disabled"] {
            unit.insert("UnitFileState".into(), mode.into());
            assert_eq!(running_policy(&unit), Some(mode));
            assert!(!can_resume(&unit, mode));
        }
        for (field, value) in [
            ("UnitFileState", "masked"),
            ("MainPID", "0"),
            ("Id", "other.service"),
            ("SubState", "start"),
            ("DropInPaths", "/etc/override.conf"),
        ] {
            let mut changed = unit.clone();
            changed.insert(field.into(), value.into());
            assert_eq!(running_policy(&changed), None);
        }
        unit.insert("ActiveState".into(), "inactive".into());
        unit.insert("SubState".into(), "dead".into());
        unit.insert("MainPID".into(), "0".into());
        assert_eq!(running_policy(&unit), None);
        assert!(can_resume(&unit, "disabled"));
        assert!(!can_resume(&unit, "enabled"));
        for (field, value) in [
            ("UnitFileState", "masked"),
            ("ActiveState", "failed"),
            ("Result", "exit-code"),
            ("MainPID", "57"),
            ("ControlPID", "99"),
            ("SubState", "start"),
            ("NeedDaemonReload", "yes"),
            ("FragmentPath", "/etc/systemd/system/kura.service"),
        ] {
            let mut changed = unit.clone();
            changed.insert(field.into(), value.into());
            assert!(!can_resume(&changed, "disabled"));
        }
    }

    #[test]
    fn inventory_is_module_only_and_version_pinned() {
        let items=parse_inventory("libc6\t4\tinstalled\nkura-core\t5\tconfig-files\nkura-management-agent\t2\tinstalled\nkura-wires\t1.0-1\tinstalled\n").unwrap();
        assert_eq!(items.len(), 1);
        let req = json!({"action":"remove","package":"kura-wires","expectedVersion":"1.0-1"});
        assert_eq!(preflight(&req, &items), None);
        for (field, val, code) in [
            ("action", "purge", "INVALID_ARGUMENT"),
            ("package", AGENT, "FORBIDDEN"),
            ("package", "openssh-server", "FORBIDDEN"),
            ("expectedVersion", "0.1", "CONFLICT"),
        ] {
            let mut r = req.clone();
            r[field] = json!(val);
            assert_eq!(preflight(&r, &items), Some(error(code)));
        }
        assert_eq!(
            preflight(
                &json!({"action":"remove","package":"kura-core","expectedVersion":""}),
                &items
            ),
            Some(error("NOT_FOUND"))
        );
        assert_eq!(
            preflight(
                &req,
                &parse_inventory("kura-wires\t1.0-1\tunpacked\n").unwrap()
            ),
            Some(error("CONFLICT"))
        );
        assert!(!target_matches(&req, "kura-core"));
        assert!(!target_matches(&json!({"action":"install-deb"}), AGENT));
    }
    #[test]
    fn no_purge_no_cascade_and_dry_run_failure_stops() {
        for permit in [false, true] {
            let mut calls = 0;
            assert_eq!(
                remove_module("kura-wires", |args, _| {
                    calls += 1;
                    if calls == 1 {
                        assert_eq!(args, ["--no-act", "--remove", "kura-wires"])
                    } else {
                        assert_eq!(args, ["--remove", "kura-wires"])
                    }
                    Ok(permit)
                })
                .unwrap(),
                permit
            );
            assert_eq!(calls, if permit { 2 } else { 1 });
        }
    }
    #[test]
    fn private_copy_is_digest_bound_and_ignores_later_changes() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let src = root.join(format!("staged-{}.deb", new_id()));
        let dst = root.join("saved.deb");
        let bytes = b"!<arch>\ncontent";
        fs::write(&src, bytes).unwrap();
        let req = json!({"path":src,"sizeBytes":bytes.len(),"sha256":sha(bytes)});
        checked_copy(&req, root, &dst).unwrap();
        fs::write(&src, b"!<arch>\nchanged").unwrap();
        assert_eq!(fs::read(&dst).unwrap(), bytes);
        assert!(checked_copy(&req, root, &root.join("changed")).is_err());
        fs::remove_file(&src).unwrap();
        std::os::unix::fs::symlink(&dst, &src).unwrap();
        assert!(checked_copy(&req, root, &root.join("link")).is_err());
        fs::remove_file(&src).unwrap();
        fs::hard_link(&dst, &src).unwrap();
        assert!(checked_copy(&req, root, &root.join("hard")).is_err());
    }
    #[test]
    fn native_version_rules_and_release_target() {
        assert!(allowed("install", None, "1").unwrap());
        assert!(!allowed("install", Some("1"), "1").unwrap());
        assert!(allowed("reinstall", Some("1"), "1").unwrap());
        assert!(!allowed("reinstall", Some("1"), "2").unwrap());
        if !Path::new(DPKG).is_file() {
            return;
        }
        assert!(!allowed("upgrade", Some("2"), "1").unwrap());
        assert!(allowed("upgrade", Some("1~rc1"), "1").unwrap());
        let req = json!({"expected":"1-1","target":"1-2"});
        for (name, version, arch, ok) in [
            (AGENT, "1-2", "arm64", true),
            ("kura-core", "1-2", "arm64", false),
            (AGENT, "1-3", "arm64", false),
            (AGENT, "1-2", "amd64", false),
        ] {
            let pkg = Package {
                name: name.into(),
                version: version.into(),
                architecture: arch.into(),
            };
            assert_eq!(release_matches(&req, &pkg, "1-1", "arm64").unwrap(), ok);
        }
    }
    #[test]
    fn previous_center_or_disabled_switch_cannot_update() {
        let req = json!({"gateway":"g","endpoint":"https://center:18444","revision":"r1"});
        let pair = json!({"gateway":"g","endpoint":"https://center:18444"});
        let switch = json!({"revision":"r1","enabled":true});
        assert!(matches_owner(&req, &pair, &switch));
        for field in ["gateway", "endpoint", "revision"] {
            let mut other = req.clone();
            other[field] = json!("other");
            assert!(!matches_owner(&other, &pair, &switch));
        }
        assert!(!matches_owner(
            &req,
            &pair,
            &json!({"revision":"r1","enabled":false})
        ));
    }
    #[test]
    fn package_bytes_must_have_a_valid_release_signature() {
        if unsafe { libc::geteuid() } != 0 {
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let key = dir.join("test.pem");
        let public = dir.join("pub.pem");
        let deb = dir.join("agent.deb");
        let ssl = || cmd("/usr/bin/openssl");
        output(
            ssl()
                .args([
                    "genpkey",
                    "-algorithm",
                    "EC",
                    "-pkeyopt",
                    "ec_paramgen_curve:prime256v1",
                    "-out",
                ])
                .arg(&key),
        )
        .unwrap();
        output(
            ssl()
                .args(["pkey", "-in"])
                .arg(&key)
                .args(["-pubout", "-out"])
                .arg(&public),
        )
        .unwrap();
        fs::set_permissions(&public, fs::Permissions::from_mode(0o600)).unwrap();
        put(&deb, b"signed").unwrap();
        output(
            ssl()
                .args(["dgst", "-sha256", "-sign"])
                .arg(&key)
                .arg("-out")
                .arg(deb.with_extension("sig"))
                .arg(&deb),
        )
        .unwrap();
        verify_bytes(&deb, &public, &sha("signed")).unwrap();
        let signature = hex::encode(fs::read(deb.with_extension("sig")).unwrap());
        let signed = json!({"releaseSignature": signature});
        let module = dir.join("module.deb");
        put(&module, b"signed").unwrap();
        for bad in [
            json!({}),
            json!({"releaseSignature": ""}),
            json!({"releaseSignature": "g".repeat(140)}),
        ] {
            assert!(verify_module(&bad, &module, &public).is_err());
        }
        verify_module(&signed, &module, &public).unwrap();
        let unpinned = dir.join("unpinned.deb");
        put(&unpinned, b"signed").unwrap();
        assert!(verify_module(&signed, &unpinned, &dir.join("missing.pem")).is_err());
        let changed = dir.join("changed.deb");
        put(&changed, b"tampered").unwrap();
        // A center may recompute the transport digest but cannot re-sign.
        let altered = json!({"releaseSignature": signature, "sha256": sha("tampered")});
        assert!(verify_module(&altered, &changed, &public).is_err());
        assert!(verify_bytes(&deb, &public, &sha("other")).is_err());
        put(&deb, b"changed").unwrap();
        assert!(verify_bytes(&deb, &public, &sha("changed")).is_err());
        let pending = dir.join("pending");
        assert!(ready(&public, &deb, &key, &pending).unwrap());
        put(&pending, b"pending").unwrap();
        assert!(!ready(&public, &deb, &key, &pending).unwrap());
    }
}
