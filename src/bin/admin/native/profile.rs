// SPDX-License-Identifier: EPL-2.0
//! Installed inventory and the native service account. A predecessor may
//! be authenticated during an upgrade, but is never launched by this tool.
use super::*;

pub const READ_SOCKET: &str = "kura-management-enrollment-reader.socket";
pub const READ_UNIT: &str = "kura-management-enrollment-reader@.service";
pub const RELAY_SOCKET: &str = "kura-management-agent-enrollment.socket";
pub const RELAY_UNIT: &str = "kura-management-agent-enrollment@.service";
pub const OLD_SETUP: &str = "/usr/lib/kura-management-agent/setup.py";
pub const OLD_RUNTIME: &str = "/usr/lib/kura-management-agent/runtime_setup.py";
pub const OLD_READER: &str = "/usr/lib/kura-management-agent/enrollment_reader.py";
pub const OLD_RELAY: &str = "/usr/lib/kura-management-agent/enrollment_relay.py";
pub const UNIT_PATHS: [&str; 10] = [
    "/etc/systemd/system",
    "/etc/systemd/system.control",
    "/run/systemd/system",
    "/run/systemd/system.control",
    "/run/systemd/transient",
    "/run/systemd/generator.early",
    "/run/systemd/generator",
    "/run/systemd/generator.late",
    "/usr/local/lib/systemd/system",
    VENDOR,
];

#[derive(Debug, Clone, Copy)]
pub struct Account {
    pub uid: u32,
    pub gid: u32,
    pub reader: u32,
}
pub fn account() -> Result<Account> {
    let (uid, reader) = user(AGENT)?;
    let gid = group(host::GROUP)?;
    ensure!(
        reader == group(AGENT)?
            && [uid, reader, gid].iter().all(|n| *n != 0 && *n != u32::MAX)
            && reader != gid,
        "dedicated native identity required"
    );
    let passwd = String::from_utf8(output(cmd("/usr/bin/getent").arg("passwd"))?)?;
    let groups = String::from_utf8(output(cmd("/usr/bin/getent").arg("group"))?)?;
    validate_account(Account { uid, gid, reader }, &passwd, &groups)
}
fn validate_account(a: Account, passwd: &str, groups: &str) -> Result<Account> {
    let mut found = false;
    for row in passwd.lines() {
        let parts: Vec<_> = row.split(':').collect();
        ensure!(parts.len() == 7, "invalid account entry");
        if parts[2].parse::<u32>()? == a.uid || parts[0] == AGENT {
            ensure!(
                !found
                    && parts[0] == AGENT
                    && parts[2].parse::<u32>()? == a.uid
                    && parts[3].parse::<u32>()? == a.reader
                    && parts[5] == "/nonexistent"
                    && matches!(parts[6], "/usr/sbin/nologin" | "/sbin/nologin"),
                "dedicated non-login Agent account required"
            );
            found = true;
        }
    }
    ensure!(found, "missing native Agent account");
    for row in groups.lines() {
        let parts: Vec<_> = row.split(':').collect();
        ensure!(parts.len() == 4, "invalid group entry");
        if parts[3].split(',').any(|u| u == AGENT) {
            ensure!(
                [a.reader, a.gid].contains(&parts[2].parse::<u32>()?),
                "unexpected supplementary Agent membership"
            );
        }
    }
    Ok(a)
}
pub fn ensure_group(name: &str) -> Result<()> {
    if group_opt(name)?.is_none() {
        output(cmd("/usr/sbin/groupadd").args(["--system", name]))?;
    }
    ensure!(group(name)? > 0, "dedicated non-Root group required");
    Ok(())
}
pub fn add_accounts() -> Result<()> {
    ensure_group(host::GROUP)?;
    ensure_group(AGENT)?;
    if user_opt(AGENT)?.is_none() {
        output(cmd("/usr/sbin/useradd").args([
            "--system",
            "--gid",
            AGENT,
            "--home-dir",
            "/nonexistent",
            "--no-create-home",
            "--shell",
            "/usr/sbin/nologin",
            AGENT,
        ]))?;
    }
    account()?;
    Ok(())
}
pub fn source_records(source: &Json) -> Result<BTreeMap<String, String>> {
    ensure!(
        source["schemaVersion"] == 2,
        "wrong source manifest version"
    );
    let rows = source["sourceFiles"]
        .as_array()
        .context("missing source provenance")?;
    let mut records = BTreeMap::new();
    for row in rows {
        let path = field(row, "path")?;
        let hash = field(row, "sha256")?;
        ensure!(
            digest(hash) && records.insert(path.to_string(), hash.to_string()).is_none(),
            "ambiguous source manifest"
        );
    }
    Ok(records)
}
pub fn file_set(native: bool, rust: bool) -> BTreeSet<String> {
    let mut paths = [READ_SOCKET, READ_UNIT]
        .map(|n| format!("{VENDOR}/{n}"))
        .into_iter()
        .collect::<BTreeSet<_>>();
    if native {
        paths.extend([UNIT, RELAY_SOCKET, RELAY_UNIT].map(|n| format!("{VENDOR}/{n}")));
        if !rust {
            paths.extend([OLD_SETUP, OLD_RUNTIME, OLD_RELAY].map(String::from));
        }
    }
    paths.insert(if rust { TOOL } else { OLD_READER }.to_string());
    paths
}
pub fn paired_files(
    meta: &Json,
    source: &Json,
    native: bool,
    allow_prior: bool,
    mut hash_file: impl FnMut(&str) -> Result<String>,
) -> Result<()> {
    ensure!(meta["schemaVersion"] == 1, "unsupported native metadata");
    if native {
        keys(meta, &["schemaVersion", "profile", "files"])?;
        ensure!(
            meta["profile"] == VERSION,
            "missing native package selection"
        );
    } else {
        keys(
            meta,
            &[
                "schemaVersion",
                "protocolVersion",
                "user",
                "socket",
                "sourceRoot",
                "files",
            ],
        )?;
        ensure!(
            meta["protocolVersion"] == 1
                && meta["user"] == "kurad"
                && meta["socket"] == grant::UPSTREAM
                && meta["sourceRoot"] == grant::SOURCE,
            "invalid stage publisher"
        );
    }
    let records = source_records(source)?;
    let files = object(&meta["files"])?;
    let rust = files.contains_key(TOOL);
    ensure!(
        (rust || allow_prior)
            && files.keys().cloned().collect::<BTreeSet<_>>() == file_set(native, rust),
        "unexpected privileged payload"
    );
    for (path, v) in files {
        let hash = hash_file(path)?;
        ensure!(
            digest(&hash) && v == &hash,
            "installed administrative file changed: {path}"
        );
        if path == TOOL {
            // Executable pin is independently supplied at packaging, bound to
            // the administrator in the hooks and its staged Rust sources.
            for name in [
                "src/bin/yofc-agent-admin.rs",
                "src/bin/admin/rights.rs",
                "src/bin/admin/native/profile.rs",
            ] {
                ensure!(
                    records.contains_key(name),
                    "incomplete administrator provenance"
                );
            }
        } else {
            let name = path.rsplit('/').next().context("missing source name")?;
            ensure!(
                records.get(&format!("packaging/{name}")) == Some(&hash),
                "unit or controller source differs from release"
            );
        }
    }
    Ok(())
}
pub fn installed_hash(path: &str) -> Result<String> {
    let (mode, limit) = if path == TOOL || path == DAEMON {
        (0o755, host::MAX_BINARY)
    } else {
        (0o644, 2 * 1024 * 1024)
    };
    host::parents(path)?;
    let f = state::open(path)?;
    let m = f.metadata()?;
    ensure!(
        m.uid() == 0
            && m.gid() == 0
            && m.mode() & 0o7777 == mode
            && m.is_file()
            && m.nlink() == 1
            && m.len() <= limit as u64,
        "unexpected program or unit"
    );
    let hash = state::file_hash(&f, m.len())?;
    state::stable(path, &f, &m)?;
    Ok(hash)
}
pub fn profile_pair() -> Result<Json> {
    ensure!(
        host::asset(host::MARKER_V2, 0o644, 128)? == b"kura-management-agent-v2\n",
        "packaged native selection required"
    );
    let meta = host::metadata(host::PROFILE)?;
    paired_files(
        &meta,
        &host::metadata(host::SOURCE)?,
        true,
        true,
        installed_hash,
    )?;
    Ok(meta)
}
pub fn descriptor() -> Result<Json> {
    profile_pair()?;
    let a = account()?;
    Ok(
        json!({"schemaVersion":1,"profile":VERSION,"user":AGENT,"uid":a.uid,"gid":a.gid,"readerGid":a.reader,
    "stateDirectory":STATE,"socket":SOCK,"unitSha256":installed_hash(VENDOR_UNIT)?,
    "binarySha256":installed_hash(DAEMON)?,"sourceManifestSha256":installed_hash(host::SOURCE)?}),
    )
}
pub fn no_override(prefix: &str, vendors: &[&str]) -> Result<()> {
    for dir in UNIT_PATHS {
        if !exists(dir)? {
            continue;
        }
        host::parents(Path::new(dir).join(".admission"))?;
        for name in names(dir)? {
            ensure!(
                !name.starts_with(prefix) || (dir == VENDOR && vendors.contains(&name.as_str())),
                "unexpected unit or instance override"
            );
        }
    }
    Ok(())
}
pub fn exact_unit(name: &str, vendor: &str) -> Result<()> {
    if host::systemd() {
        let info = host::properties(name, "LoadState,FragmentPath,DropInPaths")?;
        host::reviewed_unit(&info, vendor)?;
        ensure!(
            host::prop(&info, "FragmentPath") == format!("{VENDOR}/{vendor}"),
            "unexpected unit origin"
        );
    }
    Ok(())
}
pub fn reader_pair() -> Result<String> {
    let bytes = host::asset(READER, 0o644, 65536)?;
    let v = decode(&bytes)?;
    paired_files(
        &v,
        &host::metadata(host::SOURCE)?,
        false,
        true,
        installed_hash,
    )?;
    no_override(
        "kura-management-enrollment-reader",
        &[READ_SOCKET, READ_UNIT],
    )?;
    exact_unit(READ_SOCKET, READ_SOCKET)?;
    exact_unit(
        "kura-management-enrollment-reader@admission.service",
        READ_UNIT,
    )?;
    Ok(sha(bytes))
}
pub fn validate_dirs(desc: &Json) -> Result<()> {
    for path in PROFILES {
        host::parents(path)?;
    }
    check_dir(ADMIN, 0, 0, 0o700)?;
    check_dir(ETC, 0, 0, 0o700)?;
    check_dir(PUBLIC, 0, 0, 0o755)?;
    check_dir(
        STATE,
        grant::uid(desc, "uid")?,
        grant::uid(desc, "gid")?,
        0o700,
    )
}
pub fn initialization(expected: Option<&str>) -> Result<Json> {
    no_paths(&[INIT_PENDING])?;
    let initial = load(INIT)?;
    keys(
        &initial,
        &[
            "schemaVersion",
            "operationId",
            "identity",
            "remoteEnabled",
            "unitStarted",
            "continuitySha256",
        ],
    )?;
    ensure!(
        initial["schemaVersion"] == 1
            && initial["remoteEnabled"] == false
            && initial["unitStarted"] == false,
        "invalid initialization receipt"
    );
    let id = installation(&initial)?;
    if let Some(expected) = expected {
        ensure!(id == uuid(expected)?, "different native initialization");
    }
    Ok(initial)
}
pub fn settings(uid: Option<u32>, remote: bool) -> String {
    // Environment order is part of the original peer snapshot.
    format!(
        concat!(
            "AGENT_RUNTIME_IDENTITY={}\nAGENT_STATE_DB={}\nAGENT_SOCKET={}\nAGENT_KURA_UID={}\nAGENT_ADMIN_UID=0\n",
            "AGENT_REMOTE_ENABLED=0\nAGENT_KURA_REMOTE_MANAGEMENT={}\nAGENT_NETWORK_INTERFACES=\nAGENT_KURA_NETWORK_INTERFACES=\n",
            "AGENT_NETWORK_ALLOW_VIRTUAL_FIXTURE=0\nAGENT_FIREWALL_WRITE=0\nAGENT_SYSTEM_CONTROL_REMOTE=0\nRUST_LOG=info\n"
        ),
        IDENTITY,
        DB,
        SOCK,
        uid.unwrap_or(u32::MAX),
        u8::from(remote)
    )
}
pub fn parse_env(raw: &str) -> Result<BTreeMap<String, String>> {
    let mut map = BTreeMap::new();
    for line in raw.lines() {
        let (k, v) = line.split_once('=').context("invalid environment")?;
        ensure!(
            !k.is_empty() && map.insert(k.to_owned(), v.to_owned()).is_none(),
            "ambiguous environment"
        );
    }
    Ok(map)
}
pub fn process(desc: &Json, program: &str) -> Result<Command> {
    let mut cmd = host::as_user(
        grant::uid(desc, "uid")?,
        grant::uid(desc, "gid")?,
        Some(grant::uid(desc, "readerGid")?),
    );
    cmd.args([
        "--bounding-set=-all",
        "--inh-caps=-all",
        "--ambient-caps=-all",
        program,
    ])
    .env("PATH", "/usr/bin:/bin");
    Ok(cmd)
}
pub fn provision(op: &str) -> Result<Json> {
    uuid(op)?;
    host::stopped(host::OLD_UNIT)?;
    host::stopped(UNIT)?;
    for dir in [host::LEGACY, host::OLD_STATE] {
        if exists(dir)? {
            ensure!(
                fs::symlink_metadata(dir)?.is_dir() && names(dir)?.is_empty(),
                "retained legacy Agent data requires explicit migration"
            );
        }
    }
    no_paths(&PROFILES)?;
    let desc = descriptor()?;
    let uid = grant::uid(&desc, "uid")?;
    let gid = grant::uid(&desc, "gid")?;
    for path in PROFILES {
        host::parents(path)?;
    }
    mkdir(ADMIN)?;
    let mut pending = json!({"schemaVersion":1,"operationId":op,"identity":desc,"remoteEnabled":false,"unitStarted":false});
    create(INIT_PENDING, encode(&pending)?)?;
    mkdir(ETC)?;
    directory(PUBLIC, 0, 0, 0o755)?;
    directory(STATE, uid, gid, 0o700)?;
    let env = settings(None, false);
    create(ENV, &env)?;
    publish(IDENTITY, encode(&desc)?, 0, 0, 0o644, false)?;
    publish(
        MARKER,
        encode(&json!({"schemaVersion":1,"operationId":op}))?,
        uid,
        gid,
        0o600,
        false,
    )?;
    let reply = run(
        process(&desc, DAEMON)?
            .args(["initialize-native-state", "--operation-id", op])
            .envs(parse_env(&env)?),
        &[],
        65536,
        30,
    )?;
    ensure!(
        decode(reply)? == json!({"schemaVersion":1,"operationId":op,"stateCreated":true}),
        "uncertain native state bootstrap; preserve original UUID"
    );
    let continuity = encode(&state::continuity(op, &desc, true)?)?;
    publish(CONTINUITY, &continuity, 0, 0, 0o644, false)?;
    pending["continuitySha256"] = json!(sha(continuity));
    create(INIT, encode(&pending)?)?;
    remove(INIT_PENDING)?;
    Ok(desc)
}
pub fn write_policy(init: &str, enabled: bool) -> Result<Vec<u8>> {
    encode(&json!({"schemaVersion":1,"initializationId":uuid(init)?,"enabled":enabled}))
}
pub fn writes(init: &str) -> Result<bool> {
    uuid(init)?;
    if !exists(WRITE)? {
        return Ok(false);
    }
    let bytes = host::asset(WRITE, 0o644, 256)?;
    for enabled in [false, true] {
        if bytes == write_policy(init, enabled)? {
            return Ok(enabled);
        }
    }
    bail!("configuration policy differs from original installation")
}
pub fn daemon_invocation() -> Result<String> {
    let invocation = std::env::var("INVOCATION_ID")?;
    ensure!(
        host::systemd() && invocation.len() == 32 && digest(&invocation.repeat(2)),
        "active systemd start required"
    );
    let fields = host::properties(UNIT, "ActiveState,ControlPID,InvocationID")?;
    ensure!(
        fields.len() == 3
            && host::prop(&fields, "ActiveState") == "activating"
            && host::prop(&fields, "ControlPID") == std::process::id().to_string()
            && host::prop(&fields, "InvocationID") == invocation,
        "expected exact service pre-start process"
    );
    Ok(invocation)
}
pub fn attest(identity: &Json, peer: Option<&Json>) -> Result<()> {
    let raw = host::asset(IDENTITY, 0o644, 4096)?;
    ensure!(decode(&raw)? == *identity, "native identity changed");
    let root = fs::metadata("/")?;
    let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id")?;
    let mut binding = json!({"schema":1,"invocationId":daemon_invocation()?,"bootId":uuid(boot.trim())?,
     "rootDevice":root.dev(),"rootInode":root.ino(),"identitySha256":sha(raw)});
    if let Some(peer) = peer
        && has(peer, "coreNetworkingDropInSha256")
        && !exists("/usr/lib/systemd/system/kura.service.d/kura-networking.conf")?
    {
        let bytes = host::asset(PEER, 0o644, 8192)?;
        ensure!(
            decode(&bytes)? == *peer,
            "original peer changed during Networking removal"
        );
        let mut removal = binding.clone();
        removal["peerSha256"] = json!(sha(bytes));
        directory("/run/kura-native-peer", 0, 0, 0o755)?;
        publish(
            "/run/kura-native-peer/networking-removal.json",
            encode(&removal)?,
            0,
            0,
            0o644,
            true,
        )?;
    }
    binding["purpose"] = json!("yofc.kura.native-snapshot-validation-peer.v1");
    mkdir("/run/kura-native-snapshot-validation")?;
    publish(
        "/run/kura-native-snapshot-validation/agent.json",
        encode(&binding)?,
        0,
        0,
        0o600,
        true,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn dedicated_identity_refuses_alias_shell_and_extra_group() {
        let a = Account {
            uid: 995,
            gid: 993,
            reader: 994,
        };
        let p = "kura-management-agent:x:995:994::/nonexistent:/usr/sbin/nologin";
        validate_account(a, p, "kura-management-agent:x:994:").unwrap();
        assert!(validate_account(a, &p.replace("nologin", "bash"), "").is_err());
        assert!(validate_account(a, &format!("{p}\nother:x:995:99::/:/bin/false"), "").is_err());
        assert!(validate_account(a, p, "other:x:2:kura-management-agent").is_err());
    }
    #[test]
    fn defaults_are_unbound_and_environment_cannot_duplicate() {
        let env = settings(None, false);
        let parsed = parse_env(&env).unwrap();
        assert_eq!(parsed["AGENT_KURA_UID"], "4294967295");
        assert_eq!(parsed["AGENT_REMOTE_ENABLED"], "0");
        assert_eq!(parsed["AGENT_KURA_REMOTE_MANAGEMENT"], "0");
        assert_eq!(parsed.len(), 13);
        assert!(parse_env(&(env + "AGENT_KURA_UID=0\n")).is_err());
    }
    #[test]
    fn old_and_new_layouts_do_not_mix() {
        let mut v = json!({"schemaVersion":1,"profile":VERSION,"files":{}});
        let mut source = json!({"schemaVersion":2,"sourceFiles":[]});
        for name in [
            "src/bin/yofc-agent-admin.rs",
            "src/bin/admin/rights.rs",
            "src/bin/admin/native/profile.rs",
        ] {
            source["sourceFiles"]
                .as_array_mut()
                .unwrap()
                .push(json!({"path":name,"sha256":sha(name)}));
        }
        for path in file_set(true, true) {
            v["files"][&path] = json!(sha(&path));
            if path != TOOL {
                source["sourceFiles"].as_array_mut().unwrap().push(json!({"path":format!("packaging/{}",path.rsplit('/').next().unwrap()),"sha256":sha(&path)}));
            }
        }
        paired_files(&v, &source, true, false, |p| Ok(sha(p))).unwrap();
        assert!(paired_files(&v, &source, true, false, |_| Ok(sha("different"))).is_err());
        v["files"][OLD_RUNTIME] = json!(sha(OLD_RUNTIME));
        assert!(paired_files(&v, &source, true, true, |p| Ok(sha(p))).is_err());
    }
}
