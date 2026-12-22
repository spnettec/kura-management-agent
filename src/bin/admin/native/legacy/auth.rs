// SPDX-License-Identifier: EPL-2.0
//! Immutable local authorizations. Repeating an operation observes the
//! original decision, including uncertainty, without re-granting access.
use super::*;
const USERS: [(&str, &str); 2] = [("kurad", CORE), ("kura-netplan", "kura-netplan.service")];
const DROPIN: &str = "# Managed by kura-management-agent setup; read-only UDS access.\n[Service]\nSupplementaryGroups=kura-management\n";
const READER_ROOT: &str = "/opt/eclipse/kura/data/management-enrollment";
const GRANT: &str = "grant-kura-enrollment";
const READER_KEY: &str = "AGENT_KURA_ENROLLMENT_READER_SOCKET";
const READER_DIR: &str = "AGENT_KURA_ENROLLMENT_DIR";
const SUFFIXES: [&str; 5] = [
    "intent.json",
    "previous.env",
    "requested.env",
    "grant.json",
    "result.json",
];
fn service(name: &str) -> Result<&'static str> {
    USERS
        .iter()
        .find(|r| r.0 == name)
        .map(|r| r.1)
        .context("only packaged Kura service accounts can be authorized")
}
fn dropin(unit: &str) -> PathBuf {
    Path::new("/etc/systemd/system").join(format!("{unit}.d/agent-authorization.conf"))
}
fn protected(path: &Path) -> Result<Vec<u8>> {
    host::parents(path)?;
    read_stable(path, 65536, |m| {
        ensure!(
            m.uid() == 0 && m.is_file() && m.nlink() == 1 && m.mode() & 0o7022 == 0,
            "unsafe service file"
        );
        Ok(())
    })
}
pub fn dropins() -> Result<BTreeMap<&'static str, PathBuf>> {
    let mut found = BTreeMap::new();
    for (name, unit) in USERS {
        let path = dropin(unit);
        host::parents(&path)?;
        if exists(&path)? {
            ensure!(
                protected(&path)? == DROPIN.as_bytes(),
                "modified service authorization"
            );
            found.insert(name, path);
        }
    }
    Ok(found)
}
fn verify_service(input: &str, username: &str) -> Result<()> {
    let mut active = false;
    let mut users = vec![];
    for line in input.lines().map(str::trim) {
        if line.starts_with('[') {
            active = line == "[Service]";
        } else if active && let Some(s) = line.strip_prefix("User=") {
            users.push(s);
        }
    }
    ensure!(
        users == [username],
        "service User differs from package account"
    );
    Ok(())
}
fn account(name: &str, live: bool) -> Result<u32> {
    let unit = service(name)?;
    let (uid, gid) = user(name)?;
    ensure!(
        uid > 0 && uid < u32::MAX && gid > 0,
        "non-root Kura service account required"
    );
    if live {
        let raw = protected(&Path::new(VENDOR).join(unit))?;
        verify_service(std::str::from_utf8(&raw)?, name)?;
        if host::systemd() {
            let props = host::properties(unit, "LoadState,User")?;
            ensure!(
                host::prop(&props, "LoadState") == "loaded" && host::prop(&props, "User") == name,
                "effective service User differs"
            );
        }
    }
    Ok(uid)
}
fn path(op: &str, suffix: &str) -> PathBuf {
    Path::new(AUTH).join(format!("{op}.{suffix}"))
}
fn actor(name: &str) -> Result<()> {
    ensure!(
        !name.is_empty()
            && name.len() <= 128
            && !regex::Regex::new(r"[\p{C}\p{Z}&&[^ ]]")?.is_match(name)
            && name.chars().all(|c| !c.is_control()),
        "invalid authorization operator"
    );
    Ok(())
}
fn grant_from(v: &Json) -> Result<Json> {
    actor(field(v, "operator")?)?;
    assert_digest(v, "pairSha256")?;
    ensure!(
        v["schemaVersion"] == 1
            && v["sourceUid"]
                .as_u64()
                .is_some_and(|u| (1..u32::MAX as u64).contains(&u))
            && v["sourceRoot"] == READER_ROOT
            && v["socket"] == SOCKET,
        "invalid reader identity"
    );
    Ok(
        json!({"schemaVersion":1,"requestId":id(v)?,"sourceUid":v["sourceUid"],"sourceRoot":READER_ROOT,"socket":SOCKET,
       "pairSha256":v["pairSha256"],"operator":v["operator"]}),
    )
}
fn receipt(intent: &Json, raw: &[u8]) -> Result<Json> {
    Ok(
        json!({"schemaVersion":1,"requestId":id(intent)?,"intentSha256":sha(raw),"settingsSha256":intent["envSha256"],
      "grantSha256":intent["grantSha256"],"unitStarted":false,"remoteEnabled":false}),
    )
}
pub fn status(op: &str) -> Result<Json> {
    uuid(op)?;
    let mut result =
        json!({"requestId":op,"phase":"UNKNOWN","transportNonDeliveryCertified":false});
    let source = path(op, "intent.json");
    if !exists(&source)? {
        if !exists(AUTH)? || !names(AUTH)?.iter().any(|name| name.contains(op)) {
            result["phase"] = json!("UNOBSERVED");
        }
        return Ok(result);
    }
    let raw = raw_bounded(source, 65536)?;
    let intent = decode(&raw)?;
    let grant = grant_from(&intent)?;
    ensure!(
        id(&intent)? == op && intent["action"] == GRANT && object(&intent)?.len() == 11,
        "different original authorization"
    );
    for name in ["previousEnvSha256", "envSha256", "grantSha256"] {
        assert_digest(&intent, name)?;
    }
    result["action"] = json!(GRANT);
    let target = path(op, "result.json");
    if !exists(&target)? {
        return Ok(result);
    }
    for (suffix, field) in [
        ("previous.env", "previousEnvSha256"),
        ("requested.env", "envSha256"),
        ("grant.json", "grantSha256"),
    ] {
        let bytes = raw_bounded(path(op, suffix), 65536)?;
        ensure!(
            sha(&bytes) == intent[field] && (suffix != "grant.json" || decode(bytes)? == grant),
            "authorization data changed"
        );
    }
    let proof = receipt(&intent, &raw)?;
    ensure!(load(target)? == proof, "authorization receipt changed");
    if exists(PENDING_AUTH)? && load(PENDING_AUTH)?["requestId"] == op {
        return Ok(result);
    }
    result["phase"] = json!("APPLIED");
    result["receipt"] = proof;
    Ok(result)
}
pub fn guard() -> Result<()> {
    no_paths(&[PENDING_AUTH])?;
    if exists(AUTH)? {
        check_dir(AUTH, 0, 0, 0o700)?;
        let files = names(AUTH)?;
        ensure!(files.len() <= 512, "archive prior authorization receipts");
        let mut ids = BTreeSet::new();
        for name in &files {
            let (op, suffix) = name.split_once('.').context("incomplete authorization")?;
            ensure!(SUFFIXES.contains(&suffix), "incomplete authorization");
            ids.insert(uuid(op)?);
        }
        for op in ids {
            ensure!(status(op)?["phase"] == "APPLIED", "unsettled authorization");
        }
    }
    Ok(())
}
fn authorized(map: &Settings, live: bool) -> Result<u32> {
    let uid = account("kurad", live)?;
    ensure!(
        value(map, LOCAL)? == uid.to_string() && dropins()?.keys().copied().eq(["kurad"]),
        "authorize the packaged Kura account first"
    );
    Ok(uid)
}
fn reader(map: &Settings) -> Result<()> {
    if !map.contains_key(READER_KEY) {
        return no_paths(&[ENROLLMENT]);
    }
    ensure!(
        value(map, READER_KEY)? == SOCKET && value(map, READER_DIR)? == READER_ROOT,
        "unexpected enrollment path"
    );
    let uid = authorized(map, false)?;
    let grant = load(ENROLLMENT)?;
    let result = status(id(&grant)?)?;
    ensure!(
        grant == grant_from(&grant)?
            && grant["sourceUid"] == uid
            && grant["pairSha256"] == profile::reader_pair()?
            && result["phase"] == "APPLIED"
            && load(path(id(&grant)?, "grant.json"))? == grant,
        "reader grant or original receipt differs"
    );
    Ok(())
}
pub fn check(require_remote: bool) -> Result<Settings> {
    guard()?;
    no_paths(&[
        INSTALLING,
        "/etc/kura-management-agent/..identity-installing.record-new",
        TRANSFERRING,
        CONTROL,
    ])?;
    let map = settings()?;
    reader(&map)?;
    let bound = BINDING.iter().any(|k| map.contains_key(*k));
    let expected = if bound {
        identity(
            value(&map, END)?,
            value(&map, ID)?,
            value(&map, GENERATION)?,
        )?
    } else {
        unbound()?;
        no_paths(&[TRUST, CERT, KEY, SIGNER])?;
        local()
    };
    paths(&map, &expected, bound)?;
    let managed = exists(MANAGED)?;
    ensure!(
        !bound || !managed,
        "legacy and managed identities cannot coexist"
    );
    remote(&map, bound || managed, require_remote)?;
    if exists(SIGNER)? {
        public_key(Path::new(SIGNER))?;
    }
    let uid = value(&map, LOCAL)?;
    if uid != UNSET {
        let profiles = dropins()?;
        ensure!(
            profiles.len() == 1,
            "ambiguous or missing Kura service authorization"
        );
        let (name, _) = profiles
            .first_key_value()
            .context("missing service profile")?;
        ensure!(
            account(name, false)?.to_string() == uid,
            "authorized Kura account changed"
        );
    }
    Ok(map)
}
pub fn init() -> Result<bool> {
    host::stopped(SERVICE)?;
    let fresh = !exists(SETTINGS)?;
    if fresh {
        ensure!(
            (!exists(DIR)? || names(DIR)?.is_empty())
                && (!exists(DATA)? || names(DATA)?.is_subset(&set(&[".package-v1"]))),
            "retained gateway data without settings"
        );
        mkdir(DIR)?;
        create(SETTINGS, serialize(&local()))?;
    }
    check(true)?;
    Ok(fresh)
}
pub fn generation() -> Result<()> {
    host::stopped(SERVICE)?;
    let mut map = settings()?;
    if let Some(old) = map.get(GENERATION) {
        ensure!(old == "1", "explicit identity transfer required");
    } else {
        no_paths(&[
            INSTALLING,
            "/etc/kura-management-agent/.agent.env.binding-generation",
        ])?;
        paths(
            &map,
            &identity(value(&map, END)?, value(&map, ID)?, "1")?,
            true,
        )?;
        map.insert(GENERATION.into(), "1".into());
        put(SETTINGS, serialize(&map))?;
    }
    check(false)?;
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_vendor_user_required() {
        verify_service("[Service]\nUser=kurad", "kurad").unwrap();
        for s in [
            "User=kurad",
            "[Unit]\nUser=kurad",
            "[Service]\nUser=kurad\nUser=root",
        ] {
            assert!(verify_service(s, "kurad").is_err());
        }
        assert!(service("root").is_err());
    }
    #[test]
    fn authorization_operator_has_a_byte_limit() {
        actor("网关管理员").unwrap();
        for s in ["a\nb", "\u{200b}", "\u{3000}", "", &"管".repeat(43)] {
            assert!(actor(s).is_err());
        }
    }
}
