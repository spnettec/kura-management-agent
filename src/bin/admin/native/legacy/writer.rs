// SPDX-License-Identifier: EPL-2.0
//! Inspect the previous writer without creating or migrating its database.
//! An observation exception is tied to one immutable transaction, never to
//! an entire subsystem.
use super::*;
use sqlx::{
    Connection,
    sqlite::{SqliteConnectOptions, SqliteConnection},
};
const OWNED: &str = "nm-ownership";
const TEMPLATE: &str = "nm-template";
pub fn nonempty(name: &str) -> Result<bool> {
    let dir = data(name);
    if !exists(&dir)? {
        return Ok(false);
    }
    evidence::protected_dir(&dir)?;
    ensure!(
        fs::symlink_metadata(&dir)?.mode() & 0o7777 == 0o700,
        "unsafe handover directory"
    );
    Ok(!names(dir)?.is_empty())
}
fn authenticated(dir: &str, name: &str, hash: Option<&Json>) -> Result<Json> {
    let path = data(dir).join(name);
    host::parents(&path)?;
    let f = state::open(&path)?;
    let m = f.metadata()?;
    ensure!(
        m.is_file()
            && m.uid() == 0
            && m.nlink() == 1
            && m.mode() & 0o7777 == 0o600
            && (1..=MAX_RECORD as u64).contains(&m.len()),
        "unsafe handover evidence"
    );
    let mut bytes = vec![];
    (&f).take(MAX_RECORD as u64 + 1).read_to_end(&mut bytes)?;
    state::stable(&path, &f, &m)?;
    ensure!(
        bytes.len() as u64 == m.len() && hash.is_none_or(|h| *h == sha(&bytes)),
        "handover proof changed"
    );
    let doc = decode(bytes)?;
    object(&doc)?;
    Ok(doc)
}
fn handover() -> Result<()> {
    let mut owner = Json::Null;
    let mut binding = Json::Null;
    let stream = nonempty(TEMPLATE)?;
    if nonempty(OWNED)? {
        owner = authenticated(OWNED, "transaction.json", None)?;
        let id = installation(&owner)?;
        ensure!(
            !Uuid::parse_str(id)?.is_nil()
                && owner["schemaVersion"] == 1
                && matches!(field(&owner, "state")?, "COMMITTED" | "CANCELLED"),
            "unsettled NM ownership"
        );
        let read = |name: &str, digest: &Json| {
            authenticated(OWNED, &format!("{id}.{name}.json"), Some(digest))
        };
        let plan = read("intent", &owner["planSha256"])?;
        let receipt = read("receipt", &owner["receiptSha256"])?;
        ensure!(
            plan["operationId"] == id
                && receipt
                    == json!({"schemaVersion":1,"operationId":id,"planSha256":owner["planSha256"],"state":owner["state"],"leaseSha256":receipt["leaseSha256"]}),
            "ownership receipt differs from original plan"
        );
        if owner["state"] == "COMMITTED" {
            let lease = read("lease", &receipt["leaseSha256"])?;
            ensure!(
                lease["operationId"] == id && lease["planSha256"] == owner["planSha256"],
                "ownership lease differs"
            );
        } else {
            ensure!(
                receipt["leaseSha256"].is_null(),
                "cancelled ownership has a lease"
            );
        }
        binding = plan["template"].clone();
        ensure!(
            binding.is_null() != stream,
            "missing paired NetworkManager template"
        );
    }
    if !stream {
        return Ok(());
    }
    let v = authenticated(TEMPLATE, "transaction.json", None)?;
    let id = installation(&v)?;
    let read = |name: &str, digest: Option<&Json>| {
        authenticated(TEMPLATE, &format!("{id}.{name}.json"), digest)
    };
    ensure!(
        !Uuid::parse_str(id)?.is_nil()
            && v["schemaVersion"] == 1
            && (owner.is_null() || owner["operationId"] == id)
            && read("intent", Some(&v["intentSha256"]))?["operationId"] == id,
        "template and ownership operations differ"
    );
    if v["phase"] == "CANCELLED" {
        ensure!(
            (owner.is_null() || owner["state"] == "CANCELLED")
                && read("cancel", None)?
                    == json!({"schemaVersion":1,"operationId":id,"intentSha256":v["intentSha256"],"state":"CANCELLED","readyReceiptSha256":v["receiptSha256"]}),
            "invalid template cancellation"
        );
    } else {
        ensure!(
            v["phase"] == "READY" && owner["state"] == "COMMITTED",
            "unsettled template"
        );
        let ready = read("receipt", Some(&v["receiptSha256"]))?;
        let mut original = assets::without(&ready, &["schemaVersion"])?;
        original["receiptSha256"] = v["receiptSha256"].clone();
        assert_digest(&v, "manifestSha256")?;
        ensure!(
            ready["schemaVersion"] == 1
                && original == binding
                && ready["operationId"] == id
                && ready["intentSha256"] == v["intentSha256"]
                && ready["manifestSha256"] == v["manifestSha256"],
            "ownership template proof differs"
        );
    }
    Ok(())
}
pub fn firewall() -> Result<bool> {
    for dir in ["/etc/systemd/system", "/run/systemd/system"] {
        ensure!(
            !exists(Path::new(dir).join(FIREWALL))?,
            "externally supplied firewall boot unit"
        );
    }
    let unit = format!("{VENDOR}/{FIREWALL}");
    let manifest = format!("{SHARE}/firewall-boot.json");
    if !exists(&unit)? && !exists(&manifest)? {
        return Ok(false);
    }
    let hash = sha(host::asset(&unit, 0o644, 16384)?);
    ensure!(
        public(manifest)?
            == json!({"schemaVersion":1,"runtimeProfile":hook::LEGACY_VERSION,"unitPath":unit,"unitSha256":hash}),
        "firewall boot unit and metadata differ"
    );
    if !host::systemd() {
        return Ok(false);
    }
    let f = host::properties(
        FIREWALL,
        "FragmentPath,DropInPaths,LoadState,ActiveState,MainPID,UnitFileState",
    )?;
    let prop = |key| host::prop(&f, key);
    let enabled = prop("UnitFileState") == "enabled";
    ensure!(
        prop("LoadState") == "loaded"
            && (prop("FragmentPath") == unit || prop("FragmentPath") == &unit[4..])
            && (if enabled {
                prop("DropInPaths")
                    .split_whitespace()
                    .all(|p| p == host::ADAPTER)
            } else {
                prop("UnitFileState") == "disabled"
            })
            && matches!(prop("ActiveState"), "inactive" | "failed")
            && prop("MainPID") == "0",
        "unexpected or running firewall boot unit"
    );
    Ok(enabled)
}
fn terminal(system: &str, raw: &[u8], observed: Option<&str>) -> Result<Json> {
    let v = decode(raw)?;
    let stage = field(&v, "state")?;
    if let Some(hash) = observed {
        ensure!(
            system == "firewall"
                && stage == "OBSERVED"
                && v["kind"] == "SOURCE_OBSERVATION"
                && sha(raw) == hash,
            "different observed firewall state"
        );
    } else {
        ensure!(
            match system {
                "network" | "firewall" => matches!(stage, "COMMITTED" | "ROLLED_BACK"),
                "recovery" => matches!(
                    stage,
                    "SUCCEEDED"
                        | "FAILED"
                        | "COMPLETED_APPROVED_CHECKS"
                        | "ORDINARY_ACTIVE_APPROVED_CHECKS"
                        | "ORDINARY_CANCELLED"
                ),
                _ => false,
            },
            "unresolved {system} transaction"
        );
    }
    Ok(v)
}
pub fn transactions(nm: bool, observed: Option<&str>) -> Result<()> {
    auth::guard()?;
    no_paths(&[CONTROL])?;
    evidence::control(&data("system-control"))?;
    if !nm {
        handover()?;
    }
    let early = data("firewall/boot-restore");
    if exists(&early)? {
        evidence::protected_dir(&early)?;
        ensure!(
            !exists(early.join("pending.json"))?,
            "resolve original firewall restore"
        );
    }
    for file in [
        "remote-management-pending.json",
        "remote-management-resolution.json",
        "identity-enrollment-pending.json",
    ] {
        ensure!(
            !exists(data(file))?,
            "settle remote and enrollment recovery first"
        );
    }
    for subsystem in ["network", "firewall", "recovery"] {
        let dir = data(subsystem);
        let path = dir.join("transaction.json");
        if exists(&path)? {
            host::parents(&path)?;
            let raw = read(&path, MAX_RECORD)?;
            let v = terminal(
                subsystem,
                &raw,
                observed.filter(|_| subsystem == "firewall"),
            )?;
            if v["state"] == "ORDINARY_CANCELLED" {
                ensure!(
                    raw == evidence::bytes(&path, true)?,
                    "changed cancellation journal"
                );
                evidence::cancelled(&dir, &v)?;
            }
        } else if subsystem == "recovery" {
            let c = dir.join("commands");
            if exists(&c)? {
                evidence::protected_dir(&c)?;
                ensure!(names(c)?.is_empty(), "missing recovery journal");
            }
        } else if subsystem == "firewall" {
            ensure!(observed.is_none(), "missing original firewall observation");
        }
    }
    evidence::boot(&data("ordinary-boot"))
}
fn snapshot() -> Result<BTreeMap<String, Zeroizing<Vec<u8>>>> {
    let mut files = BTreeMap::new();
    let gid = fs::symlink_metadata(DATA)?.gid();
    for file in ["results.sqlite", "results.sqlite-wal"] {
        let path = data(file);
        if exists(&path)? {
            host::parents(&path)?;
            let raw = read_stable(&path, 64 * 1024 * 1024, |m| {
                ensure!(
                    m.uid() == 0
                        && (m.gid() == 0 || m.gid() == gid)
                        && m.nlink() == 1
                        && m.is_file()
                        && m.mode() & 0o7777 == 0o600,
                    "unsafe execution inventory"
                );
                Ok(())
            })?;
            files.insert(file.to_owned(), Zeroizing::new(raw));
        }
    }
    ensure!(
        files.contains_key("results.sqlite"),
        "missing execution journal"
    );
    Ok(files)
}
async fn open(path: &Path) -> Result<SqliteConnection> {
    let opts = SqliteConnectOptions::new()
        .filename(path)
        .read_only(true)
        .create_if_missing(false)
        .busy_timeout(Duration::from_secs(2));
    Ok(SqliteConnection::connect_with(&opts).await?)
}
pub fn counts() -> Result<Json> {
    let files = snapshot()?;
    let folder = tempfile::Builder::new()
        .prefix("agent-inventory-")
        .tempdir_in("/run")?;
    for (name, data) in &files {
        create(folder.path().join(name), &**data)?;
    }
    let path = folder.path().join("results.sqlite");
    let counts = bounded(10, async {
        let mut db = open(&path).await?;
        let rows: Vec<(String, i64)> =
            sqlx::query_as("SELECT state, count(*) FROM executions GROUP BY state")
                .fetch_all(&mut db)
                .await?;
        db.close().await?;
        Ok(rows.into_iter().collect::<BTreeMap<_, _>>())
    })?;
    ensure!(files == snapshot()?, "execution journal changed");
    Ok(json!(counts))
}
async fn settled(path: &Path) -> Result<()> {
    let mut db = open(path).await?;
    let table: Option<i64> =
        sqlx::query_scalar("SELECT 1 FROM sqlite_master WHERE type='table' AND name='executions'")
            .fetch_optional(&mut db)
            .await?;
    if table.is_some() {
        let pending:Option<i64>=sqlx::query_scalar("SELECT 1 FROM executions WHERE state IN ('RUNNING','UNKNOWN') AND operation NOT IN (1,2,3,4,8,9,11,15,20,23) LIMIT 1").fetch_optional(&mut db).await?;
        ensure!(
            pending.is_none(),
            "settle uncertain executions before maintenance"
        );
    }
    db.close().await?;
    Ok(())
}
pub fn guard(nm: bool, observed: Option<&str>) -> Result<()> {
    if !nm && observed.is_none() {
        host::stopped(SERVICE)?;
    }
    firewall()?;
    ensure!(
        !exists(SETTINGS)?
            || settings()?
                .get("AGENT_NETWORK_INTERFACES")
                .is_none_or(String::is_empty),
        "hand over network writer first"
    );
    transactions(nm, observed)?;
    let path = data("results.sqlite");
    if exists(&path)? {
        host::parents(&path)?;
        let f = state::open(&path)?;
        let m = f.metadata()?;
        ensure!(
            m.is_file() && m.nlink() == 1 && m.uid() == 0 && m.mode() & 0o022 == 0,
            "unexpected execution journal"
        );
        bounded(12, settled(&path))?;
        state::stable(path, &f, &m)?;
    }
    Ok(())
}
pub fn stopped() -> Result<()> {
    guard(false, None)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn observation_only_admits_one_exact_transaction() {
        let raw = br#"{"state":"OBSERVED","kind":"SOURCE_OBSERVATION"}"#;
        terminal("firewall", raw, Some(&sha(raw))).unwrap();
        assert!(terminal("firewall", raw, None).is_err());
        assert!(terminal("firewall", raw, Some(&sha(b"x"))).is_err());
        assert!(terminal("network", raw, Some(&sha(raw))).is_err());
        assert!(terminal("recovery", br#"{"state":"UNKNOWN"}"#, None).is_err());
    }
    #[test]
    fn execution_admission_refuses_pending_writes_and_allows_readers() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("db");
        bounded(10, async {
            let mut connection = SqliteConnection::connect_with(
                &SqliteConnectOptions::new()
                    .filename(&db)
                    .create_if_missing(true),
            )
            .await?;
            sqlx::query("CREATE TABLE executions (state TEXT, operation INTEGER)")
                .execute(&mut connection)
                .await?;
            sqlx::query("INSERT INTO executions VALUES ('UNKNOWN',1),('SUCCEEDED',12)")
                .execute(&mut connection)
                .await?;
            settled(&db).await?;
            sqlx::query("INSERT INTO executions VALUES ('UNKNOWN',12)")
                .execute(&mut connection)
                .await?;
            ensure!(settled(&db).await.is_err(), "unresolved write should block");
            Ok(())
        })
        .unwrap();
    }
}

const INTERFACES: &str = "AGENT_NETWORK_INTERFACES";
fn interfaces(list: &str) -> Result<()> {
    let mut seen = BTreeSet::new();
    for name in list.split(',') {
        ensure!(
            (1..=15).contains(&name.len())
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
                && seen.insert(name),
            "invalid or duplicate interface"
        );
    }
    Ok(())
}
pub fn delegate(list: &str, name: &str) -> Result<()> {
    operator(name)?;
    interfaces(list)?;
    host::stopped(SERVICE)?;
    transactions(false, None)?;
    let mut map = settings()?;
    ensure!(
        map.get(INTERFACES).is_none_or(String::is_empty)
            && !exists(data("network/confirmed.json"))?,
        "hand over the current writer and confirmed configuration first"
    );
    map.insert(INTERFACES.into(), list.to_owned());
    put(SETTINGS, serialize(&map))?;
    auth::check(true)?;
    Ok(())
}
pub fn release(name: &str, discard: bool) -> Result<()> {
    operator(name)?;
    host::stopped(SERVICE)?;
    transactions(false, None)?;
    let mut map = settings()?;
    let list = map.get(INTERFACES).map_or("", String::as_str);
    let path = data("network/confirmed.json");
    if exists(&path)? {
        host::parents(&path)?;
        let bytes = read(&path, MAX_RECORD)?;
        let original = decode(&bytes)?;
        let yaml = original["yaml"].as_str().filter(|s| !s.is_empty());
        let managed = Path::new("/etc/netplan/90-yofc-managed.yaml");
        let present = exists(managed)?;
        if let Some(text) = yaml
            && present
        {
            host::parents(managed)?;
            ensure!(
                read(managed, MAX_RECORD)? == text.as_bytes(),
                "managed Netplan file differs from confirmed contents"
            );
        }
        let base = data("network/handovers");
        mkdir(&base)?;
        let next = names(&base)?
            .iter()
            .filter_map(|s| {
                s.parse::<u32>()
                    .ok()
                    .filter(|n| *n > 0 && n.to_string() == *s)
            })
            .max()
            .unwrap_or(0)
            .checked_add(1)
            .context("handover count exceeded")?;
        let dir = base.join(next.to_string());
        mkdir(&dir)?;
        create(dir.join("confirmed.json"), &bytes)?;
        if let Some(text) = yaml
            && present
            && discard
        {
            ensure!(
                read(managed, MAX_RECORD)? == text.as_bytes(),
                "managed Netplan file changed"
            );
            remove(managed)?;
        }
        let receipt = json!({"schema":"yofc.agent.network-writer-handover.v1","interfaces":list,"revision":original["revision"],
           "confirmedYamlSha256":yaml.map(sha),"keptManagedConfigFile":yaml.is_none() || exists(managed)?,
           "operator":name,"handedOverAtUnixMs":SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis()});
        create(dir.join("receipt.json"), encode(&receipt)?)?;
        ensure!(
            read(&path, MAX_RECORD)? == bytes,
            "confirmed network changed"
        );
        remove(path)?;
    } else {
        ensure!(
            !list.is_empty() && !discard,
            "missing original confirmed network"
        );
    }
    map.insert(INTERFACES.into(), String::new());
    put(SETTINGS, serialize(&map))?;
    auth::check(true)?;
    Ok(())
}
#[cfg(test)]
mod delegation_tests {
    use super::*;
    #[test]
    fn writer_interfaces_are_unique_and_bounded() {
        interfaces("eth0.1,eth_2,wan-3").unwrap();
        for list in ["", ",eth0", "en0,en0", "eth0/1", "0123456789012345", "a\nb"] {
            assert!(interfaces(list).is_err());
        }
    }
}
