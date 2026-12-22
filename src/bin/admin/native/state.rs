// SPDX-License-Identifier: EPL-2.0
//! A generation can be inspected without initializing SQLite, creating a
//! journal, consuming an uncheckpointed WAL or accepting a different inode.
use super::*;
use sha2::{Digest, Sha256};
use sqlx::ConnectOptions;
use sqlx::{
    Connection,
    sqlite::{SqliteConnectOptions, SqliteConnection},
};
use zeroize::Zeroizing;
pub const LIMIT: u64 = 8 * 1024 * 1024 * 1024;
pub const TABLES: [&str; 8] = [
    "results",
    "imported_remote_originals",
    "imported_remote_connection_barriers",
    "imported_remote_connection_confirmations",
    "firewall_execution_authorities",
    "executions",
    "execution_resolutions",
    "native_profile_generation",
];
pub fn open(path: impl AsRef<Path>) -> Result<File> {
    Ok(OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC | libc::O_NOATIME)
        .open(path)?)
}
pub fn stable(path: impl AsRef<Path>, f: &File, before: &fs::Metadata) -> Result<()> {
    ensure!(
        stamp(before) == stamp(&f.metadata()?)
            && stamp(before) == stamp(&fs::symlink_metadata(path)?),
        "original state changed during inspection"
    );
    Ok(())
}
pub fn owned(m: &fs::Metadata, identity: &Json) -> Result<()> {
    ensure!(
        identity["uid"] == m.uid() && identity["gid"] == m.gid() && m.uid() > 0 && m.gid() > 0,
        "original Agent owner required"
    );
    Ok(())
}
pub fn bound(m: &fs::Metadata, identity: &Json, limit: u64) -> Result<()> {
    owned(m, identity)?;
    ensure!(
        m.is_file() && m.nlink() == 1 && m.mode() & 0o7777 == 0o600 && m.len() <= limit,
        "unsafe original native file"
    );
    Ok(())
}
pub fn runtime_file(path: impl AsRef<Path>, identity: &Json, limit: u64) -> Result<Vec<u8>> {
    let path = path.as_ref();
    let f = open(path)?;
    let m = f.metadata()?;
    bound(&m, identity, limit)?;
    let mut buf = vec![];
    (&f).take(limit + 1).read_to_end(&mut buf)?;
    ensure!(buf.len() as u64 == m.len(), "changed runtime file");
    stable(path, &f, &m)?;
    Ok(buf)
}
pub fn file_hash(f: &File, len: u64) -> Result<String> {
    let mut digest = Sha256::new();
    let n = std::io::copy(&mut f.take(len + 1), &mut digest)?;
    ensure!(n == len, "changed file size");
    Ok(format!("{:x}", digest.finalize()))
}
pub async fn database(file: &File) -> Result<SqliteConnection> {
    // Open the file that passed the ownership checks. immutable=1 suppresses
    // SQLite's side-file creation even on a read-only WAL database.
    let mut conn = SqliteConnectOptions::new()
        .filename(format!("/proc/self/fd/{}", file.as_raw_fd()))
        .read_only(true)
        .immutable(true)
        .busy_timeout(Duration::ZERO)
        .pragma("trusted_schema", "OFF")
        .pragma("query_only", "ON")
        .connect()
        .await?;
    {
        let mut handle = conn.lock_handle().await?;
        // SAFETY: sqlx has excluded its worker for this handle's lifetime.
        unsafe {
            libsqlite3_sys::sqlite3_limit(
                handle.as_raw_handle().as_ptr(),
                libsqlite3_sys::SQLITE_LIMIT_LENGTH,
                65536,
            );
        }
        let mut budget = 100u32;
        handle.set_progress_handler(1000, move || {
            budget = budget.saturating_sub(1);
            budget > 0
        });
    }
    Ok(conn)
}
fn generation(file: &File, operation: &str) -> Result<()> {
    bounded(5, async {
        let mut conn = database(file).await?;
        let rows = sqlx::query_as::<_, (i64, String)>(
            "SELECT singleton,operation_id FROM native_profile_generation LIMIT 2",
        )
        .fetch_all(&mut conn)
        .await?;
        ensure!(
            rows.len() == 1 && rows[0].0 == 1 && rows[0].1 == operation,
            "native generation requires original recovery"
        );
        conn.close().await?;
        Ok(())
    })
}
pub fn require_empty() -> Result<()> {
    let fd = open(DB)?;
    let before = fd.metadata()?;
    bounded(5, async {
        let mut conn = database(&fd).await?;
        let tables: BTreeSet<_> =
            sqlx::query_scalar::<_, String>("SELECT name FROM sqlite_master WHERE type='table'")
                .fetch_all(&mut conn)
                .await?
                .into_iter()
                .collect();
        ensure!(tables == set(&TABLES), "unexpected native tables");
        for name in TABLES.iter().filter(|n| **n != "native_profile_generation") {
            let query = format!("SELECT count(*) FROM {name}");
            ensure!(
                sqlx::query_scalar::<_, i64>(&query)
                    .fetch_one(&mut conn)
                    .await?
                    == 0,
                "retained business requires full maintenance"
            );
        }
        conn.close().await?;
        Ok(())
    })?;
    stable(DB, &fd, &before)
}
pub fn continuity(operation: &str, identity: &Json, include_overlay: bool) -> Result<Json> {
    let mut result = json!({"schemaVersion":1,"operationId":operation,"stateDirectory":STATE});
    for (path, label, limit) in [(DB, "database", LIMIT), (PLAN_KEY, "planKey", 32)] {
        let f = open(path)?;
        let m = f.metadata()?;
        bound(&m, identity, limit)?;
        let mut item = json!({"device":m.dev(),"inode":m.ino()});
        if path == PLAN_KEY {
            ensure!(m.len() == 32, "native plan key requires original recovery");
            item["sha256"] = json!(file_hash(&f, m.len())?);
        } else {
            ensure!(
                m.len() >= 4096,
                "native database requires original recovery"
            );
            generation(&f, operation)?;
        }
        stable(path, &f, &m)?;
        result[label] = item;
    }
    if include_overlay {
        let state =
            json!({(DB):[result["database"]["device"]],(PLAN_KEY):[result["planKey"]["device"]]});
        if let Some(value) = overlay(&state)? {
            result["rootOverlay"] = value;
        }
    }
    Ok(result)
}
pub fn overlay(state: &Json) -> Result<Option<Json>> {
    let mut bytes = Vec::new();
    File::open("/proc/self/mountinfo")?
        .take(2 * 1024 * 1024 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > 2 * 1024 * 1024 {
        return Ok(None);
    }
    let Ok(raw) = std::str::from_utf8(&bytes) else {
        return Ok(None);
    };
    Ok(find_overlay(state, raw, fs::metadata("/")?.dev()))
}
fn find_overlay(state: &Json, raw: &str, dev: u64) -> Option<Json> {
    let mut root = None;
    let escape = regex::Regex::new(r"\\([0-7]{3})").ok()?;
    for entry in raw.lines() {
        let (left, right) = entry.split_once(" - ")?;
        let fields: Vec<_> = left.split_whitespace().collect();
        if fields.len() < 6 {
            return None;
        }
        let point = escape.replace_all(fields[4], |caps: &regex::Captures<'_>| {
            char::from(u8::from_str_radix(&caps[1], 8).unwrap_or_default()).to_string()
        });
        if point == "/" {
            if root.is_some() {
                return None;
            }
            root = Some((
                fields[2],
                fields[3],
                right.split_whitespace().collect::<Vec<_>>(),
            ));
        } else if state
            .as_object()?
            .keys()
            .map(String::as_str)
            .chain([ETC, ADMIN, PUBLIC, STATE, "/var/lib/dpkg"])
            .any(|p| Path::new(p).starts_with(point.as_ref()))
        {
            return None;
        }
    }
    let (device, mount, fs) = root?;
    if mount != "/" || fs.len() != 3 || fs[0] != "overlay" || fs[1] != "overlay" {
        return None;
    }
    for name in ["upperdir=", "workdir=", "lowerdir="] {
        let mut values = fs[2].split(',').filter_map(|v| v.strip_prefix(name));
        if !values.next()?.starts_with('/') || values.next().is_some() {
            return None;
        }
    }
    if device != format!("{}:{}", libc::major(dev), libc::minor(dev))
        || state
            .as_object()?
            .values()
            .any(|v| v.get(0).and_then(Json::as_u64) != Some(dev))
    {
        return None;
    }
    Some(json!({"device":dev,"overlaySha256":sha(fs.join("\0"))}))
}
fn validate_continuity(mut expected: Json, actual: &Json) -> Result<()> {
    if let Some(mount) = expected.get("rootOverlay") {
        keys(mount, &["device", "overlaySha256"])?;
        let current = &actual["rootOverlay"];
        ensure!(
            !current.is_null()
                && mount["overlaySha256"] == current["overlaySha256"]
                && ["database", "planKey"]
                    .iter()
                    .all(|n| expected[*n]["device"] == mount["device"]),
            "overlay backing differs"
        );
        expected["rootOverlay"] = current.clone();
        for label in ["database", "planKey"] {
            expected[label]["device"] = current["device"].clone();
        }
    }
    ensure!(
        &expected == actual,
        "native state continuity changed; preserve original recovery intent"
    );
    Ok(())
}
pub fn check_initial(original: &Json, identity: &Json) -> Result<()> {
    let op = installation(original)?;
    ensure!(
        decode(runtime_file(MARKER, identity, 4096)?)?
            == json!({"schemaVersion":1,"operationId":op}),
        "native marker differs from initialization"
    );
    let bytes = host::asset(CONTINUITY, 0o644, 4096)?;
    ensure!(
        original["continuitySha256"] == sha(&bytes),
        "original continuity record changed"
    );
    let expected = decode(bytes)?;
    let current = continuity(op, identity, has(&expected, "rootOverlay"))?;
    validate_continuity(expected, &current)
}

pub fn locks(identity: &Json) -> Result<Vec<File>> {
    let mut locks = vec![];
    for leaf in ["system-change.lock", "network/coordinator.lock"] {
        let path = Path::new(STATE).join(leaf);
        if !exists(&path)? {
            continue;
        }
        if leaf.contains('/') {
            check_dir(
                Path::new(STATE).join("network"),
                grant::uid(identity, "uid")?,
                grant::uid(identity, "gid")?,
                0o700,
            )?;
        }
        let f = open(&path)?;
        bound(&f.metadata()?, identity, 0)?;
        f.try_lock()
            .context("original native runtime writer remains active")?;
        host::pin(&path, &f)?;
        locks.push(f);
    }
    Ok(locks)
}
pub fn pair(identity: &Json, init: &str) -> Result<String> {
    let gid = grant::uid(identity, "readerGid")?;
    check_dir(PAIR, 0, gid, 0o750)?;
    let raw = raw(Path::new(PAIR).join("pair.json"), 0o644)?;
    let pair = decode(&raw)?;
    ensure!(
        pair["initializationId"] == init && super::super::pair::valid_id(field(&pair, "gateway")?),
        "different online registration"
    );
    tls::authority(field(&pair, "endpoint")?, true)?;
    for (name, k) in [
        ("ca.pem", "caSha256"),
        ("client.pem", "certSha256"),
        ("client.key", "keySha256"),
    ] {
        let (uid, gid, mode) = if name == "client.key" {
            (grant::uid(identity, "uid")?, gid, 0o400)
        } else {
            (0, 0, 0o644)
        };
        let bytes = Zeroizing::new(fixed(Path::new(PAIR).join(name), uid, gid, mode, 65536)?);
        ensure!(
            !bytes.is_empty() && sha(bytes.as_slice()) == pair[k],
            "retain original Agent credentials"
        );
    }
    Ok(sha(raw))
}

#[cfg(test)]
mod tests {
    use super::*;
    use sqlx::ConnectOptions;
    #[test]
    fn immutable_generation_check_never_creates_side_files() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db");
        let op = new_id();
        bounded(5, async {
            let mut c = SqliteConnectOptions::new()
                .filename(&path)
                .create_if_missing(true)
                .connect()
                .await?;
            sqlx::query(
                "CREATE TABLE native_profile_generation(singleton INTEGER, operation_id TEXT)",
            )
            .execute(&mut c)
            .await?;
            sqlx::query("INSERT INTO native_profile_generation VALUES(1,?)")
                .bind(&op)
                .execute(&mut c)
                .await?;
            c.close().await?;
            Ok(())
        })
        .unwrap();
        let before = fs::read(&path).unwrap();
        let f = open(&path).unwrap();
        generation(&f, &op).unwrap();
        assert!(generation(&f, &new_id()).is_err());
        assert_eq!(names(dir.path()).unwrap(), set(&["db"]));
        assert_eq!(before, fs::read(&path).unwrap());
    }
    #[test]
    fn remounted_overlay_requires_same_backing_and_original_inodes() {
        let dev = libc::makedev(0, 7);
        let state = json!({(DB):[dev]});
        let raw =
            "12 1 0:7 / / rw - overlay overlay rw,upperdir=/upper,workdir=/work,lowerdir=/lower";
        let mount = find_overlay(&state, raw, dev).unwrap();
        assert!(
            find_overlay(
                &state,
                &format!("{raw}\n13 12 0:1 / /var/lib rw - tmpfs tmpfs rw"),
                dev
            )
            .is_none()
        );
        let mut expected = json!({"database":{"device":dev,"inode":1},"planKey":{"device":dev,"inode":2},"rootOverlay":mount});
        let mut actual = expected.clone();
        for item in ["database", "planKey", "rootOverlay"] {
            actual[item]["device"] = json!(88);
        }
        validate_continuity(expected.clone(), &actual).unwrap();
        expected["planKey"]["inode"] = json!(9);
        assert!(validate_continuity(expected, &actual).is_err());
        actual["rootOverlay"]["overlaySha256"] = json!(sha("other"));
        assert!(validate_continuity(json!({"rootOverlay":mount}), &actual).is_err());
    }
}
