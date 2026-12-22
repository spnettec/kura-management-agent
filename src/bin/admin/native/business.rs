// SPDX-License-Identifier: EPL-2.0
//! Inspect encrypted execution state under the dedicated Agent UID. Root
//! copies fixed byte streams and checks receipts, never replays SQL or tasks.
use super::*;
use sha2::{Digest, Sha256};
use std::os::{fd::FromRawFd, unix::process::CommandExt};
pub const BUSINESS_PROFILE: &str = "native-retained-business-source-v1";
const WAL: &str = "/var/lib/kura-management-agent-runtime/results.sqlite-wal";
const SHM: &str = "/var/lib/kura-management-agent-runtime/results.sqlite-shm";
const WRITER: &str = "/var/lib/kura-management-nm-writer";
const WRITER_LOCK: &str = "/var/lib/kura-management-nm-writer/system-change.lock";
pub fn count(n: &Json, limit: u64) -> Result<u64> {
    n.as_u64()
        .filter(|v| *v <= limit)
        .context("invalid retained count or size")
}
pub fn report(v: &Json, desc: &Json, init: &str, state: Option<&Json>) -> Result<()> {
    keys(
        v,
        &[
            "schemaVersion",
            "profile",
            "nativeUid",
            "nativeGid",
            "noNewPrivileges",
            "inputFiles",
            "inventory",
        ],
    )?;
    ensure!(
        v["schemaVersion"] == 1
            && v["profile"] == "native-retained-state-inspection-v1"
            && v["nativeUid"] == grant::uid(desc, "uid")?
            && v["nativeGid"] == grant::uid(desc, "gid")?
            && v["noNewPrivileges"] == true,
        "unexpected inspector identity"
    );
    let inventory = &v["inventory"];
    keys(
        inventory,
        &[
            "schemaVersion",
            "profile",
            "initializationId",
            "tableCounts",
            "executionStates",
            "unresolvedExecutions",
            "schemaSha256",
            "logicalSha256",
            "recordsChanged",
            "replayPerformed",
        ],
    )?;
    ensure!(
        inventory["schemaVersion"] == 1
            && inventory["profile"] == "native-execution-inventory-v1"
            && inventory["initializationId"] == uuid(init)?
            && inventory["recordsChanged"] == false
            && inventory["replayPerformed"] == false,
        "unexpected replay or inventory"
    );
    let counts = &inventory["tableCounts"];
    let states = &inventory["executionStates"];
    keys(counts, &state::TABLES)?;
    for (name, v) in object(counts)? {
        count(
            v,
            if name.starts_with("imported_remote_") {
                1024
            } else {
                1_000_000
            },
        )?;
    }
    ensure!(
        counts["native_profile_generation"] == 1,
        "unexpected generation count"
    );
    let mut total = 0;
    let mut pending = 0;
    let pattern = regex::Regex::new("^[A-Z][A-Z0-9_]{0,40}$")?;
    for (name, v) in object(states)? {
        ensure!(pattern.is_match(name), "unknown execution state");
        let number = count(v, 1_000_000)?;
        total += number;
        if matches!(name.as_str(), "RUNNING" | "UNKNOWN") {
            pending += number;
        }
    }
    ensure!(
        counts["executions"] == total
            && count(&inventory["unresolvedExecutions"], 1_000_000)? == pending,
        "execution inventory differs"
    );
    for k in ["schemaSha256", "logicalSha256"] {
        assert_digest(inventory, k)?;
    }
    let inputs = &v["inputFiles"];
    matches_fields(inputs, &["results.sqlite"], &[&[], &["results.sqlite-wal"]])?;
    for (name, item) in object(inputs)? {
        keys(item, &["bytes", "sha256"])?;
        assert_digest(item, "sha256")?;
        let size = count(&item["bytes"], state::LIMIT)?;
        ensure!(
            name != "results.sqlite" || size >= 4096,
            "incomplete database"
        );
        if let Some(state) = state {
            let original = &state[format!("{STATE}/{name}")];
            ensure!(
                original.as_array().is_some_and(|v| v.len() == 10)
                    && original[6] == size
                    && original[9] == item["sha256"],
                "inspector read a different copy"
            );
        }
    }
    if let Some(state) = state {
        ensure!(
            has(state, WAL) == has(inputs, "results.sqlite-wal"),
            "original WAL proof differs"
        );
    }
    Ok(())
}
pub fn bundle(value: &Json, ticket: &Json) -> Result<()> {
    keys(
        value,
        &[
            "schemaVersion",
            "profile",
            "packagePath",
            "programSha256",
            "report",
        ],
    )?;
    let path = field(value, "packagePath")?;
    ensure!(
        path.starts_with('/')
            && !path.contains(['\n', '\0'])
            && path[1..].split('/').all(|c| !matches!(c, "" | "." | "..")),
        "invalid retained package path"
    );
    assert_digest(value, "programSha256")?;
    ensure!(
        value["schemaVersion"] == 1
            && value["profile"] == BUSINESS_PROFILE
            && value["programSha256"] == ticket["identity"]["binarySha256"]
            && ["peerTransition", "materialTransition", "retainedEnrollment"]
                .iter()
                .all(|n| has(ticket, n))
            && (!has(ticket, "loaderTransition") || has(ticket, "installedCoreLoader")),
        "original retained business scope differs"
    );
    report(
        &value["report"],
        &ticket["identity"],
        field(ticket, "initializationId")?,
        Some(&ticket["state"]),
    )
}
pub fn verified_image(image: &[u8], identity: &Json) -> Result<()> {
    ensure!(
        image.starts_with(b"\x7fELF") && sha(image) == identity["binarySha256"],
        "unpaired retained inspector"
    );
    Ok(())
}
pub fn installed_image(identity: &Json) -> Result<Vec<u8>> {
    ensure!(
        &profile::descriptor()? == identity,
        "original installed retained inspector differs"
    );
    let image = host::asset(DAEMON, 0o755, host::MAX_BINARY)?;
    verified_image(&image, identity)?;
    Ok(image)
}
pub fn fingerprint(path: &Path, uid: u32, gid: u32, mode: u32, max: u64) -> Result<Json> {
    let f = state::open(path)?;
    let m = f.metadata()?;
    ensure!(
        m.uid() == uid && m.gid() == gid && m.mode() & 0o7777 == mode && m.len() <= max,
        "unsafe retained maintenance input: {}",
        path.display()
    );
    let hash = if mode == 0o700 {
        ensure!(m.is_dir(), "expected maintenance directory");
        Json::Null
    } else {
        ensure!(m.is_file() && m.nlink() == 1, "unexpected maintenance file");
        json!(state::file_hash(&f, m.len())?)
    };
    state::stable(path, &f, &m)?;
    Ok(file_row(&m, hash))
}
pub fn file_row(m: &fs::Metadata, hash: Json) -> Json {
    json!([
        m.dev(),
        m.ino(),
        m.uid(),
        m.gid(),
        m.mode(),
        m.nlink(),
        m.len(),
        m.mtime() * 1_000_000_000 + m.mtime_nsec(),
        m.ctime() * 1_000_000_000 + m.ctime_nsec(),
        hash
    ])
}
fn input_fingerprints(identity: &Json) -> Result<Json> {
    let mut files = json!({});
    for name in [STATE, DB, PLAN_KEY, MARKER, WAL, SHM] {
        if matches!(name, WAL | SHM) && !exists(name)? {
            continue;
        }
        files[name] = fingerprint(
            Path::new(name),
            grant::uid(identity, "uid")?,
            grant::uid(identity, "gid")?,
            if name == STATE { 0o700 } else { 0o600 },
            if name == SHM {
                16 * 1024 * 1024
            } else {
                state::LIMIT
            },
        )?;
    }
    Ok(files)
}
fn execute(image: &[u8], account: &[String], args: &[&str]) -> Result<Json> {
    host::asset("/usr/bin/setpriv", 0o755, 2 * 1024 * 1024)?;
    let fd = unsafe {
        libc::memfd_create(
            c"paired-native-retained-inspector".as_ptr(),
            libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
        )
    };
    ensure!(fd >= 0, "sealed inspector requires Linux memfd");
    let mut sealed = unsafe { File::from_raw_fd(fd) };
    sealed.write_all(image)?;
    sealed.set_permissions(fs::Permissions::from_mode(0o755))?;
    let seals = libc::F_SEAL_WRITE | libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_SEAL;
    ensure!(
        unsafe { libc::fcntl(fd, libc::F_ADD_SEALS, seals) } == 0,
        "cannot seal inspector"
    );
    let mut c = cmd("/usr/bin/setpriv");
    c.current_dir("/")
        .env("LANG", "C.UTF-8")
        .args(account)
        .args([
            "--bounding-set=-all",
            "--inh-caps=-all",
            "--ambient-caps=-all",
            "--no-new-privs",
        ])
        .arg(format!("/proc/self/fd/{fd}"))
        .args(args);
    // SAFETY: clear CLOEXEC only in the inspector child. Parent holds the
    // immutable memfd until this one child exits.
    unsafe {
        c.pre_exec(move || {
            if libc::fcntl(fd, libc::F_SETFD, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let output = run(&mut c, &[], 16384, 40)
        .context("retained inspection refused; no records repaired or replayed")?;
    drop(sealed);
    decode(output)
}
pub fn reader(image: &[u8], identity: &Json, args: &[&str]) -> Result<Json> {
    verified_image(image, identity)?;
    let [uid, gid, reader] = [
        grant::uid(identity, "uid")?,
        grant::uid(identity, "gid")?,
        grant::uid(identity, "readerGid")?,
    ];
    let mut groups = [gid, reader];
    groups.sort_unstable();
    execute(
        image,
        &[
            format!("--reuid={uid}"),
            format!("--regid={gid}"),
            format!("--groups={},{}", groups[0], groups[1]),
        ],
        args,
    )
}
fn writer(image: &[u8], identity: &Json) -> Result<Json> {
    check_dir(WRITER, 0, 0, 0o700)?;
    let binding = || -> Result<_> {
        if !exists(WRITER_LOCK)? {
            return Ok(None);
        }
        let m = fs::symlink_metadata(WRITER_LOCK)?;
        ensure!(
            m.is_file()
                && m.mode() & 0o7777 == 0o600
                && m.nlink() == 1
                && m.uid() == 0
                && [0, grant::uid(identity, "gid")?].contains(&m.gid()),
            "unsafe NM writer lock"
        );
        Ok(Some((m.gid(), stamp(&m))))
    };
    let before = binding()?;
    let gid = before.as_ref().map_or(0, |v| v.0);
    let v = execute(
        image,
        &[format!("--regid={gid}"), "--clear-groups".into()],
        &["inspect-native-nm-writer-maintenance"],
    )?;
    ensure!(binding()? == before, "NM writer changed during review");
    Ok(v)
}
pub fn nm(identity: &Json) -> Json {
    let result = (|| -> Result<Json> {
        let image = installed_image(identity)?;
        let names = ["networkManager", "nmOwnership"];
        let mut high = [0, 0];
        let priority = ["ABSENT", "SETTLED", "PENDING", "UNVERIFIED"];
        let mut reports = vec![reader(
            &image,
            identity,
            &["inspect-native-nm-maintenance"],
        )?];
        if exists(WRITER)? {
            reports.push(writer(&image, identity)?);
        }
        let mut result = json!({});
        for row in reports {
            keys(&row, &names)?;
            for (i, key) in names.iter().enumerate() {
                let index = priority
                    .iter()
                    .position(|v| row[*key] == *v)
                    .context("unknown NM state")?;
                high[i] = high[i].max(index);
                result[*key] = json!(priority[high[i]]);
            }
        }
        Ok(result)
    })();
    result.unwrap_or_else(|_| json!({"networkManager":"UNVERIFIED","nmOwnership":"UNVERIFIED"}))
}
fn copy_input(src: &str, dst: &Path, identity: &Json, original: &Json) -> Result<Json> {
    let mut input = state::open(src)?;
    let m = input.metadata()?;
    state::bound(&m, identity, state::LIMIT)?;
    let mut output = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(dst)?;
    let mut buf = vec![0; 1024 * 1024];
    let mut bytes = 0u64;
    let mut hasher = Sha256::new();
    loop {
        let n = input.read(&mut buf)?;
        if n == 0 {
            break;
        }
        bytes += n as u64;
        ensure!(bytes <= m.len(), "growing retained input");
        hasher.update(&buf[..n]);
        output.write_all(&buf[..n])?;
    }
    state::stable(src, &input, &m)?;
    let hash = format!("{:x}", hasher.finalize());
    ensure!(
        bytes == m.len() && original[6] == bytes && original[9] == hash,
        "retained copy differs from original"
    );
    own(&output, m.uid(), m.gid(), 0o600)?;
    output.sync_all()?;
    Ok(json!({"bytes":bytes,"sha256":hash}))
}
pub fn inspect(image: &[u8], identity: &Json, init: &str) -> Result<Json> {
    verified_image(image, identity)?;
    check_dir("/run", 0, 0, 0o755)?;
    let before = input_fingerprints(identity)?;
    let outer = tempfile::Builder::new()
        .prefix("kura-source-inspection-")
        .tempdir_in("/run")?;
    let copy = outer.path().join("copy");
    directory(&copy, 0, 0, 0o700)?;
    let mut expected = json!({});
    for path in [DB, WAL] {
        if !has(&before, path) {
            continue;
        }
        let name = path.rsplit('/').next().context("missing file name")?;
        expected[name] = copy_input(path, &copy.join(name), identity, &before[path])?;
    }
    // Make the copy accessible only once the hashes and owners are final.
    let folder = File::open(&copy)?;
    own(
        &folder,
        grant::uid(identity, "uid")?,
        grant::uid(identity, "gid")?,
        0o700,
    )?;
    fs::set_permissions(outer.path(), fs::Permissions::from_mode(0o711))?;
    let report_value = reader(
        image,
        identity,
        &[
            "inspect-retained-state",
            "--initialization-id",
            uuid(init)?,
            "--directory",
            copy.to_str().context("invalid path")?,
        ],
    )?;
    report(&report_value, identity, init, Some(&before))?;
    ensure!(
        report_value["inputFiles"] == expected && before == input_fingerprints(identity)?,
        "original retained input changed"
    );
    Ok(report_value)
}
pub fn installed(identity: &Json, init: &str) -> Result<Json> {
    inspect(&installed_image(identity)?, identity, init)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn task_inventory_must_count_unknown_and_carry_exact_wal() {
        let init = new_id();
        let identity = json!({"uid":3,"gid":4});
        let mut counts = json!({});
        for t in state::TABLES {
            counts[t] = json!(0);
        }
        counts["executions"] = json!(2);
        counts["native_profile_generation"] = json!(1);
        let mut v = json!({"schemaVersion":1,"profile":"native-retained-state-inspection-v1","nativeUid":3,"nativeGid":4,
        "noNewPrivileges":true,"inputFiles":{"results.sqlite":{"bytes":4096,"sha256":sha("state")}},
        "inventory":{"schemaVersion":1,"profile":"native-execution-inventory-v1","initializationId":init,
        "tableCounts":counts,"executionStates":{"UNKNOWN":1,"RUNNING":1},"unresolvedExecutions":2,"schemaSha256":sha("schema"),
        "logicalSha256":sha("logical"),"recordsChanged":false,"replayPerformed":false}});
        let mut state = json!({(DB):[0,0,0,0,0,0,4096,0,0,sha("state")]});
        report(&v, &identity, &init, Some(&state)).unwrap();
        state[WAL] = json!([]);
        assert!(report(&v, &identity, &init, Some(&state)).is_err());
        v["inventory"]["unresolvedExecutions"] = json!(1);
        assert!(report(&v, &identity, &init, None).is_err());
        v["inventory"]["unresolvedExecutions"] = json!(2);
        v["inventory"]["replayPerformed"] = json!(true);
        assert!(report(&v, &identity, &init, None).is_err());
    }
}
