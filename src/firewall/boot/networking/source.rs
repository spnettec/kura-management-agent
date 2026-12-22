// SPDX-License-Identifier: EPL-2.0
//! Read Networking's original publication without loading an external script.
//! The publisher is the authority for journal receipts and persistent Root
//! identity. The two saved models must match that exact, settled journal.
use super::*;
use std::collections::BTreeMap;
use std::fs::{File, Metadata, OpenOptions};
use std::io::Read;
use std::os::{fd::AsRawFd, unix::fs::OpenOptionsExt};

const WORKER: &str = "/usr/libexec/kura-firewall-publish/worker";
const STATE: &str = "/var/lib/kura-legacy-firewall";
const MODEL_LIMIT: u64 = 256 * 1024;
const FAMILIES: [(&str, &str); 2] = [("ipv4", "iptables"), ("ipv6", "ip6tables")];

fn exists(path: impl AsRef<Path>) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
    }
}

fn root_directory(path: &Path) -> Result<()> {
    for parent in path.ancestors() {
        directory(parent, false)?;
        ensure!(
            fs::symlink_metadata(parent)?.uid() == 0,
            "unsafe Networking parent"
        );
    }
    Ok(())
}

fn open(path: &Path, flags: i32) -> Result<File> {
    Ok(OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | flags)
        .open(path)?)
}

fn same(a: &Metadata, b: &Metadata) -> bool {
    a.dev() == b.dev()
        && a.ino() == b.ino()
        && a.mode() == b.mode()
        && a.uid() == b.uid()
        && a.gid() == b.gid()
        && a.nlink() == b.nlink()
        && a.len() == b.len()
        && (a.ctime(), a.ctime_nsec(), a.mtime(), a.mtime_nsec())
            == (b.ctime(), b.ctime_nsec(), b.mtime(), b.mtime_nsec())
}

fn bytes_checked(path: &Path, file: File, before: &Metadata, max: u64) -> Result<Vec<u8>> {
    ensure!(
        before.is_file() && before.nlink() == 1 && (1..=max).contains(&before.len()),
        "unsafe Networking input"
    );
    let mut buffer = Vec::new();
    (&file).take(before.len() + 1).read_to_end(&mut buffer)?;
    ensure!(
        buffer.len() as u64 == before.len()
            && same(before, &file.metadata()?)
            && same(before, &fs::symlink_metadata(path)?),
        "Networking input changed"
    );
    Ok(buffer)
}

fn dpkg_idle() -> Result<Option<File>> {
    let path = Path::new("/var/lib/dpkg/lock");
    let parent = path.parent().unwrap();
    if !exists(parent)? {
        return Ok(None);
    }
    root_directory(parent)?;
    let fd = open(path, 0)?;
    let m = fd.metadata()?;
    ensure!(
        m.is_file() && m.uid() == 0 && m.gid() == 0 && m.nlink() == 1 && m.mode() & 0o002 == 0,
        "unsafe dpkg lock"
    );
    // Match dpkg's advisory record lock. flock(2) would be independent.
    let mut lock: libc::flock = unsafe { std::mem::zeroed() };
    lock.l_type = libc::F_RDLCK as _;
    lock.l_whence = libc::SEEK_SET as _;
    ensure!(
        unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETLK, &lock) } == 0
            && same(&m, &fs::symlink_metadata(path)?),
        "CONFLICT: Debian package maintenance in progress"
    );
    Ok(Some(fd))
}

fn site_clear() -> Result<()> {
    root_directory(Path::new("/etc/kura"))?;
    for name in ["network-owner-agent", "firewall-owner-agent"] {
        let marker = fs::symlink_metadata(Path::new("/etc/kura").join(name))?;
        ensure!(
            marker.is_file() && marker.uid() == 0 && marker.mode() & 0o022 == 0,
            "missing or unsafe agent ownership marker"
        );
    }
    let site = Path::new("/etc/sysconfig");
    if exists(site)? {
        root_directory(site)?;
        for (_, name) in FAMILIES {
            ensure!(
                !exists(site.join(name))?,
                "site firewall requires its own publisher"
            );
        }
    }
    ensure!(
        !exists("/etc/init.d/firewall_cust")?,
        "custom firewall requires its own publisher"
    );
    Ok(())
}

fn settled(root: &Path) -> Result<()> {
    let restore = root.join("boot-restore");
    if exists(&restore)? {
        let fd = open(&restore, libc::O_DIRECTORY)?;
        let m = fd.metadata()?;
        ensure!(
            m.uid() == 0 && m.gid() == 0 && m.mode() & 0o7777 == 0o700,
            "unsafe restore directory"
        );
        fd.try_lock()
            .context("CONFLICT: firewall restore in progress")?;
        ensure!(
            !exists(restore.join("pending.json"))? && same(&m, &fs::symlink_metadata(&restore)?),
            "CONFLICT: pending restore or changed directory"
        );
    }
    let sender = root.join("rules/publication-sender");
    if exists(&sender)? {
        let m = fs::symlink_metadata(&sender)?;
        ensure!(
            m.is_dir() && m.mode() & 0o7777 == 0o700 && !exists(sender.join("pending"))?,
            "CONFLICT: firewall publication sender not settled"
        );
    }
    let journal = root.join("publication");
    directory(&journal, true)?;
    ensure!(
        fs::symlink_metadata(&journal)?.gid() == 0,
        "unsafe publication group"
    );
    Ok(())
}

fn account() -> Result<(u32, u32)> {
    let mut entry = std::mem::MaybeUninit::<libc::passwd>::uninit();
    let mut scratch = vec![0u8; 16384];
    let mut found = std::ptr::null_mut();
    let rc = unsafe {
        libc::getpwnam_r(
            c"kurad".as_ptr(),
            entry.as_mut_ptr(),
            scratch.as_mut_ptr().cast(),
            scratch.len(),
            &mut found,
        )
    };
    ensure!(rc == 0 && !found.is_null(), "missing Core service user");
    let account = unsafe { entry.assume_init() };
    ensure!(
        account.pw_uid > 0 && account.pw_gid > 0,
        "invalid Core service account"
    );
    Ok((account.pw_uid, account.pw_gid))
}

fn worker_hash() -> Result<String> {
    let path = Path::new(WORKER);
    root_directory(path.parent().unwrap())?;
    let file = open(path, 0)?;
    let m = file.metadata()?;
    ensure!(
        m.uid() == 0 && m.mode() & 0o7022 == 0 && m.mode() & 0o100 != 0,
        "unsafe Networking worker"
    );
    let bytes = bytes_checked(path, file, &m, 64 << 20)?;
    ensure!(
        bytes.starts_with(b"\x7fELF"),
        "native Networking worker required"
    );
    Ok(durable::hash(&bytes))
}

#[derive(Deserialize, PartialEq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Publication {
    schema: u8,
    root_scope: String,
    models: BTreeMap<String, String>,
    publications: u64,
    #[serde(default)]
    forwarding: BTreeMap<String, String>,
}
fn confirmed() -> Result<Publication> {
    let out = crate::process::run_isolated(
        Path::new(WORKER),
        &["--boot-model"],
        Duration::from_secs(30),
    )?;
    ensure!(
        out.status.success(),
        "CONFLICT: Networking publication unavailable"
    );
    Ok(serde_json::from_slice(&out.stdout)?)
}

fn models(dir: &Path, owner: (u32, u32), confirmed: &Publication) -> Result<PublishedBaseline> {
    ensure!(
        confirmed.schema == 1
            && valid_digest(&confirmed.root_scope)
            && confirmed.publications > 0
            && confirmed.models.len() == 2
            && confirmed
                .forwarding
                .iter()
                .all(|(name, id)| confirmed.models.contains_key(name)
                    && Uuid::parse_str(id).is_ok_and(|v| v.to_string() == *id)),
        "CONFLICT: invalid Networking boot publication"
    );
    let start = fs::symlink_metadata(dir)?;
    ensure!(
        start.is_dir() && (start.uid(), start.gid()) == owner && start.mode() & 0o7777 == 0o700,
        "unpaired saved firewall directory"
    );
    let mut data = BTreeMap::new();
    for (family, name) in FAMILIES {
        let path = dir.join(name);
        let file = open(&path, 0)?;
        let m = file.metadata()?;
        ensure!(
            (m.uid(), m.gid()) == owner && m.mode() & 0o7777 == 0o600,
            "unpaired saved firewall file"
        );
        let raw = bytes_checked(&path, file, &m, MODEL_LIMIT)?;
        ensure!(
            confirmed.models.get(family) == Some(&durable::hash(&raw)),
            "CONFLICT: saved firewall model differs from publication"
        );
        data.insert(family, String::from_utf8(raw)?);
    }
    ensure!(
        same(&start, &fs::symlink_metadata(dir)?),
        "Networking model directory changed"
    );
    Ok(serde_json::from_value(
        json!({"schemaVersion":1,"rootScope":confirmed.root_scope,
                "modelSha256":confirmed.models,"models":data}),
    )?)
}

pub(super) fn read() -> Result<PublishedBaseline> {
    let _lock = dpkg_idle()?;
    let root = Path::new(STATE);
    root_directory(root)?;
    site_clear()?;
    let owner = account()?;
    let rules = root.join("rules");
    ensure!(fs::symlink_metadata(&rules)?.is_dir(), "unsafe rules path");
    settled(root)?;
    let worker = worker_hash()?;
    let before = confirmed()?;
    let result = models(&rules, owner, &before)?;
    ensure!(
        before == confirmed()? && worker == worker_hash()?,
        "CONFLICT: Networking publication changed"
    );
    root_directory(root)?;
    site_clear()?;
    settled(root)?;
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    fn fixture() -> (tempfile::TempDir, (u32, u32), Publication) {
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let m = fs::metadata(dir.path()).unwrap();
        let mut models = BTreeMap::new();
        for (f, n) in FAMILIES {
            let path = dir.path().join(n);
            fs::write(&path, f).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
            models.insert(f.to_owned(), durable::hash(f.as_bytes()));
        }
        let report = Publication {
            schema: 1,
            root_scope: "1".repeat(64),
            models,
            publications: 2,
            forwarding: BTreeMap::new(),
        };
        (dir, (m.uid(), m.gid()), report)
    }

    #[test]
    fn requires_both_confirmed_families_and_original_forwarding_ids() {
        let (dir, owner, mut pubn) = fixture();
        models(dir.path(), owner, &pubn).unwrap();
        pubn.forwarding
            .insert("ipv4".into(), Uuid::new_v4().to_string());
        models(dir.path(), owner, &pubn).unwrap();
        pubn.forwarding.insert("ipv4".into(), "not-a-uuid".into());
        assert!(models(dir.path(), owner, &pubn).is_err());
        pubn.forwarding.clear();
        pubn.models.remove("ipv6");
        assert!(models(dir.path(), owner, &pubn).is_err());
    }
    #[test]
    fn rejects_replaced_linked_or_writable_models() {
        let (dir, owner, pubn) = fixture();
        let path = dir.path().join("iptables");
        let other = dir.path().join("other");
        fs::write(&path, "ipv6").unwrap();
        assert!(models(dir.path(), owner, &pubn).is_err());
        fs::write(&path, "ipv4").unwrap();
        fs::hard_link(&path, &other).unwrap();
        assert!(models(dir.path(), owner, &pubn).is_err());
        fs::remove_file(&path).unwrap();
        symlink(&other, &path).unwrap();
        assert!(models(dir.path(), owner, &pubn).is_err());
        fs::remove_file(&path).unwrap();
        fs::rename(&other, &path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(models(dir.path(), owner, &pubn).is_err());
    }
}
