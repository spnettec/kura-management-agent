// SPDX-License-Identifier: EPL-2.0
//! Hashes cover the exact bytes of receipts, including old escaped UTF-16
//! JSON strings and the final LF. Immutable records are never overwritten.
use super::*;
pub fn encode(v: &Json) -> Result<Vec<u8>> {
    let mut value = v.clone();
    value.sort_all_objects();
    let raw = serde_json::to_string(&value)?;
    let mut result = Vec::with_capacity(raw.len() + 1);
    for c in raw.chars() {
        if c < '\x7f' {
            result.push(c as u8)
        } else {
            for unit in c.encode_utf16(&mut [0u16; 2]) {
                write!(result, "\\u{unit:04x}")?;
            }
        }
    }
    result.push(b'\n');
    Ok(result)
}
pub fn hash(v: &Json) -> Result<String> {
    Ok(sha(encode(v)?))
}
pub fn raw(path: impl AsRef<Path>, mode: u32) -> Result<Vec<u8>> {
    host::asset(path, mode, MAX_RECORD)
}
pub fn load(path: impl AsRef<Path>) -> Result<Json> {
    decode(raw(path, 0o600)?)
}
pub fn public(path: impl AsRef<Path>) -> Result<Json> {
    decode(raw(path, 0o644)?)
}
pub fn optional(path: impl AsRef<Path>, mode: u32) -> Result<Option<Json>> {
    if exists(&path)? {
        Ok(Some(decode(raw(path, mode)?)?))
    } else {
        Ok(None)
    }
}
pub fn immutable(path: impl AsRef<Path>, bytes: impl AsRef<[u8]>, mode: u32) -> Result<()> {
    let path = path.as_ref();
    let bytes = bytes.as_ref();
    host::parents(path)?;
    if exists(path)? {
        ensure!(
            host::asset(path, mode, bytes.len())? == bytes,
            "original maintenance record changed"
        );
        Ok(())
    } else {
        publish(path, bytes, 0, 0, mode, false)
    }
}
pub fn save(path: impl AsRef<Path>, v: &Json) -> Result<()> {
    immutable(path, encode(v)?, 0o600)
}
pub fn replace(path: impl AsRef<Path>, bytes: impl AsRef<[u8]>, mode: u32) -> Result<()> {
    replace_inner(path.as_ref(), bytes.as_ref(), mode, false)
}
pub fn replace_json(path: impl AsRef<Path>, v: &Json, mode: u32) -> Result<()> {
    replace(path, encode(v)?, mode)
}
fn previous_limit(path: &Path, mode: u32, incoming: usize) -> usize {
    // Both installed and incoming native hooks have independent size limits.
    // Shrinking a release must not make its predecessor unreadable.
    if mode == 0o755 && (path == Path::new(PRERM) || path == Path::new(POSTRM)) {
        archive::MAX_HOOK
    } else {
        MAX_RECORD.max(incoming)
    }
}
pub fn replace_inner(path: &Path, bytes: &[u8], mode: u32, resume: bool) -> Result<()> {
    host::parents(path)?;
    let limit = previous_limit(path, mode, bytes.len());
    ensure!(bytes.len() <= limit, "oversized replacement");
    if exists(path)? && host::asset(path, mode, limit)? == bytes {
        return Ok(());
    }
    let tmp = path.with_file_name(format!(
        ".{}.source-update-new",
        path.file_name()
            .context("missing file name")?
            .to_str()
            .context("invalid name")?
    ));
    if exists(&tmp)? {
        ensure!(resume, "unfinished maintenance publication");
        let prefix = read_stable(&tmp, bytes.len(), |m| {
            ensure!(
                m.uid() == 0 && m.gid() == 0 && [0o600, mode].contains(&(m.mode() & 0o7777)),
                "unsafe staging file"
            );
            Ok(())
        })?;
        ensure!(
            bytes.starts_with(&prefix),
            "different publication staging file"
        );
        remove(tmp)?;
    }
    publish(path, bytes, 0, 0, mode, true)
}
pub fn object(v: &Json) -> Result<&serde_json::Map<String, Json>> {
    v.as_object().context("record must be an object")
}
pub fn has(v: &Json, k: &str) -> bool {
    v.get(k).is_some()
}
pub fn same_keys(a: &Json, b: &Json) -> Result<bool> {
    Ok(object(a)?.len() == object(b)?.len() && object(a)?.keys().all(|k| has(b, k)))
}
pub fn names(dir: impl AsRef<Path>) -> Result<BTreeSet<String>> {
    fs::read_dir(dir)?
        .map(|e| {
            e?.file_name()
                .into_string()
                .map_err(|_| anyhow::anyhow!("unexpected non-UTF8 file"))
        })
        .collect()
}
pub fn set(items: &[&str]) -> BTreeSet<String> {
    items.iter().map(|s| s.to_string()).collect()
}
pub fn no_paths(paths: &[&str]) -> Result<()> {
    for path in paths {
        ensure!(
            !exists(path)?,
            "preserve the original pending operation at {path}"
        );
    }
    Ok(())
}
pub fn assert_digest(v: &Json, name: &str) -> Result<()> {
    ensure!(digest(field(v, name)?), "invalid {name}");
    Ok(())
}
pub fn id(v: &Json) -> Result<&str> {
    uuid(field(v, "requestId")?)
}
pub fn installation(v: &Json) -> Result<&str> {
    uuid(field(v, "operationId")?)
}
pub fn valid_id(v: &Json, k: &str) -> Result<()> {
    uuid(field(v, k)?)?;
    Ok(())
}
pub fn matches_fields(v: &Json, required: &[&str], options: &[&[&str]]) -> Result<()> {
    let keys: BTreeSet<_> = object(v)?.keys().map(String::as_str).collect();
    ensure!(
        options
            .iter()
            .any(|extra| keys == required.iter().chain(*extra).copied().collect()),
        "unexpected maintenance fields"
    );
    Ok(())
}
pub fn acquire_dpkg() -> Result<Vec<File>> {
    let mut held = Vec::new();
    for path in ["/var/lib/dpkg/lock-frontend", "/var/lib/dpkg/lock"] {
        host::parents(path)?;
        let fd = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)?;
        let m = fd.metadata()?;
        ensure!(
            m.is_file() && m.uid() == 0 && m.gid() == 0 && m.nlink() == 1 && m.mode() & 0o022 == 0,
            "unsafe dpkg lock"
        );
        // Debian uses POSIX record locks, not flock. Hold the original fds.
        ensure!(
            unsafe { libc::lockf(fd.as_raw_fd(), libc::F_TLOCK, 0) } == 0,
            "package manager is busy"
        );
        host::pin(path, &fd)?;
        held.push(fd);
    }
    Ok(held)
}
pub fn setup_lock() -> Result<File> {
    let f = lock(SETUP_LOCK, false)?;
    ensure!(
        f.metadata()?.mode() & 0o077 == 0,
        "unsafe native setup lock"
    );
    Ok(f)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Journal {
    pub public: &'static str,
    pub current: &'static str,
    pub pending: &'static str,
    pub dir: &'static str,
}
macro_rules! journal {
    ($public:expr,$name:literal,$dir:literal) => {
        Journal {
            public: $public,
            current: concat!(
                "/var/lib/kura-management-agent-admin/",
                $name,
                "-current.json"
            ),
            pending: concat!(
                "/var/lib/kura-management-agent-admin/.",
                $name,
                "-pending.json"
            ),
            dir: concat!("/var/lib/kura-management-agent-admin/", $dir),
        }
    };
}
pub const PEERS: Journal = journal!(PEER, "kura-peer", "kura-peers");
pub const MATERIAL: Journal = journal!(
    "/etc/kura-management-runtime/enrollment-reader.json",
    "material",
    "material-grants"
);
pub const SWITCH: Journal = journal!(
    "/etc/kura-management-runtime/kura-remote-switch.json",
    "kura-remote-switch",
    "kura-remote-switch"
);
pub const ENDPOINT: Journal = journal!(
    "/etc/kura-management-runtime/transport-endpoint.json",
    "transport-endpoint",
    "transport-endpoint"
);
pub const SOURCES: Journal = Journal {
    dir: "/var/lib/kura-management-agent-admin/source-pairs",
    current: "/var/lib/kura-management-agent-admin/source-pair-current.json",
    pending: PENDING,
    public: IDENTITY,
};
pub const REMOVALS: Journal = journal!(IDENTITY, "retained-removal", "retained-removals");

impl Journal {
    pub fn file(self, op: &str, leaf: &str) -> Result<PathBuf> {
        ensure!(
            leaf.bytes()
                .all(|v| v.is_ascii_alphanumeric() || b"._-".contains(&v))
                && leaf != "."
                && leaf != "..",
            "invalid record name"
        );
        Ok(Path::new(self.dir).join(uuid(op)?).join(leaf))
    }
    pub fn create(self, op: &str) -> Result<()> {
        host::parents(self.dir)?;
        mkdir(self.dir)?;
        mkdir(Path::new(self.dir).join(uuid(op)?))
    }
    pub fn present(self) -> Result<bool> {
        for path in [self.public, self.current, self.pending, self.dir] {
            if exists(path)? {
                return Ok(true);
            }
        }
        Ok(false)
    }
    pub fn pending(self) -> Result<Option<Json>> {
        optional(self.pending, 0o600)
    }
    pub fn current(self) -> Result<Option<Json>> {
        optional(self.current, 0o600)
    }
    pub fn get(self, op: &str, leaf: &str) -> Result<Json> {
        load(self.file(op, leaf)?)
    }
    pub fn maybe(self, op: &str, leaf: &str) -> Result<Option<Json>> {
        optional(self.file(op, leaf)?, 0o600)
    }
    pub fn write(self, op: &str, leaf: &str, data: &Json) -> Result<()> {
        save(self.file(op, leaf)?, data)
    }
    pub fn guard(self, op: &str) -> Result<(Vec<File>, Option<Json>)> {
        uuid(op)?;
        if !exists(self.pending)? {
            return Ok((vec![], None));
        }
        let locks = acquire_dpkg()?;
        let ticket = self.pending()?;
        ensure!(
            ticket.as_ref().is_none_or(|v| v["requestId"] == op),
            "preserve the original operation UUID"
        );
        Ok((locks, ticket))
    }
    pub fn records(self) -> Result<Vec<String>> {
        if !exists(self.dir)? {
            return Ok(vec![]);
        }
        host::parents(self.dir)?;
        check_dir(self.dir, 0, 0, 0o700)?;
        let mut ids = vec![];
        for op in names(self.dir)? {
            check_dir(Path::new(self.dir).join(uuid(&op)?), 0, 0, 0o700)?;
            ids.push(op);
        }
        Ok(ids)
    }
    pub fn no_orphan(self) -> Result<()> {
        if self == SOURCES {
            for op in self.records()? {
                ensure!(
                    exists(self.file(&op, "result.json")?)?,
                    "lost source marker"
                );
            }
        } else if self == PEERS || self == MATERIAL {
            if !exists(self.dir)? {
                return Ok(());
            }
            let pending = self.pending()?;
            for op in self.records()? {
                ensure!(
                    exists(self.file(&op, "published.json")?)?
                        || pending.as_ref().is_some_and(|p| p["requestId"] == op),
                    "lost authorization marker"
                );
            }
            ensure!(
                pending.is_some() || exists(self.current)?,
                "lost authority pointer"
            );
        } else if !exists(self.pending)? && self.current()?.is_none() {
            no_paths(&[self.public, self.dir])?;
        }
        Ok(())
    }
}
pub fn mask(permanent: bool) -> &'static str {
    if permanent { PERMANENT_MASK } else { MASK }
}
pub fn verify_mask(permanent: bool) -> Result<()> {
    let path = mask(permanent);
    host::parents(path)?;
    let m = fs::symlink_metadata(path)?;
    ensure!(
        m.file_type().is_symlink()
            && m.uid() == 0
            && m.gid() == 0
            && fs::read_link(path)? == Path::new("/dev/null"),
        "original maintenance mask changed"
    );
    Ok(())
}
pub fn install_mask(permanent: bool) -> Result<()> {
    let path = Path::new(mask(permanent));
    host::parents(path)?;
    let dir = path.parent().context("missing systemd parent")?;
    if !dir.is_dir() {
        directory(dir, 0, 0, 0o755)?;
    }
    std::os::unix::fs::symlink("/dev/null", path)?;
    sync(dir)?;
    host::ctl(&["daemon-reload"])?;
    Ok(())
}
pub fn remove_mask(permanent: bool) -> Result<()> {
    let path = mask(permanent);
    if exists(path)? {
        verify_mask(permanent)?;
        remove(path)?;
    }
    host::ctl(&["daemon-reload"])?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn replacing_a_larger_native_hook_keeps_the_old_read_bound_scoped() {
        let smaller = 6_116_741;
        let larger = 8_411_261;
        for hook in [PRERM, POSTRM] {
            let limit = previous_limit(Path::new(hook), 0o755, smaller);
            assert!(limit >= larger);
            assert_eq!(limit, archive::MAX_HOOK);
            assert_eq!(previous_limit(Path::new(hook), 0o600, 5), MAX_RECORD);
        }
        assert_eq!(previous_limit(Path::new(INIT), 0o600, 11), MAX_RECORD);
        assert_eq!(
            previous_limit(Path::new("/tmp/other.prerm"), 0o755, smaller),
            smaller
        );
    }
    #[test]
    fn exact_original_receipt_encoding() {
        let v = json!({"z":["网关","é","🧵"],"a":{"value":true}});
        assert_eq!(
            encode(&v).unwrap(),
            b"{\"a\":{\"value\":true},\"z\":[\"\\u7f51\\u5173\",\"\\u00e9\",\"\\ud83e\\uddf5\"]}\n"
        );
        assert!(SOURCES.file("../bad", "result.json").is_err());
        assert!(PEERS.file(&new_id(), "../result").is_err());
    }
}
