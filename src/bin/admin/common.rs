// SPDX-License-Identifier: EPL-2.0
//! Common process, file and input boundaries. No authority is taken from
//! caller-controlled PATH, shell expansions or a configurable filesystem root.
pub(super) use anyhow::{Context, Result, bail, ensure};
use serde::de::{Deserialize, Deserializer, Error as _, MapAccess, SeqAccess, Visitor};
pub(super) use serde_json::{Value as Json, json};
use sha2::{Digest, Sha256};
use std::os::fd::AsRawFd;
pub(super) use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::{
        fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
        net::UnixStream,
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::Duration,
};
pub(super) use uuid::Uuid;

pub const UNIT: &str = "kura-management-agent-v2.service";
pub const AGENT: &str = "kura-management-agent";
#[cfg(target_os = "linux")]
pub const CORE: &str = "kura.service";
pub const PAIR: &str = "/etc/yofc-agent-pair";
pub const CONFIG: &str = "/etc/yofc-gateway";
pub const ADMIN: &str = "/var/lib/kura-management-agent-admin";
pub const STATE: &str = "/var/lib/kura-management-agent-runtime";
#[cfg(target_os = "linux")]
pub const PUBLIC: &str = "/etc/kura-management-runtime";
#[cfg(target_os = "linux")]
pub const ETC: &str = "/etc/kura-management-agent-runtime";
#[cfg(target_os = "linux")]
pub const SHARE: &str = "/usr/share/kura-management-agent";
#[cfg(target_os = "linux")]
pub const DAEMON: &str = "/usr/bin/yofc-management-agent";
pub const TOOL: &str = "/usr/lib/kura-management-agent/yofc-agent-admin";
pub const SETUP_LOCK: &str = "/run/lock/kura-management-agent-setup.lock";
pub const OWNER: &str = "/var/lib/yofc-agent-bridge/owner.json";
pub const VENDOR: &str = "/usr/lib/systemd/system";
pub const JOIN_LOCK: &str = "/run/yofcgw.lock";
pub const SOCK: &str = "/run/kura-management-agent-runtime/control.sock";
pub const INIT: &str = "/var/lib/kura-management-agent-admin/initialization.json";
pub const PEER: &str = "/etc/kura-management-runtime/kura-peer.json";
pub const PENDING: &str = "/var/lib/kura-management-agent-admin/.source-update-pending.json";

pub fn sha(raw: impl AsRef<[u8]>) -> String {
    format!("{:x}", Sha256::digest(raw.as_ref()))
}
pub fn digest(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|c| c.is_ascii_digit() || matches!(c, b'a'..=b'f'))
}
pub fn uuid(s: &str) -> Result<&str> {
    let id = Uuid::parse_str(s).context("invalid operation ID")?;
    ensure!(
        !id.is_nil() && id.to_string() == s,
        "canonical operation ID required"
    );
    Ok(s)
}
pub fn new_id() -> String {
    Uuid::new_v4().to_string()
}
pub fn field<'a>(v: &'a Json, name: &str) -> Result<&'a str> {
    v[name]
        .as_str()
        .filter(|s| !s.is_empty())
        .with_context(|| format!("required field {name}"))
}
#[cfg(any(target_os = "linux", test))]
pub fn keys(v: &Json, fields: &[&str]) -> Result<()> {
    ensure!(
        v.as_object()
            .is_some_and(|o| o.len() == fields.len() && fields.iter().all(|k| o.contains_key(*k))),
        "unexpected record fields"
    );
    Ok(())
}

// serde_json::Value normally accepts duplicate keys. Grant and receipt files
// are consumed by multiple implementations, so reject ambiguity at every depth.
struct Unique(Json);
impl<'de> Deserialize<'de> for Unique {
    fn deserialize<D: Deserializer<'de>>(de: D) -> std::result::Result<Self, D::Error> {
        struct Checked;
        impl<'de> Visitor<'de> for Checked {
            type Value = Unique;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("unambiguous JSON")
            }
            fn visit_str<E>(self, v: &str) -> std::result::Result<Unique, E> {
                Ok(Unique(Json::from(v)))
            }
            fn visit_i64<E>(self, v: i64) -> std::result::Result<Unique, E> {
                Ok(Unique(Json::from(v)))
            }
            fn visit_u64<E>(self, v: u64) -> std::result::Result<Unique, E> {
                Ok(Unique(Json::from(v)))
            }
            fn visit_f64<E: serde::de::Error>(self, v: f64) -> std::result::Result<Unique, E> {
                serde_json::Number::from_f64(v)
                    .map(|n| Unique(Json::Number(n)))
                    .context("invalid number")
                    .map_err(E::custom)
            }
            fn visit_unit<E>(self) -> std::result::Result<Unique, E> {
                Ok(Unique(Json::Null))
            }
            fn visit_bool<E>(self, v: bool) -> std::result::Result<Unique, E> {
                Ok(Unique(Json::from(v)))
            }
            fn visit_map<M: MapAccess<'de>>(
                self,
                mut map: M,
            ) -> std::result::Result<Unique, M::Error> {
                let mut out = serde_json::Map::new();
                while let Some(k) = map.next_key::<String>()? {
                    if out.contains_key(&k) {
                        return Err(M::Error::custom("duplicate JSON field"));
                    }
                    out.insert(k, map.next_value::<Unique>()?.0);
                }
                Ok(Unique(Json::Object(out)))
            }
            fn visit_seq<S: SeqAccess<'de>>(
                self,
                mut seq: S,
            ) -> std::result::Result<Unique, S::Error> {
                let mut v = vec![];
                while let Some(e) = seq.next_element::<Unique>()? {
                    v.push(e.0);
                }
                Ok(Unique(Json::Array(v)))
            }
        }
        de.deserialize_any(Checked)
    }
}
pub fn decode(bytes: impl AsRef<[u8]>) -> Result<Json> {
    Ok(serde_json::from_slice::<Unique>(bytes.as_ref())
        .context("invalid JSON record")?
        .0)
}

pub fn exists(path: impl AsRef<Path>) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
    }
}
pub fn stamp(m: &fs::Metadata) -> (u64, u64, u64, u32, u32, u32, u64, i64, i64, i64, i64) {
    (
        m.dev(),
        m.ino(),
        m.nlink(),
        m.uid(),
        m.gid(),
        m.mode(),
        m.size(),
        m.mtime(),
        m.mtime_nsec(),
        m.ctime(),
        m.ctime_nsec(),
    )
}
pub fn file(path: impl AsRef<Path>) -> Result<File> {
    Ok(OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)?)
}
pub fn read_stable(
    path: impl AsRef<Path>,
    limit: usize,
    validate: impl FnOnce(&fs::Metadata) -> Result<()>,
) -> Result<Vec<u8>> {
    let path = path.as_ref();
    let f = file(path)?;
    let before = f.metadata()?;
    ensure!(
        before.is_file() && before.nlink() == 1 && before.len() <= limit as u64,
        "unsafe or oversized file"
    );
    validate(&before)?;
    let mut data = Vec::new();
    (&f).take(limit as u64 + 1).read_to_end(&mut data)?;
    ensure!(
        data.len() as u64 == before.len()
            && stamp(&before) == stamp(&f.metadata()?)
            && stamp(&before) == stamp(&fs::symlink_metadata(path)?),
        "file changed during inspection"
    );
    Ok(data)
}
pub fn read(path: impl AsRef<Path>, limit: usize) -> Result<Vec<u8>> {
    read_stable(path, limit, |_| Ok(()))
}
pub fn fixed(
    path: impl AsRef<Path>,
    uid: u32,
    gid: u32,
    mode: u32,
    limit: usize,
) -> Result<Vec<u8>> {
    read_stable(path, limit, |m| {
        ensure!(
            m.uid() == uid && m.gid() == gid && m.mode() & 0o7777 == mode,
            "file ownership or mode differs"
        );
        Ok(())
    })
}
pub fn root_bytes(path: impl AsRef<Path>, mode: u32, limit: usize) -> Result<Vec<u8>> {
    fixed(path, 0, 0, mode, limit)
}
pub fn private(path: impl AsRef<Path>) -> Result<Vec<u8>> {
    root_bytes(path, 0o600, 2 * 1024 * 1024)
}
pub fn record(path: impl AsRef<Path>) -> Result<Json> {
    decode(private(path)?)
}
pub fn sync(dir: impl AsRef<Path>) -> Result<()> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(dir)?
        .sync_all()?;
    Ok(())
}
pub fn check_dir(path: impl AsRef<Path>, uid: u32, gid: u32, mode: u32) -> Result<()> {
    let path = path.as_ref();
    let m = fs::symlink_metadata(path)?;
    ensure!(
        m.is_dir() && m.uid() == uid && m.gid() == gid && m.mode() & 0o7777 == mode,
        "unexpected directory identity: {}",
        path.display()
    );
    Ok(())
}
pub fn own(f: &File, uid: u32, gid: u32, mode: u32) -> Result<()> {
    let m = f.metadata()?;
    if (m.uid(), m.gid()) != (uid, gid) {
        // SAFETY: fd is borrowed from a live file for the duration of fchown.
        if unsafe { libc::fchown(f.as_raw_fd(), uid, gid) } != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
    }
    f.set_permissions(fs::Permissions::from_mode(mode))?;
    Ok(())
}
pub fn directory(path: impl AsRef<Path>, uid: u32, gid: u32, mode: u32) -> Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    let p = path.as_ref();
    if !exists(p)? {
        fs::DirBuilder::new().mode(0o700).create(p)?;
        let dir = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(p)?;
        own(&dir, uid, gid, mode)?;
        dir.sync_all()?;
        sync(p.parent().context("missing parent")?)?;
    }
    check_dir(p, uid, gid, mode)
}
pub fn mkdir(p: impl AsRef<Path>) -> Result<()> {
    directory(p, 0, 0, 0o700)
}
pub fn publish(
    path: impl AsRef<Path>,
    data: impl AsRef<[u8]>,
    uid: u32,
    gid: u32,
    mode: u32,
    replace: bool,
) -> Result<()> {
    let p = path.as_ref();
    let parent = p.parent().context("missing directory")?;
    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    tmp.write_all(data.as_ref())?;
    own(tmp.as_file(), uid, gid, mode)?;
    tmp.as_file().sync_all()?;
    if replace {
        tmp.persist(p)?;
    } else {
        tmp.persist_noclobber(p)?;
    }
    sync(parent)
}
pub fn put(path: impl AsRef<Path>, data: impl AsRef<[u8]>) -> Result<()> {
    publish(path, data, 0, 0, 0o600, true)
}
pub fn create(path: impl AsRef<Path>, data: impl AsRef<[u8]>) -> Result<()> {
    publish(path, data, 0, 0, 0o600, false)
}
pub fn remove(path: impl AsRef<Path>) -> Result<()> {
    let p = path.as_ref();
    if exists(p)? {
        fs::remove_file(p)?;
        sync(p.parent().context("missing parent")?)?;
    }
    Ok(())
}
pub fn lock(path: impl AsRef<Path>, block: bool) -> Result<File> {
    let path = path.as_ref();
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)?;
    let st = file.metadata()?;
    ensure!(
        st.is_file() && st.nlink() == 1 && st.uid() == 0 && st.mode() & 0o7022 == 0,
        "unsafe lock"
    );
    if block {
        file.lock()?
    } else {
        file.try_lock()
            .context("BUSY: preserve the original native setup operation; do not redispatch")?
    }
    ensure!(
        stamp(&file.metadata()?) == stamp(&fs::symlink_metadata(path)?),
        "lock changed"
    );
    Ok(file)
}

pub fn user_opt(name: &str) -> Result<Option<(u32, u32)>> {
    let name = std::ffi::CString::new(name)?;
    let mut buf = vec![0u8; 65536];
    let mut entry = std::mem::MaybeUninit::<libc::passwd>::uninit();
    let mut out = std::ptr::null_mut();
    // SAFETY: libc writes to an aligned passwd struct and a live, exclusively
    // borrowed scratch buffer. Only copy the two scalar fields on success.
    let r = unsafe {
        libc::getpwnam_r(
            name.as_ptr(),
            entry.as_mut_ptr(),
            buf.as_mut_ptr().cast(),
            buf.len(),
            &mut out,
        )
    };
    if r != 0 {
        return Err(std::io::Error::from_raw_os_error(r).into());
    }
    if out.is_null() {
        return Ok(None);
    }
    let u = unsafe { entry.assume_init() };
    Ok(Some((u.pw_uid, u.pw_gid)))
}
pub fn user(name: &str) -> Result<(u32, u32)> {
    user_opt(name)?.with_context(|| format!("missing account {name}"))
}
#[cfg(target_os = "linux")]
pub fn group_opt(name: &str) -> Result<Option<u32>> {
    let name = std::ffi::CString::new(name)?;
    let mut buf = vec![0u8; 65536];
    let mut entry = std::mem::MaybeUninit::<libc::group>::uninit();
    let mut out = std::ptr::null_mut();
    // SAFETY: same lifetime and bounds as user_opt.
    let r = unsafe {
        libc::getgrnam_r(
            name.as_ptr(),
            entry.as_mut_ptr(),
            buf.as_mut_ptr().cast(),
            buf.len(),
            &mut out,
        )
    };
    if r != 0 {
        return Err(std::io::Error::from_raw_os_error(r).into());
    }
    if out.is_null() {
        return Ok(None);
    }
    Ok(Some(unsafe { entry.assume_init() }.gr_gid))
}
#[cfg(target_os = "linux")]
pub fn group(name: &str) -> Result<u32> {
    group_opt(name)?.with_context(|| format!("missing group {name}"))
}

pub fn cmd(program: &str) -> Command {
    assert!(program.starts_with('/'));
    let mut c = Command::new(program);
    c.env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("LC_ALL", "C")
        .stdin(Stdio::null());
    c
}
pub fn bounded<F, T>(seconds: u64, future: F) -> Result<T>
where
    F: std::future::Future<Output = Result<T>>,
{
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let result = runtime
        .block_on(async { tokio::time::timeout(Duration::from_secs(seconds), future).await });
    // Let short-lived blocking workers exit before subsequent maintenance
    // steps. A stuck resolver must not hang dpkg indefinitely.
    runtime.shutdown_timeout(Duration::from_secs(2));
    result.context("operation timed out; inspect original state")?
}
// Never include command arguments or command output in errors. They may
// include authentication material or untrusted response bodies.
pub fn run_status(
    command: &mut Command,
    input: &[u8],
    limit: usize,
    seconds: u64,
) -> Result<(std::process::ExitStatus, Vec<u8>)> {
    let mut invocation =
        tokio::process::Command::from(std::mem::replace(command, Command::new("/usr/bin/false")));
    bounded(seconds, async {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut child = invocation
            .stdin(if input.is_empty() {
                Stdio::null()
            } else {
                Stdio::piped()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()?;
        let stdin = child.stdin.take();
        let stdout = child.stdout.take().context("missing output pipe")?;
        let feed = async {
            if let Some(mut stdin) = stdin {
                stdin.write_all(input).await?;
            }
            Ok::<_, anyhow::Error>(())
        };
        let collect = async {
            let mut buf = vec![];
            stdout.take(limit as u64 + 1).read_to_end(&mut buf).await?;
            ensure!(buf.len() <= limit, "program output exceeded limit");
            Ok::<_, anyhow::Error>(buf)
        };
        let (_, bytes) = tokio::try_join!(feed, collect)?;
        Ok((child.wait().await?, bytes))
    })
}
pub fn run(command: &mut Command, input: &[u8], limit: usize, seconds: u64) -> Result<Vec<u8>> {
    let name = command.get_program().to_string_lossy().into_owned();
    let (status, result) = run_status(command, input, limit, seconds)?;
    ensure!(status.success(), "{name} returned {status}");
    Ok(result)
}
pub fn output(command: &mut Command) -> Result<Vec<u8>> {
    run(command, &[], 2 * 1024 * 1024, 120)
}
pub fn system(args: &[&str]) -> Result<String> {
    Ok(String::from_utf8(output(
        cmd("/usr/bin/systemctl").args(args),
    )?)?)
}
pub fn has_unit(name: &str) -> Result<bool> {
    exists(Path::new(VENDOR).join(name))
}
pub fn invoke(action: &str, args: &[&str]) -> Result<()> {
    let status = cmd(TOOL).arg(action).args(args).status()?;
    ensure!(status.success(), "administrative operation failed");
    Ok(())
}
pub fn socket_timeout(s: &UnixStream, seconds: u64) -> Result<()> {
    let limit = Some(Duration::from_secs(seconds));
    s.set_read_timeout(limit)?;
    s.set_write_timeout(limit)?;
    Ok(())
}
pub fn read_frame(stream: &mut impl Read, max: usize) -> Result<Vec<u8>> {
    let mut header = [0u8; 4];
    stream.read_exact(&mut header)?;
    let length = u32::from_be_bytes(header) as usize;
    ensure!((1..=max).contains(&length), "invalid frame length");
    let mut bytes = vec![0; length];
    stream.read_exact(&mut bytes)?;
    Ok(bytes)
}
pub fn frame(raw: &[u8]) -> Result<Vec<u8>> {
    let mut data = u32::try_from(raw.len())?.to_be_bytes().to_vec();
    data.extend_from_slice(raw);
    Ok(data)
}
pub fn line(v: &Json) -> Result<Vec<u8>> {
    let mut bytes = serde_json::to_vec(v)?;
    bytes.push(b'\n');
    Ok(bytes)
}

#[derive(Default)]
pub struct Args<'a> {
    pub values: std::collections::BTreeMap<&'a str, &'a str>,
    pub rest: Vec<&'a str>,
}
impl<'a> Args<'a> {
    pub fn parse(args: &'a [String], allowed: &[&str], flags: &[&str]) -> Result<Self> {
        let mut opt = Self::default();
        let mut it = args.iter().map(String::as_str);
        while let Some(arg) = it.next() {
            if !arg.starts_with('-') {
                opt.rest.push(arg);
                continue;
            }
            let (key, value) = arg
                .split_once('=')
                .map_or((arg, None), |(k, v)| (k, Some(v)));
            let v = if flags.contains(&key) {
                ensure!(value.is_none(), "unexpected option value");
                "true"
            } else {
                ensure!(allowed.contains(&key), "unknown option");
                match value {
                    Some(v) => v,
                    None => it
                        .next()
                        .filter(|v| !v.starts_with("--"))
                        .context("missing option value")?,
                }
            };
            ensure!(opt.values.insert(key, v).is_none(), "duplicate option");
        }
        Ok(opt)
    }
    pub fn get(&self, key: &str) -> Option<&'a str> {
        self.values.get(key).copied()
    }
    pub fn need(&self, key: &str) -> Result<&'a str> {
        self.get(key)
            .filter(|v| !v.is_empty())
            .with_context(|| format!("missing {key}"))
    }
    pub fn has(&self, key: &str) -> bool {
        self.values.contains_key(key)
    }
    pub fn exact(&self, n: usize) -> Result<()> {
        ensure!(self.rest.len() == n, "unexpected positional arguments");
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bounded_drains_started_blocking_work_on_return() {
        let (tx, rx) = std::sync::mpsc::channel();
        bounded(2, async {
            let (started, ready) = tokio::sync::oneshot::channel();
            tokio::task::spawn_blocking(move || {
                started.send(()).unwrap();
                std::thread::sleep(Duration::from_millis(15));
                let _ = tx.send(());
            });
            ready.await?;
            Ok(())
        })
        .unwrap();
        rx.try_recv().unwrap();
    }

    #[test]
    fn ambiguous_records_and_frames_are_rejected() {
        assert!(decode(br#"{"a":[{"x":0,"x":1}]}"#).is_err());
        assert!(read_frame(&mut &b"\0\x10\0\0"[..], 8).is_err());
        assert!(read_frame(&mut &b"\0\0\0\x02z"[..], 8).is_err());
        assert_eq!(
            read_frame(&mut frame(b"ok").unwrap().as_slice(), 2).unwrap(),
            b"ok"
        );
    }
    #[test]
    fn no_follow_no_clobber_and_bounded_reads() {
        let temp = tempfile::tempdir().unwrap();
        let p = temp.path().join("one");
        let (u, g) = unsafe { (libc::geteuid(), libc::getegid()) };
        publish(&p, b"first", u, g, 0o600, false).unwrap();
        assert!(publish(&p, b"second", u, g, 0o600, false).is_err());
        assert!(fixed(&p, u, g, 0o600, 4).is_err());
        assert!(fixed(&p, u, g, 0o644, 5).is_err());
        assert_eq!(fixed(&p, u, g, 0o600, 5).unwrap(), b"first");
        let link = temp.path().join("link");
        std::os::unix::fs::symlink(&p, &link).unwrap();
        assert!(read(&link, 10).is_err());
        fs::hard_link(&p, temp.path().join("alias")).unwrap();
        assert!(read(&p, 10).is_err());
    }
    #[test]
    fn commands_enforce_limits() {
        assert_eq!(run(&mut cmd("/bin/cat"), b"abc", 3, 5).unwrap(), b"abc");
        assert!(run(&mut cmd("/bin/cat"), b"abcd", 3, 5).is_err());
    }
}
