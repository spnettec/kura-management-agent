// SPDX-License-Identifier: EPL-2.0
//! Fixed read-only fence observations and guarded NetworkManager broker retirement.
use super::{common::*, host, rights};
use std::os::fd::{AsRawFd, FromRawFd};

const FENCES: [&str; 2] = ["network-owner-agent", "firewall-owner-agent"];
const READER_SOCKET: &str = "kura-management-nm-fence-reader.socket";
const READER_UNIT: &str = "kura-management-nm-fence-reader@.service";
const BROKERS: [&str; 3] = [
    "kura-management-nm-observer.socket",
    "kura-management-nm-writer.socket",
    "kura-management-nm-firewall-boot.service",
];
const WRITER: &str = "/var/lib/kura-management-nm-writer";

fn open_at(dir: &File, name: &str, flags: i32) -> std::io::Result<File> {
    let name = std::ffi::CString::new(name)?;
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK | flags,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}
fn observe(path: &Path, gid: u32) -> Result<Json> {
    let dir = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(path)?;
    let start = dir.metadata()?;
    ensure!(
        start.uid() == 0 && start.mode() & 0o022 == 0,
        "unsafe fence directory"
    );
    let marker = |name: &str| -> Result<_> {
        let f = match open_at(&dir, name, libc::O_NOATIME) {
            Ok(fd) => fd,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok((Json::Null, None)),
            Err(e) => return Err(e.into()),
        };
        let m = f.metadata()?;
        ensure!(
            m.is_file()
                && m.uid() == 0
                && m.gid() == gid
                && m.mode() & 0o7777 == 0o600
                && m.nlink() == 1
                && (1..=16384).contains(&m.len()),
            "unsafe original fence file"
        );
        let mut data = vec![];
        f.take(16385).read_to_end(&mut data)?;
        ensure!(
            data.len() as u64 == m.len()
                && stamp(&m) == stamp(&fs::symlink_metadata(path.join(name))?),
            "fence changed"
        );
        Ok((
            json!({"device":m.dev(),"inode":m.ino(),"sha256":sha(data)}),
            Some(stamp(&m)),
        ))
    };
    let pair = || -> Result<_> { Ok([marker(FENCES[0])?, marker(FENCES[1])?]) };
    let first = pair()?;
    ensure!(
        first == pair()? && stamp(&start) == stamp(&fs::symlink_metadata(path)?),
        "original fence pair changed"
    );
    Ok(json!({"schemaVersion":1,"network":first[0].0,"firewall":first[1].0}))
}
fn verify_release(unit: &str) -> Result<()> {
    ensure!(
        regex::Regex::new(r"^kura-management-nm-fence-reader@[A-Za-z0-9_.:\\-]+\.service$")?
            .is_match(unit),
        "invalid fence reader instance"
    );
    ensure!(
        host::asset(host::MARKER_V1, 0o644, 128)? == b"kura-management-agent-v1\n",
        "packaged legacy reader required"
    );
    let meta = host::metadata("/usr/share/kura-management-agent/root-fence-reader.json")?;
    keys(
        &meta,
        &[
            "schemaVersion",
            "coreLoaderSha256",
            "bridgeSha256",
            "scriptSha256",
            "socketSha256",
            "unitSha256",
        ],
    )?;
    ensure!(meta["schemaVersion"] == 1, "unsupported release");
    host::guard_loader(field(&meta, "coreLoaderSha256")?)?;
    host::versioned_file(
        host::BRIDGE,
        0o644,
        8 * 1024 * 1024,
        field(&meta, "bridgeSha256")?,
    )?;
    // scriptSha256 is the historical wire key, now binding this ELF.
    host::versioned_file(TOOL, 0o755, host::MAX_BINARY, field(&meta, "scriptSha256")?)?;
    for (active, vendor, key) in [
        (READER_SOCKET, READER_SOCKET, "socketSha256"),
        (unit, READER_UNIT, "unitSha256"),
    ] {
        host::versioned_file(
            &format!("{VENDOR}/{vendor}"),
            0o644,
            1024 * 1024,
            field(&meta, key)?,
        )?;
        host::reviewed_unit(
            &host::properties(active, "LoadState,FragmentPath,DropInPaths")?,
            vendor,
        )?;
    }
    Ok(())
}
pub fn reader(unit: &str) -> Result<()> {
    let mut s = rights::accepted(2)?;
    let peer = rights::peer(&s)?;
    ensure!(
        peer.pid > 1 && peer.uid == 0 && peer.gid == unsafe { libc::getegid() },
        "unpaired fence reader caller"
    );
    let mut request = vec![];
    (&s).take(9).read_to_end(&mut request)?;
    ensure!(request == b"observe\n", "unsupported fence request");
    verify_release(unit)?;
    s.write_all(&line(&observe(Path::new("/etc/kura"), peer.gid)?)?)?;
    Ok(())
}

fn no_fences() -> Result<()> {
    for dir in ["/etc/kura", "/opt/eclipse/kura/framework"] {
        for name in FENCES {
            ensure!(
                !exists(Path::new(dir).join(name))?,
                "original Kura ownership fence requires the NM companion"
            );
        }
    }
    Ok(())
}
// Use a short-lived child for first creation. A competing writer can never
// see an object owned by the wrong identity. No credentials change in the
// parent holding the setup and writer locks.
fn first_lock(dir: &File, uid: u32, gid: u32) -> Result<()> {
    // shutdown_timeout may leave a blocked worker behind. This single-command
    // helper starts no new work between this check and the child creation.
    let mut tasks = fs::read_dir("/proc/self/task")?;
    ensure!(
        tasks.next().transpose()?.is_some() && tasks.next().transpose()?.is_none(),
        "maintenance workers still active"
    );
    drop(tasks);
    let d = dir.as_raw_fd();
    // SAFETY: child calls only async-signal-safe syscalls, never returns into Rust.
    let pid = unsafe { libc::fork() };
    ensure!(pid >= 0, "cannot create original lock");
    if pid == 0 {
        unsafe {
            if libc::setgid(gid) != 0 || libc::setuid(uid) != 0 {
                libc::_exit(1);
            }
            let fd = libc::openat(
                d,
                c"system-change.lock".as_ptr(),
                libc::O_CLOEXEC
                    | libc::O_NOFOLLOW
                    | libc::O_NONBLOCK
                    | libc::O_CREAT
                    | libc::O_RDWR,
                0o600 as libc::mode_t,
            );
            libc::_exit(if fd >= 0 { 0 } else { 1 });
        }
    }
    let mut status = 0;
    loop {
        if unsafe { libc::waitpid(pid, &mut status, 0) } == pid {
            break;
        }
        let error = std::io::Error::last_os_error();
        if error.kind() != std::io::ErrorKind::Interrupted {
            return Err(error.into());
        }
    }
    ensure!(
        libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
        "cannot provision original writer lock"
    );
    Ok(())
}
struct Held<'a> {
    dir: File,
    lock: File,
    path: &'a Path,
}
impl Held<'_> {
    fn check(&self) -> Result<()> {
        host::pin(self.path, &self.dir)?;
        host::pin(self.path.join("system-change.lock"), &self.lock)
    }
}
fn shared<'a>(scope: &str, path: &'a Path) -> Result<Held<'a>> {
    let dir = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(path)?;
    let (uid, gid) = if scope == "runtime" {
        let (uid, _) = user(AGENT)?;
        let gid = group(host::GROUP)?;
        ensure!(uid > 0 && gid > 0, "invalid runtime account");
        (uid, gid)
    } else {
        (0, 0)
    };
    check_dir(path, uid, gid, 0o700)?;
    let actual_gid = if scope == "writer" {
        group(host::GROUP)?
    } else {
        gid
    };
    let lock = match open_at(&dir, "system-change.lock", 0) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            for state in ["nm", "nm-ownership", "nm-template", "firewall"] {
                ensure!(
                    !exists(path.join(state))?,
                    "missing original {scope} NM maintenance lock"
                );
            }
            first_lock(&dir, uid, actual_gid)?;
            open_at(&dir, "system-change.lock", 0)?
        }
        Err(e) => return Err(e.into()),
    };
    let m = lock.metadata()?;
    ensure!(
        m.is_file()
            && m.uid() == uid
            && [gid, actual_gid].contains(&m.gid())
            && m.mode() & 0o7777 == 0o600
            && m.nlink() == 1
            && m.len() == 0,
        "invalid original writer lock"
    );
    lock.try_lock_shared()
        .context("original NM writer is busy")?;
    let held = Held { dir, lock, path };
    held.check()?;
    output(host::as_user(uid, m.gid(), None).args([DAEMON, "check-nm-companion-removal", scope]))?;
    Ok(held)
}
pub fn deactivate() -> Result<()> {
    host::package_root()?;
    let setup = lock(SETUP_LOCK, false)?;
    ensure!(
        setup.metadata()?.mode() & 0o7777 == 0o600,
        "unsafe setup lock"
    );
    no_fences()?;
    let mut held = Vec::new();
    for (scope, path) in [
        ("runtime", STATE),
        ("writer", WRITER),
        ("legacy", host::OLD_STATE),
    ] {
        if exists(path)? {
            held.push(shared(scope, Path::new(path))?);
        }
    }
    no_fences()?;
    let mut stop = vec!["stop"];
    stop.extend(BROKERS);
    stop.push("kura-management-nm-core-boot.socket");
    host::ctl(&stop)?;
    let mut disable = vec!["disable"];
    disable.extend(BROKERS);
    host::ctl(&disable)?;
    for entry in held {
        entry.check()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn first_creation_refuses_a_process_with_workers() {
        let temp = tempfile::tempdir().unwrap();
        let dir = File::open(temp.path()).unwrap();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                let err = first_lock(&dir, 0, 0).unwrap_err();
                assert!(err.to_string().contains("workers still active"));
            });
        });
        assert!(!temp.path().join("system-change.lock").exists());
    }

    #[test]
    fn identities_distinguish_replacement_links_modes_and_absence() {
        if unsafe { libc::geteuid() } != 0 {
            return;
        }
        let temp = tempfile::tempdir().unwrap();
        let p = temp.path();
        fs::set_permissions(p, fs::Permissions::from_mode(0o700)).unwrap();
        let gid = unsafe { libc::getegid() };
        let a = p.join(FENCES[0]);
        let b = p.join(FENCES[1]);
        assert_eq!(
            observe(p, gid).unwrap(),
            json!({"schemaVersion":1,"network":null,"firewall":null})
        );
        std::os::unix::fs::symlink("/dev/zero", p.join("unrelated")).unwrap();
        publish(&a, b"network", 0, gid, 0o600, false).unwrap();
        publish(&b, b"firewall", 0, gid, 0o600, false).unwrap();
        let v = observe(p, gid).unwrap();
        assert_eq!(v["network"]["sha256"], sha("network"));
        assert_eq!(v["firewall"]["sha256"], sha("firewall"));
        fs::rename(&a, p.join("retained")).unwrap();
        publish(&a, b"network", 0, gid, 0o600, false).unwrap();
        assert_ne!(
            v["network"]["inode"],
            observe(p, gid).unwrap()["network"]["inode"]
        );
        fs::remove_file(&b).unwrap();
        fs::hard_link(&a, &b).unwrap();
        assert!(observe(p, gid).is_err());
        fs::remove_file(&b).unwrap();
        std::os::unix::fs::symlink(&a, &b).unwrap();
        assert!(observe(p, gid).is_err());
        fs::remove_file(&b).unwrap();
        fs::set_permissions(&a, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(observe(p, gid).is_err());
    }
}
