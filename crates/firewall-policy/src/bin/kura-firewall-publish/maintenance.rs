// SPDX-License-Identifier: EPL-2.0
//! Read-only admission, also usable from an incoming copy of this worker.
//! Do not depend on a worker remaining in the installed filesystem at postrm.
use super::journal::Journal;
use anyhow::{Context, Result, ensure};
use std::fs::{self, File, Metadata};
use std::io::ErrorKind;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

const BASE: &str = "/var/lib/kura-legacy-firewall";

fn relevant(hook: &str, action: &str) -> Result<bool> {
    Ok(match hook {
        "preinst" => matches!(action, "install" | "upgrade"),
        "prerm" => matches!(
            action,
            "remove" | "upgrade" | "failed-upgrade" | "deconfigure"
        ),
        "postinst" => matches!(
            action,
            "configure" | "abort-remove" | "abort-upgrade" | "abort-deconfigure"
        ),
        "postrm" => matches!(action, "remove" | "purge"),
        _ => anyhow::bail!("unknown Debian hook"),
    })
}
fn metadata(path: &Path) -> Result<Option<Metadata>> {
    match fs::symlink_metadata(path) {
        Ok(m) => Ok(Some(m)),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

fn sender_pending(base: &Path) -> Result<bool> {
    let rules = base.join("rules");
    let sender = rules.join("publication-sender");
    for path in [&rules, &sender] {
        let Some(m) = metadata(path)? else {
            return Ok(false);
        };
        if !m.is_dir() || m.mode() & 0o7777 != 0o700 {
            return Ok(true);
        }
    }
    Ok(metadata(&sender.join("pending"))?.is_some())
}

fn restore_pending(base: &Path) -> Result<bool> {
    let restore = base.join("boot-restore");
    let Some(m) = metadata(&restore)? else {
        return Ok(false);
    };
    ensure!(
        m.is_dir() && m.uid() == 0 && m.gid() == 0 && m.mode() & 0o7777 == 0o700,
        "unsafe firewall boot restore directory"
    );
    let lock = File::open(&restore)?;
    let held = lock.metadata()?;
    ensure!(
        (held.dev(), held.ino()) == (m.dev(), m.ino()),
        "firewall restore changed"
    );
    match lock.try_lock() {
        Ok(()) => Ok(metadata(&restore.join("pending.json"))?.is_some()),
        Err(std::fs::TryLockError::WouldBlock) => Ok(true),
        Err(std::fs::TryLockError::Error(e)) => Err(e.into()),
    }
}

fn publication_pending(base: &Path) -> Result<bool> {
    if sender_pending(base)? {
        return Ok(true);
    }
    if metadata(&base.join("publication"))?.is_none() {
        return Ok(false);
    }
    // open() rejects foreign or unfinished Root bindings even with no intents.
    // history(None) examines every acknowledgement without executing a worker.
    let journal = match Journal::open() {
        Ok(j) => j,
        Err(e)
            if e.chain().any(|cause| {
                cause
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|io| io.kind() == ErrorKind::WouldBlock)
            }) =>
        {
            return Ok(true);
        }
        Err(e) => return Err(e.context("cannot inspect original publication")),
    };
    Ok(journal.history(None).is_err())
}

pub fn check(hook: &str, action: &str) -> Result<()> {
    if !relevant(hook, action)? {
        return Ok(());
    }
    let root = std::env::var_os("DPKG_ROOT");
    let admindir = std::env::var_os("DPKG_ADMINDIR");
    ensure!(
        unsafe { libc::geteuid() } == 0
            && root.is_none_or(|s| s.is_empty() || s == "/")
            && admindir.is_none_or(|s| s == "/var/lib/dpkg"),
        "unpaired Debian package Root"
    );
    let base = Path::new(BASE);
    let paths = base.ancestors().collect::<Vec<_>>();
    for path in paths.into_iter().rev() {
        let Some(m) = metadata(path)? else {
            return Ok(());
        };
        ensure!(
            m.is_dir() && m.uid() == 0 && m.gid() == 0 && m.mode() & 0o022 == 0,
            "unsafe firewall state hierarchy"
        );
    }
    let boot = restore_pending(base).context("cannot inspect original boot restore")?;
    if boot || publication_pending(base)? {
        if hook == "postinst" && action.starts_with("abort-") {
            println!("preserve");
            return Ok(());
        }
        let subject = if boot { "boot restore" } else { "publication" };
        anyhow::bail!("Original firewall {subject} is pending");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn checked_actions_include_abort_and_purge() {
        for (hook, action) in [
            ("preinst", "install"),
            ("prerm", "failed-upgrade"),
            ("postinst", "abort-upgrade"),
            ("postrm", "purge"),
        ] {
            assert!(relevant(hook, action).unwrap());
        }
        assert!(!relevant("postrm", "upgrade").unwrap());
        assert!(relevant("unknown", "upgrade").is_err());
    }
    #[test]
    fn reject_shared_and_indirect_sender_roots() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let path = std::env::temp_dir().join(format!("kura-maintenance-{}", std::process::id()));
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(!sender_pending(&path).unwrap());
        let rules = path.join("rules");
        fs::create_dir(&rules).unwrap();
        fs::set_permissions(&rules, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(sender_pending(&path).unwrap());
        fs::set_permissions(&rules, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(!sender_pending(&path).unwrap());
        symlink("missing", rules.join("publication-sender")).unwrap();
        assert!(sender_pending(&path).unwrap());
        fs::remove_dir_all(&path).unwrap();
    }
}
