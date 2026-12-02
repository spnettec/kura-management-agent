use anyhow::{Context, Result, ensure};
use std::{
    fs::{File, Metadata},
    io::Read,
    os::{fd::AsRawFd, unix::fs::MetadataExt},
    path::Path,
};

const FDINFO_LIMIT: u64 = 16 * 1024;

pub(super) fn require_named(file: &File, expected: &Path, uid: u32) -> Result<()> {
    let metadata = file.metadata()?;
    ensure!(
        uid != 0
            && metadata.uid() == uid
            && metadata.is_file()
            && metadata.nlink() == 1
            && metadata.mode() & 0o7777 == 0o600,
        "FORBIDDEN: unsafe original native writer descriptor"
    );
    let path = format!("/proc/self/fd/{}", file.as_raw_fd());
    let require_name = || -> Result<()> {
        ensure!(
            std::fs::read_link(&path)? == expected,
            "CONFLICT: original native writer lock name changed"
        );
        Ok(())
    };
    require_name()?;
    require_exclusive(file, &metadata)?;
    require_name()
}

/// Kernel evidence belongs to this open file description. An independently
/// opened descriptor of the same inode cannot prove exclusive ownership from
/// file metadata alone. The check issues no lock acquisition or conversion.
pub(super) fn require_exclusive(file: &File, metadata: &Metadata) -> Result<()> {
    let path = format!("/proc/self/fdinfo/{}", file.as_raw_fd());
    let mut text = String::new();
    File::open(path)
        .context("UNAVAILABLE: system-change descriptor information")?
        .take(FDINFO_LIMIT + 1)
        .read_to_string(&mut text)
        .context("UNAVAILABLE: system-change descriptor information")?;
    ensure!(
        text.len() as u64 <= FDINFO_LIMIT,
        "FORBIDDEN: oversized system-change descriptor information"
    );
    let device = metadata.dev();
    let (major, minor) = (libc::major(device), libc::minor(device));
    ensure!(
        text.lines()
            .any(|line| exclusive_line(line, major, minor, metadata.ino())),
        "CONFLICT: this descriptor does not hold the original exclusive system-change lock"
    );
    Ok(())
}

fn exclusive_line(line: &str, major: u32, minor: u32, inode: u64) -> bool {
    let mut fields = line.split_ascii_whitespace();
    if fields.next() != Some("lock:") || fields.next().is_none() {
        return false;
    }
    if fields.next() != Some("FLOCK")
        || fields.next() != Some("ADVISORY")
        || fields.next() != Some("WRITE")
        || fields.next().is_none()
    {
        return false;
    }
    let Some(identity) = fields.next() else {
        return false;
    };
    let mut identity = identity.split(':');
    let hex = |s| u32::from_str_radix(s, 16).ok();
    identity.next().and_then(hex) == Some(major)
        && identity.next().and_then(hex) == Some(minor)
        && identity.next().and_then(|s| s.parse().ok()) == Some(inode)
        && identity.next().is_none()
        && fields.next() == Some("0")
        && fields.next() == Some("EOF")
        && fields.next().is_none()
}
