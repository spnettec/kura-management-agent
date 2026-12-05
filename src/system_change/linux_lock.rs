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
    // The lock line is scoped to this descriptor, so its inode ties it to the
    // validated file. Its device field is not compared: btrfs reports the
    // subvolume's anonymous device through stat(2) while the kernel prints the
    // superblock device, and overlay roots differ the same way.
    let inode = metadata.ino();
    ensure!(
        text.lines()
            .any(|line| exclusive_line(line, inode)),
        "CONFLICT: this descriptor does not hold the original exclusive system-change lock"
    );
    Ok(())
}

fn exclusive_line(line: &str, inode: u64) -> bool {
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
    identity.next().and_then(hex).is_some()
        && identity.next().and_then(hex).is_some()
        && identity.next().and_then(|s| s.parse().ok()) == Some(inode)
        && identity.next().is_none()
        && fields.next() == Some("0")
        && fields.next() == Some("EOF")
        && fields.next().is_none()
}

#[cfg(test)]
mod tests {
    use super::exclusive_line;

    #[test]
    fn accepts_the_exclusive_write_line_of_the_same_inode_on_any_device_encoding() {
        assert!(exclusive_line("lock:\t1: FLOCK  ADVISORY  WRITE 18673 00:26:30126 0 EOF", 30126));
        assert!(exclusive_line("lock:\t1: FLOCK ADVISORY WRITE 42 08:01:30126 0 EOF\n", 30126));
    }

    #[test]
    fn rejects_other_inodes_lock_modes_and_owners() {
        for line in [
            "lock:\t1: FLOCK  ADVISORY  WRITE 18673 00:26:30127 0 EOF",
            "lock:\t1: FLOCK  ADVISORY  READ 18673 00:26:30126 0 EOF",
            "lock:\t1: POSIX  ADVISORY  WRITE 18673 00:26:30126 0 EOF",
            "lock:\t1: OFDLCK  ADVISORY  WRITE -1 00:26:30126 0 EOF",
            "lock:\t1: FLOCK  ADVISORY  WRITE 18673 00:26:30126 1 EOF",
            "lock:\t1: FLOCK  ADVISORY  WRITE 18673 00:26:30126 0",
            "lock:\t1: FLOCK  ADVISORY  WRITE 18673 00:26:30126:7 0 EOF",
            "",
        ] {
            assert!(!exclusive_line(line, 30126), "{line:?}");
        }
    }
}
