//! Optional unprivileged per-UID reader for HotSpot PerfData v2.
//! Publish only numeric counters. Never export the raw buffer (it may contain JVM arguments).
use anyhow::{Result, ensure};
use std::{
    fs::{self, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    time::Duration,
};
use yofc_management_protocol::v1::HotspotUsage;

fn parse(data: &[u8]) -> Option<HotspotUsage> {
    if data.get(..4)? != [0xca, 0xfe, 0xc0, 0xc0] || *data.get(5)? != 2 || *data.get(7)? != 1 {
        return None;
    }
    let little = match data[4] {
        1 => true,
        0 => false,
        _ => return None,
    };
    let int = |at: usize| -> Option<usize> {
        let raw = data.get(at..at + 4)?.try_into().ok()?;
        Some(if little {
            u32::from_le_bytes(raw)
        } else {
            u32::from_be_bytes(raw)
        } as usize)
    };
    let used = int(8)?;
    let mut pos = int(24)?;
    let n = int(28)?;
    if used > data.len() || pos < 32 || n > 4096 || int(12)? != 0 {
        return None;
    }
    let mut heap = None::<u64>;
    let mut committed = None::<u64>;
    let mut threads = None;
    let mut collections = None::<u64>;
    for _ in 0..n {
        let len = int(pos)?;
        if len < 20 || len > used.checked_sub(pos)? {
            return None;
        }
        let entry = data.get(pos..pos + len)?;
        let start = int(pos + 4)?;
        let value = int(pos + 16)?;
        pos += len;
        if entry[12] != b'J' || entry[8..12] != [0; 4] {
            continue;
        }
        if start < 20 || value < start || value > len - 8 {
            return None;
        }
        let name = std::str::from_utf8(entry[start..value].split(|b| *b == 0).next()?).ok()?;
        let raw = entry[value..value + 8].try_into().ok()?;
        let number = if little {
            u64::from_le_bytes(raw)
        } else {
            u64::from_be_bytes(raw)
        };
        let parts: Vec<_> = name.split('.').collect();
        let sum = match parts.as_slice() {
            ["java", "threads", "live"] => {
                threads = Some(number.try_into().ok()?);
                continue;
            }
            ["sun", "gc", "generation", _, "space", _, "used"] => &mut heap,
            ["sun", "gc", "generation", _, "capacity"] => &mut committed,
            ["sun", "gc", "collector", _, "invocations"] => &mut collections,
            _ => continue,
        };
        *sum = Some(sum.unwrap_or(0).checked_add(number)?);
    }
    let heap_committed_bytes = committed?;
    let heap_used_bytes = heap?;
    if heap_committed_bytes == 0 || heap_used_bytes > heap_committed_bytes {
        return None;
    }
    Some(HotspotUsage {
        observed: 1,
        heap_used_bytes,
        heap_committed_bytes,
        live_threads: threads?,
        gc_collections: collections?,
    })
}

fn owned(path: &Path, uid: u32, limit: u64, fresh: bool) -> Option<Vec<u8>> {
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .ok()?;
    let m = f.metadata().ok()?;
    if !m.is_file() || m.uid() != uid || m.mode() & 0o022 != 0 || m.len() > limit || m.nlink() != 1
    {
        return None;
    }
    if fresh && m.modified().ok()?.elapsed().ok()? > Duration::from_secs(12) {
        return None;
    }
    let mut bytes = Vec::new();
    f.take(limit + 1).read_to_end(&mut bytes).ok()?;
    (bytes.len() <= limit as usize).then_some(bytes)
}

fn runtime(uid: u32) -> PathBuf {
    PathBuf::from(format!("/run/yofc-jvm-{uid}"))
}
fn start_ticks(pid: u32) -> Option<u64> {
    fs::read_to_string(format!("/proc/{pid}/stat"))
        .ok()?
        .rsplit_once(") ")?
        .1
        .split_whitespace()
        .nth(19)?
        .parse()
        .ok()
}
pub(super) fn read(pid: u32, uid: u32) -> Option<HotspotUsage> {
    let path = runtime(uid).join(format!("{pid}.json"));
    let (start, counters): (u64, HotspotUsage) =
        serde_json::from_slice(&owned(&path, uid, 1024, true)?).ok()?;
    (start_ticks(pid)? == start
        && counters.observed == 1
        && counters.heap_used_bytes <= counters.heap_committed_bytes)
        .then_some(counters)
}

pub(crate) fn serve() -> Result<()> {
    let uid = unsafe { libc::geteuid() };
    let out = runtime(uid);
    let meta = fs::symlink_metadata(&out)?;
    ensure!(
        uid != 0 && meta.is_dir() && meta.uid() == uid && meta.mode() & 0o022 == 0,
        "private runtime required"
    );
    loop {
        for item in fs::read_dir("/tmp")?.flatten() {
            if !item
                .file_name()
                .as_encoded_bytes()
                .starts_with(b"hsperfdata_")
            {
                continue;
            }
            let Ok(m) = fs::symlink_metadata(item.path()) else {
                continue;
            };
            if !m.is_dir() || m.uid() != uid || m.mode() & 0o022 != 0 {
                continue;
            }
            let Ok(files) = fs::read_dir(item.path()) else {
                continue;
            };
            for file in files.flatten().take(1024) {
                let Ok(pid) = file.file_name().to_string_lossy().parse::<u32>() else {
                    continue;
                };
                let Some(ticks) = start_ticks(pid) else {
                    continue;
                };
                let Some(stats) =
                    owned(&file.path(), uid, 1024 * 1024, false).and_then(|b| parse(&b))
                else {
                    continue;
                };
                let tmp = out.join(format!(".{}", uuid::Uuid::new_v4()));
                let mut writer = fs::File::create_new(&tmp)?;
                writer.write_all(&serde_json::to_vec(&(ticks, stats))?)?;
                writer.set_permissions(fs::Permissions::from_mode(0o644))?;
                fs::rename(tmp, out.join(format!("{pid}.json")))?;
            }
        }
        for file in fs::read_dir(&out)?.flatten() {
            if file
                .metadata()
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| t.elapsed().ok())
                .is_some_and(|age| age > Duration::from_secs(30))
            {
                let _ = fs::remove_file(file.path());
            }
        }
        std::thread::sleep(Duration::from_secs(5));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn malformed_and_partial_perfdata_are_never_zero_usage() {
        let mut data = vec![0; 32];
        data[..8].copy_from_slice(&[0xca, 0xfe, 0xc0, 0xc0, 1, 2, 0, 1]);
        data[24] = 32;
        for (name, val) in [
            ("sun.gc.generation.0.space.0.used", 10u64),
            ("sun.gc.generation.1.space.0.used", 30),
            ("sun.gc.generation.0.capacity", 100),
            ("java.threads.live", 7),
            ("sun.gc.collector.0.invocations", 0),
        ] {
            let mut entry = vec![0; 80];
            entry[0] = 80;
            entry[4] = 20;
            entry[12] = b'J';
            entry[16] = 72;
            entry[20..20 + name.len()].copy_from_slice(name.as_bytes());
            entry[72..].copy_from_slice(&val.to_le_bytes());
            data.extend(entry);
            data[28] += 1;
        }
        let len = data.len() as u32;
        data[8..12].copy_from_slice(&len.to_le_bytes());
        assert_eq!(parse(&data).unwrap().heap_used_bytes, 40);
        for n in 0..data.len() {
            assert!(parse(&data[..n]).is_none());
        }
        data[36..40].fill(255);
        assert!(parse(&data).is_none());
    }
}
