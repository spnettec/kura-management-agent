//! Host counters sampled outside the gRPC loop. No Java bridge, jcmd, attach or JMX.
use std::{
    fs,
    path::Path,
    time::{Duration, Instant},
};
use tokio::sync::watch;
use yofc_management_protocol::v1::{HostHealth, JvmUsage, MemoryUsage};
#[cfg(target_os = "linux")]
pub(crate) mod hotspot;

#[derive(Clone, Copy)]
struct Cpu {
    total: u64,
    idle: u64,
}

fn cpu(line: &str) -> Option<Cpu> {
    let mut fields = line.split_whitespace();
    if fields.next()? != "cpu" {
        return None;
    }
    // The guest fields are already counted in user and nice.
    let mut v = [0u64; 8];
    for n in &mut v {
        *n = fields.next()?.parse().ok()?;
    }
    Some(Cpu {
        total: v.into_iter().try_fold(0u64, u64::checked_add)?,
        idle: v[3].checked_add(v[4])?,
    })
}

fn utilization(before: Cpu, now: Cpu) -> Option<u32> {
    let total = now.total.checked_sub(before.total)?;
    let busy = total.checked_sub(now.idle.checked_sub(before.idle)?)?;
    Some(((busy as u128 * 10000 + total as u128 / 2).checked_div(total as u128)?) as u32)
}

fn field(s: &str, key: &str) -> Option<u64> {
    s.lines()
        .find_map(|line| line.strip_prefix(key))?
        .split_whitespace()
        .next()?
        .parse()
        .ok()
}
fn memory(s: &str) -> Option<MemoryUsage> {
    let total_bytes = field(s, "MemTotal:")?.checked_mul(1024)?;
    let available_bytes = field(s, "MemAvailable:")?.checked_mul(1024)?;
    (total_bytes > 0 && available_bytes <= total_bytes).then_some(MemoryUsage {
        total_bytes,
        available_bytes,
    })
}

fn java(root: &Path) -> Option<JvmUsage> {
    let mut jvm = JvmUsage::default();
    let entries = fs::read_dir(root).ok()?;
    for entry in entries {
        let entry = entry.ok()?;
        let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        let path = entry.path();
        let comm = match fs::read_to_string(path.join("comm")) {
            Ok(s) => s,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => return None,
        };
        if comm.trim() != "java" {
            continue;
        }
        let status = fs::read_to_string(path.join("status")).ok()?;
        if status
            .lines()
            .any(|s| s.starts_with("State:") && s.contains("zombie"))
        {
            continue;
        }
        jvm.processes = jvm.processes.checked_add(1)?;
        jvm.rss_bytes = jvm
            .rss_bytes
            .checked_add(field(&status, "VmRSS:")?.checked_mul(1024)?)?;
        jvm.os_threads = jvm
            .os_threads
            .checked_add(field(&status, "Threads:")?.try_into().ok()?)?;
        #[cfg(target_os = "linux")]
        if let Some(counters) = hotspot::read(pid, field(&status, "Uid:")?.try_into().ok()?) {
            let sum = jvm.hotspot.get_or_insert_default();
            sum.observed += 1;
            sum.heap_used_bytes = sum.heap_used_bytes.checked_add(counters.heap_used_bytes)?;
            sum.heap_committed_bytes = sum
                .heap_committed_bytes
                .checked_add(counters.heap_committed_bytes)?;
            sum.live_threads = sum.live_threads.checked_add(counters.live_threads)?;
            sum.gc_collections = sum.gc_collections.checked_add(counters.gc_collections)?;
        }
        #[cfg(not(target_os = "linux"))]
        let _ = pid;
    }
    Some(jvm)
}

// A VM can have a cgroup namespace but share /proc/stat and /proc/meminfo
// with its host. Read the visible hierarchy root, not the Agent service slice.
#[derive(Clone, Copy)]
enum CpuSample {
    Host(Cpu),
    Limited {
        at: Instant,
        usage: u64,
        quota: u64,
        period: u64,
    },
}

fn cpu_sample(root: &Path, at: Instant) -> Option<CpuSample> {
    if let Ok(limit) = fs::read_to_string(root.join("cpu.max")) {
        let mut fields = limit.split_whitespace();
        let quota = fields.next()?;
        if quota != "max" {
            let quota = quota.parse::<u64>().ok()?;
            let period = fields.next()?.parse::<u64>().ok()?;
            let usage = field(
                &fs::read_to_string(root.join("cpu.stat")).ok()?,
                "usage_usec ",
            )?;
            return (quota > 0 && period > 0).then_some(CpuSample::Limited {
                at,
                usage,
                quota,
                period,
            });
        }
    }
    cpu(fs::read_to_string("/proc/stat").ok()?.lines().next()?).map(CpuSample::Host)
}

fn cpu_rate(previous: CpuSample, current: CpuSample) -> Option<u32> {
    use CpuSample::*;
    match (previous, current) {
        (Host(a), Host(b)) => utilization(a, b),
        (
            Limited {
                at,
                usage,
                quota,
                period,
            },
            Limited {
                at: end,
                usage: last,
                quota: q,
                period: p,
            },
        ) if (quota, period) == (q, p) => {
            let elapsed = end.checked_duration_since(at)?.as_micros();
            let budget = elapsed.checked_mul(u128::from(quota))?;
            let used = u128::from(last.checked_sub(usage)?).checked_mul(u128::from(period))?;
            // A short burst can cross the quota-period boundary.
            Some(
                used.checked_mul(10000)?
                    .checked_add(budget / 2)?
                    .checked_div(budget)?
                    .min(10000) as u32,
            )
        }
        _ => None,
    }
}

fn memory_sample(root: &Path) -> Option<MemoryUsage> {
    if let Ok(limit) = fs::read_to_string(root.join("memory.max"))
        && limit.trim() != "max"
    {
        let total_bytes = limit.trim().parse::<u64>().ok()?;
        let current = fs::read_to_string(root.join("memory.current"))
            .ok()?
            .trim()
            .parse::<u64>()
            .ok()?;
        let inactive = field(
            &fs::read_to_string(root.join("memory.stat")).ok()?,
            "inactive_file ",
        )?;
        let working_set = current.saturating_sub(inactive);
        return (total_bytes > 0).then_some(MemoryUsage {
            total_bytes,
            available_bytes: total_bytes.saturating_sub(working_set),
        });
    }
    memory(&fs::read_to_string("/proc/meminfo").ok()?)
}

fn measure(previous: Option<CpuSample>) -> (Option<CpuSample>, HostHealth) {
    let root = Path::new("/sys/fs/cgroup");
    let current = cpu_sample(root, Instant::now());
    let health = HostHealth {
        cpu_basis_points: previous.zip(current).and_then(|(a, b)| cpu_rate(a, b)),
        memory: memory_sample(root),
        jvm: java(Path::new("/proc")),
    };
    (current, health)
}

pub(crate) type Samples = watch::Receiver<Option<(Instant, HostHealth)>>;

pub(crate) fn start() -> Samples {
    let (tx, rx) = watch::channel(None);
    tokio::spawn(async move {
        let mut previous = None;
        let mut ticks = tokio::time::interval(Duration::from_secs(5));
        ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! { _=tx.closed()=>break, _=ticks.tick()=>{} }
            let at = Instant::now();
            if let Ok((current, sample)) =
                tokio::task::spawn_blocking(move || measure(previous)).await
            {
                previous = current;
                if tx.send(Some((at, sample))).is_err() {
                    break;
                }
            }
        }
    });
    rx
}

pub(crate) fn latest(rx: &Samples) -> Option<HostHealth> {
    rx.borrow()
        .as_ref()
        .filter(|(at, _)| at.elapsed() < Duration::from_secs(12))
        .map(|(_, m)| *m)
}

#[cfg(target_os = "linux")]
pub(crate) fn local_sample() -> HostHealth {
    let baseline = measure(None).0;
    std::thread::sleep(Duration::from_secs(1));
    measure(baseline).1
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cpu_uses_two_samples_excluding_guests_and_iowait() {
        let a = cpu("cpu 20 0 0 80 0 0 0 0 10 0").unwrap();
        let b = cpu("cpu 40 0 5 145 10 0 0 0 15 0").unwrap();
        assert_eq!(utilization(a, b), Some(2500));
        assert_eq!(utilization(b, a), None);
        assert_eq!(utilization(a, a), None);
        assert!(cpu("cpu0 10 0").is_none());
    }
    #[test]
    fn memory_requires_available_and_freshness_is_bounded() {
        assert_eq!(
            memory("MemTotal: 50 kB\nMemAvailable: 21 kB")
                .unwrap()
                .available_bytes,
            21504
        );
        assert!(memory("MemTotal: 20 kB\nMemAvailable: 21 kB").is_none());
        assert!(memory("MemTotal: 20 kB").is_none());
        let (_, rx) = watch::channel(Some((
            Instant::now() - Duration::from_secs(15),
            HostHealth::default(),
        )));
        assert!(latest(&rx).is_none());
    }
    #[test]
    fn namespace_uses_its_budget_and_resets_when_the_quota_changes() {
        let root = std::env::temp_dir().join(uuid::Uuid::new_v4().to_string());
        fs::create_dir(&root).unwrap();
        let at = Instant::now();
        fs::write(root.join("cpu.max"), "200000 100000\n").unwrap();
        fs::write(root.join("cpu.stat"), "usage_usec 450000").unwrap();
        let a = cpu_sample(&root, at).unwrap();
        fs::write(root.join("cpu.stat"), "usage_usec 1450000").unwrap();
        let b = cpu_sample(&root, at + Duration::from_secs(1)).unwrap();
        assert_eq!(cpu_rate(a, b), Some(5000));
        fs::write(root.join("cpu.max"), "300000 100000").unwrap();
        assert_eq!(
            cpu_rate(a, cpu_sample(&root, at + Duration::from_secs(1)).unwrap()),
            None
        );
        fs::write(root.join("memory.max"), "4096").unwrap();
        assert!(memory_sample(&root).is_none());
        fs::write(root.join("memory.current"), "3000").unwrap();
        fs::write(root.join("memory.stat"), "inactive_file 500").unwrap();
        assert_eq!(
            memory_sample(&root),
            Some(MemoryUsage {
                total_bytes: 4096,
                available_bytes: 1596
            })
        );
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn java_processes_are_not_mistaken_for_heap() {
        let root = std::env::temp_dir().join(uuid::Uuid::new_v4().to_string());
        fs::create_dir_all(root.join("12345678")).unwrap();
        assert_eq!(java(&root).unwrap().processes, 0);
        fs::write(root.join("12345678/comm"), "java\n").unwrap();
        fs::write(
            root.join("12345678/status"),
            "Uid: 1234\nVmRSS: 32 kB\nThreads: 7\n",
        )
        .unwrap();
        let j = java(&root).unwrap();
        assert_eq!(
            (j.processes, j.os_threads, j.rss_bytes, j.hotspot),
            (1, 7, 32768, None)
        );
        fs::remove_dir_all(root).unwrap();
    }
}
