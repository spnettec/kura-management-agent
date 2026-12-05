//! Owned boot prerequisites: the forwarding families the imported policy
//! needs must survive a reboot. Forwarding itself stays with the system owner
//! (Kura's ordinary firewall enables it at runtime); taking a gateway over
//! only records what the imported policy already requires so the next boot can
//! restore it, and enables the companion units that perform the restore.
use super::*;
use std::time::Duration;

pub(crate) const SYSCTL_FILE: &str = "90-yofc-nm-owned-forwarding.conf";
/// The units the owned cold boot depends on: the early firewall actor, the
/// Agent it admits, and the sockets the owner leases are read through.
pub(crate) const UNITS: [&str; 4] = [
    "kura-management-nm-firewall-boot.service",
    "kura-management-agent-v2.service",
    "kura-management-nm-writer.socket",
    "kura-management-nm-observer.socket",
];
const KEY: [&str; 2] = ["net.ipv4.ip_forward", "net.ipv6.conf.all.forwarding"];
const COMMAND_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Clone, Debug)]
pub(crate) struct Paths {
    pub sysctl_dir: PathBuf,
    pub proc_sys: PathBuf,
    pub sysctl: PathBuf,
    pub systemctl: PathBuf,
}

impl Default for Paths {
    fn default() -> Self {
        Self {
            sysctl_dir: Path::new("/etc/sysctl.d").into(),
            proc_sys: Path::new("/proc/sys").into(),
            sysctl: Path::new("/usr/sbin/sysctl").into(),
            systemctl: Path::new("/usr/bin/systemctl").into(),
        }
    }
}

/// `families` is `(ipv4, ipv6)`, indexed as `KEY`.
fn proc_path(paths: &Paths, family: usize) -> PathBuf {
    match family {
        0 => paths.proc_sys.join("net/ipv4/ip_forward"),
        _ => paths.proc_sys.join("net/ipv6/conf/all/forwarding"),
    }
}

fn line(family: usize) -> String {
    format!("{} = 1", KEY[family])
}

pub(crate) fn render(families: (bool, bool)) -> String {
    let mut text = String::from(
        "# Written by yofc-management-agent (native-nm-firewall-boot persist-boot-prerequisites).\n\
         # The imported Kura firewall policy requires these forwarding families after a reboot.\n",
    );
    for (family, required) in [families.0, families.1].into_iter().enumerate() {
        if required {
            text.push_str(&line(family));
            text.push('\n');
        }
    }
    text
}

fn forwarding_now(paths: &Paths, family: usize) -> Result<Option<bool>> {
    match fs::read_to_string(proc_path(paths, family)) {
        Ok(value) => Ok(Some(value.trim() == "1")),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

/// Whether the existing sysctl.d file enables each family, independent of
/// whitespace and of unrelated lines written by the system owner.
pub(crate) fn covers(text: &str) -> (bool, bool) {
    let mut covered = (false, false);
    for raw in text.lines() {
        let entry = raw.split('#').next().unwrap_or("").trim();
        for (family, found) in [covered.0, covered.1].into_iter().enumerate() {
            let mut fields = entry.split(['=', ':']).map(str::trim);
            if !found && fields.next() == Some(KEY[family]) && fields.next() == Some("1") {
                match family {
                    0 => covered.0 = true,
                    _ => covered.1 = true,
                }
            }
        }
    }
    covered
}

/// The child's own words, bounded: a refusal is only actionable with them.
fn diagnostic(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes)
        .trim()
        .chars()
        .take(400)
        .collect()
}

fn unit_enabled(systemctl: &Path, unit: &str) -> Result<Option<bool>> {
    // A host without systemd (or without the unit) reports nothing; the
    // observation stays a report instead of failing the whole review.
    if !systemctl.exists() {
        return Ok(None);
    }
    let output = crate::process::run(systemctl, &["is-enabled", unit], None, COMMAND_TIMEOUT)?;
    let state = String::from_utf8(output.stdout)?;
    let state = state.trim();
    if state == "enabled" {
        return Ok(Some(true));
    }
    const KNOWN: [&str; 7] = [
        "enabled-runtime",
        "linked",
        "linked-runtime",
        "alias",
        "masked",
        "static",
        "disabled",
    ];
    ensure!(
        KNOWN.contains(&state),
        "INTERNAL: systemctl is-enabled {} answered {:?} ({})",
        unit,
        state,
        diagnostic(&output.stderr)
    );
    Ok(Some(false))
}

/// Current persisted state for a review: what the imported policy needs and
/// whether the sysctl.d file, the running kernel and the unit files provide it.
pub(crate) fn report(families: (bool, bool), paths: &Paths) -> Result<Value> {
    let file = paths.sysctl_dir.join(SYSCTL_FILE);
    let persisted = match durable::read(&file, RECORD_LIMIT) {
        Ok((bytes, _)) => Some(String::from_utf8(bytes)?),
        Err(error)
            if error
                .downcast_ref::<std::io::Error>()
                .is_some_and(|e| e.kind() == ErrorKind::NotFound) =>
        {
            None
        }
        Err(error) => return Err(error),
    };
    let covered = persisted.as_deref().map(covers).unwrap_or((false, false));
    let now = (forwarding_now(paths, 0)?, forwarding_now(paths, 1)?);
    let mut units = serde_json::Map::new();
    for unit in UNITS {
        units.insert(unit.into(), json!(unit_enabled(&paths.systemctl, unit)?));
    }
    let file_covers = (!families.0 || covered.0) && (!families.1 || covered.1);
    let kernel_ready = (!families.0 || now.0 == Some(true)) && (!families.1 || now.1 == Some(true));
    Ok(json!({
        "schemaVersion": 1,
        "requiredFamilies": {"ipv4": families.0, "ipv6": families.1},
        "sysctlFile": file,
        "sysctlFilePresent": persisted.is_some(),
        "sysctlFileCoversRequiredFamilies": file_covers,
        "forwardingNow": {"ipv4": now.0, "ipv6": now.1},
        "forwardingReadyNow": kernel_ready,
        "unitsEnabled": units,
        "unitsAllEnabled": units.values().all(|state| state == &json!(true)),
    }))
}

/// Refuse a sysctl.d that is not a real directory owned by the caller and not
/// writable by group/other: a replaced directory must never receive the file.
fn require_directory(directory: &Path) -> Result<()> {
    let info = fs::symlink_metadata(directory).context("sysctl.d directory is required")?;
    ensure!(
        info.is_dir() && info.uid() == unsafe { libc::geteuid() } && info.mode() & 0o022 == 0,
        "FORBIDDEN: unsafe sysctl.d directory"
    );
    Ok(())
}

/// Write the sysctl.d file (idempotently), apply it and enable the companion
/// units. Nothing here enables a family the imported policy does not require.
pub(crate) fn persist(families: (bool, bool), paths: &Paths) -> Result<Value> {
    require_directory(&paths.sysctl_dir)?;
    let file = paths.sysctl_dir.join(SYSCTL_FILE);
    let wanted = render(families);
    let current = match durable::read(&file, RECORD_LIMIT) {
        Ok((bytes, _)) => Some(String::from_utf8(bytes)?),
        Err(error)
            if error
                .downcast_ref::<std::io::Error>()
                .is_some_and(|e| e.kind() == ErrorKind::NotFound) =>
        {
            None
        }
        Err(error) => return Err(error),
    };
    let euid = unsafe { libc::geteuid() };
    let wrote = current.as_deref() != Some(wanted.as_str());
    if wrote {
        durable::write(
            &file,
            wanted.as_bytes(),
            // The file belongs to the system owner, not to the group the
            // actor borrowed to read the writer guard.
            durable::FileMetadata {
                mode: 0o644,
                uid: euid,
                gid: if euid == 0 {
                    0
                } else {
                    unsafe { libc::getegid() }
                },
            },
        )?;
    }
    let output = crate::process::run(
        &paths.sysctl,
        &["-p", &file.to_string_lossy()],
        None,
        COMMAND_TIMEOUT,
    )
    .context("FORBIDDEN: forwarding prerequisites cannot be applied (sysctl)")?;
    ensure!(
        output.status.success(),
        "FORBIDDEN: sysctl -p {} failed ({})",
        SYSCTL_FILE,
        diagnostic(&output.stderr)
    );
    for (family, required) in [families.0, families.1].into_iter().enumerate() {
        if required {
            ensure!(
                forwarding_now(paths, family)? == Some(true),
                "FORBIDDEN: {} is not 1 after applying {}",
                KEY[family],
                SYSCTL_FILE
            );
        }
    }
    let mut enabled = Vec::new();
    for unit in UNITS {
        match unit_enabled(&paths.systemctl, unit)? {
            Some(true) => {}
            Some(false) => {
                let output = crate::process::run(&paths.systemctl, &["enable", unit], None, COMMAND_TIMEOUT)
                    .with_context(|| format!("FORBIDDEN: companion unit {unit} cannot be enabled"))?;
                ensure!(
                    output.status.success(),
                    "FORBIDDEN: companion unit {} cannot be enabled ({})",
                    unit,
                    diagnostic(&output.stderr)
                );
                ensure!(unit_enabled(&paths.systemctl, unit)? == Some(true),
                    "OUTCOME_UNKNOWN: companion unit {unit} is still not enabled after systemctl enable");
                enabled.push(unit);
            }
            None => bail!("FORBIDDEN: companion unit {unit} enablement cannot be verified (systemctl unavailable)"),
        }
    }
    let mut result = report(families, paths)?;
    result["applied"] = json!(true);
    result["sysctlFileRewritten"] = json!(wrote);
    result["sysctlFileSha256"] = json!(durable::hash(wanted.as_bytes()));
    result["unitsEnabledNow"] = json!(enabled);
    result["unitsAllEnabledNow"] = json!(true);
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    struct Fixture(PathBuf);

    impl Fixture {
        fn new() -> Self {
            let root =
                std::env::temp_dir().join(format!("fw-boot-prerequisites-{}", Uuid::new_v4()));
            Self(root)
        }
        fn paths(&self) -> Paths {
            let paths = Paths {
                sysctl_dir: self.0.join("sysctl.d"),
                proc_sys: self.0.join("proc/sys"),
                sysctl: self.0.join("sysctl"),
                systemctl: self.0.join("systemctl"),
            };
            fs::create_dir_all(&paths.sysctl_dir).unwrap();
            for relative in ["net/ipv4/ip_forward", "net/ipv6/conf/all/forwarding"] {
                let path = paths.proc_sys.join(relative);
                fs::create_dir_all(path.parent().unwrap()).unwrap();
                fs::write(path, "0\n").unwrap();
            }
            paths
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn only_the_required_families_are_rendered() {
        assert_eq!(render((false, false)), "# Written by yofc-management-agent (native-nm-firewall-boot persist-boot-prerequisites).\n# The imported Kura firewall policy requires these forwarding families after a reboot.\n");
        assert!(render((true, false)).ends_with("net.ipv4.ip_forward = 1\n"));
        assert!(!render((true, false)).contains("ipv6"));
        assert!(render((false, true)).ends_with("net.ipv6.conf.all.forwarding = 1\n"));
        assert!(!render((false, true)).contains("ipv4"));
        assert_eq!(render((true, true)).lines().count(), 4);
    }

    #[test]
    fn coverage_ignores_whitespace_comments_and_unrelated_lines() {
        assert_eq!(covers("net.ipv6.conf.all.forwarding=1\n"), (false, true));
        assert_eq!(
            covers("# net.ipv4.ip_forward = 1\nnet.ipv4.ip_forward = 0\n"),
            (false, false)
        );
        assert_eq!(
            covers("net.ipv4.ip_forward = 1 # lan\nnet.ipv6.conf.all.forwarding: 1\n"),
            (true, true)
        );
        assert_eq!(covers("net.ipv6.conf.all.forwarding = 1\n"), (false, true));
        assert_eq!(covers(""), (false, false));
    }

    #[test]
    fn review_reports_missing_stale_and_satisfied_prerequisites() {
        let fixture = Fixture::new();
        let paths = fixture.paths();
        let before = report((true, true), &paths).unwrap();
        assert_eq!(
            before["requiredFamilies"],
            json!({"ipv4": true, "ipv6": true})
        );
        assert_eq!(before["sysctlFilePresent"], json!(false));
        assert_eq!(before["sysctlFileCoversRequiredFamilies"], json!(false));
        assert_eq!(
            before["forwardingNow"],
            json!({"ipv4": false, "ipv6": false})
        );
        assert_eq!(before["forwardingReadyNow"], json!(false));
        assert_eq!(before["unitsAllEnabled"], json!(false));
        assert!(before["unitsEnabled"]
            .as_object()
            .unwrap()
            .values()
            .all(|state| state.is_null()));

        // A stale file that only covers IPv4 is reported, not trusted.
        fs::write(paths.sysctl_dir.join(SYSCTL_FILE), render((true, false))).unwrap();
        let stale = report((true, true), &paths).unwrap();
        assert_eq!(stale["sysctlFilePresent"], json!(true));
        assert_eq!(stale["sysctlFileCoversRequiredFamilies"], json!(false));
        assert_eq!(stale["forwardingReadyNow"], json!(false));
        assert_eq!(
            report((true, false), &paths).unwrap()["sysctlFileCoversRequiredFamilies"],
            json!(true)
        );

        // The kernel value being 1 now does not stand in for persistence.
        fs::write(paths.proc_sys.join("net/ipv4/ip_forward"), "1\n").unwrap();
        fs::write(paths.proc_sys.join("net/ipv6/conf/all/forwarding"), "1\n").unwrap();
        let live = report((true, true), &paths).unwrap();
        assert_eq!(live["forwardingReadyNow"], json!(true));
        assert_eq!(live["sysctlFileCoversRequiredFamilies"], json!(false));

        fs::write(paths.sysctl_dir.join(SYSCTL_FILE), render((true, true))).unwrap();
        let done = report((true, true), &paths).unwrap();
        assert_eq!(done["sysctlFileCoversRequiredFamilies"], json!(true));
        assert_eq!(done["forwardingReadyNow"], json!(true));
    }

    #[test]
    fn families_the_policy_does_not_need_are_not_prerequisites() {
        let fixture = Fixture::new();
        let paths = fixture.paths();
        let report = report((false, false), &paths).unwrap();
        assert_eq!(report["sysctlFileCoversRequiredFamilies"], json!(true));
        assert_eq!(report["forwardingReadyNow"], json!(true));
        assert_eq!(
            report["forwardingNow"],
            json!({"ipv4": false, "ipv6": false})
        );
    }

    #[test]
    fn persist_refuses_an_unsafe_sysctl_directory_before_writing() {
        let fixture = Fixture::new();
        let paths = fixture.paths();
        fs::remove_dir(&paths.sysctl_dir).unwrap();
        let elsewhere = fixture.0.join("elsewhere");
        fs::create_dir(&elsewhere).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &paths.sysctl_dir).unwrap();
        let error = persist((false, true), &paths).unwrap_err().to_string();
        assert!(
            error.contains("FORBIDDEN: unsafe sysctl.d directory"),
            "{error}"
        );
        assert!(!elsewhere.join(SYSCTL_FILE).exists());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn persist_applies_the_file_idempotently_and_enables_the_companion_units() {
        if unsafe { libc::geteuid() } != 0 {
            eprintln!("skipped: persist requires the system owner (root)");
            return;
        }
        let fixture = Fixture::new();
        let paths = fixture.paths();
        let proc_sys = paths.proc_sys.display().to_string();
        fs::write(
            &paths.sysctl,
            format!(
                "#!/bin/sh\nset -eu\nfor f in $(sed -n 's/^\\([^ ]*\\) = 1$/\\1/p' \"$2\"); do k=$(printf '%s' \"$f\" | tr . /); printf '1\\n' > \"{}/$k\"; done\n",
                proc_sys
            ),
        )
        .unwrap();
        fs::set_permissions(&paths.sysctl, fs::Permissions::from_mode(0o755)).unwrap();
        let units = fixture.0.join("units");
        fs::create_dir(&units).unwrap();
        fs::write(&paths.systemctl, format!("#!/bin/sh\nset -eu\nif [ \"$1\" = is-enabled ]; then if [ -e \"{}/$2\" ]; then echo enabled; else echo disabled; fi;\nelif [ \"$1\" = enable ]; then touch \"{}/$2\"; else exit 2; fi\n", units.display(), units.display()))
        .unwrap();
        fs::set_permissions(&paths.systemctl, fs::Permissions::from_mode(0o755)).unwrap();

        let first = persist((true, true), &paths).unwrap();
        assert_eq!(first["sysctlFileRewritten"], json!(true));
        assert_eq!(
            first["sysctlFileSha256"],
            json!(durable::hash(render((true, true)).as_bytes()))
        );
        assert_eq!(first["unitsEnabledNow"], json!(UNITS));
        assert_eq!(first["unitsAllEnabledNow"], json!(true));
        assert_eq!(
            fs::read_to_string(&paths.sysctl_dir.join(SYSCTL_FILE)).unwrap(),
            render((true, true))
        );
        let info = fs::symlink_metadata(&paths.sysctl_dir.join(SYSCTL_FILE)).unwrap();
        assert_eq!((info.mode() & 0o777, info.uid(), info.gid()), (0o644, 0, 0));
        for relative in ["net/ipv4/ip_forward", "net/ipv6/conf/all/forwarding"] {
            assert_eq!(
                fs::read_to_string(paths.proc_sys.join(relative)).unwrap(),
                "1\n"
            );
        }
        let file = paths.sysctl_dir.join(SYSCTL_FILE);

        let second = persist((true, true), &paths).unwrap();
        assert_eq!(second["sysctlFileRewritten"], json!(false));
        assert_eq!(second["unitsEnabledNow"], json!([]));
        assert_eq!(fs::read_to_string(&file).unwrap(), render((true, true)));

        // A file the system owner extended is replaced by exactly the policy.
        fs::write(&file, "# local\nnet.ipv6.conf.all.forwarding = 1\n").unwrap();
        assert_eq!(
            persist((true, true), &paths).unwrap()["sysctlFileRewritten"],
            json!(true)
        );
        assert_eq!(fs::read_to_string(&file).unwrap(), render((true, true)));

        // A non-regular file at the target is never replaced.
        fs::remove_file(&file).unwrap();
        std::os::unix::fs::symlink(fixture.0.join("elsewhere"), &file).unwrap();
        assert!(persist((true, true), &paths).is_err());
        assert!(fs::symlink_metadata(&file).unwrap().is_symlink());
    }
}
