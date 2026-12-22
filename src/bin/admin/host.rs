// SPDX-License-Identifier: EPL-2.0
//! Fixed host paths, systemd and Debian package checks shared by the two profiles.
use super::common::*;
use std::collections::BTreeMap;

pub const LEGACY: &str = "/etc/kura-management-agent";
pub const OLD_STATE: &str = "/var/lib/kura-management-agent";
pub const OLD_UNIT: &str = "kura-management-agent.service";
pub const GROUP: &str = "kura-management";
pub const SYSTEMD: &str = "/run/systemd/system";
pub const LOADER: &str = "bin/gen_config_ini.sh";
pub const BRIDGE: &str =
    "/usr/share/kura-management-agent/java/org.eclipse.kura.management.bridge.jar";
pub const MARKER_V1: &str = "/usr/share/kura-management-agent/package-v1";
pub const MARKER_V2: &str = "/usr/share/kura-management-agent/package-v2";
pub const SOURCE: &str = "/usr/share/kura-management-agent/source-manifest.json";
pub const PROFILE: &str = "/usr/share/kura-management-agent/native-profile.json";
pub const MAX_BINARY: usize = 512 * 1024 * 1024;
pub const ADAPTER: &str = "/run/systemd/system/service.d/zzz-lxc-service.conf";

pub fn package_root() -> Result<()> {
    let env = |name: &str| std::env::var_os(name);
    ensure!(
        unsafe { libc::geteuid() } == 0
            && env("DPKG_ROOT").is_none_or(|s| s.is_empty() || s == "/")
            && env("DPKG_ADMINDIR").is_none_or(|s| s == "/var/lib/dpkg"),
        "expected original Debian package Root"
    );
    Ok(())
}
pub fn parents(path: impl AsRef<Path>) -> Result<()> {
    let p = path.as_ref();
    ensure!(p.is_absolute(), "absolute path required");
    for dir in p.ancestors().skip(1) {
        if exists(dir)? {
            let m = fs::symlink_metadata(dir)?;
            ensure!(
                m.is_dir() && m.uid() == 0 && m.mode() & 0o022 == 0,
                "unsafe directory {}",
                dir.display()
            );
        }
    }
    Ok(())
}
pub fn asset(path: impl AsRef<Path>, mode: u32, max: usize) -> Result<Vec<u8>> {
    parents(&path)?;
    root_bytes(path, mode, max)
}
pub fn metadata(path: impl AsRef<Path>) -> Result<Json> {
    decode(asset(path, 0o644, 2 * 1024 * 1024)?)
}
pub fn versioned_file(path: &str, mode: u32, limit: usize, hash: &str) -> Result<()> {
    ensure!(
        digest(hash) && sha(asset(path, mode, limit)?) == hash,
        "installed file differs: {path}"
    );
    Ok(())
}
pub fn dpkg(package: &str, format: &str) -> Result<Option<String>> {
    let (status, out) = run_status(
        cmd("/usr/bin/dpkg-query").args(["-W", &format!("-f={format}"), package]),
        &[],
        8192,
        10,
    )?;
    match status.code() {
        Some(0) => Ok(Some(String::from_utf8(out)?.trim().to_owned())),
        Some(1) if out.is_empty() => Ok(None),
        _ => bail!("cannot determine package state"),
    }
}
pub fn core_status() -> Result<Option<String>> {
    dpkg("kura-core", "${db:Status-Status}")
}
pub fn home() -> Result<PathBuf> {
    let home = Path::new("/opt/eclipse/kura");
    let st = fs::symlink_metadata(home)?;
    let target = if st.file_type().is_symlink() {
        let target = fs::canonicalize(home)?;
        ensure!(
            st.uid() == 0
                && target.parent() == home.parent()
                && target
                    .file_name()
                    .is_some_and(|s| s.as_encoded_bytes().starts_with(b"kura_")),
            "unsafe Core home"
        );
        target
    } else {
        home.to_owned()
    };
    parents(target.join(LOADER))?;
    Ok(target)
}
pub fn require_loader(expected: &str) -> Result<PathBuf> {
    ensure!(digest(expected), "missing Core loader binding");
    let home = home()?;
    let raw = read_stable(home.join(LOADER), 4 * 1024 * 1024, |m| {
        ensure!(m.uid() == 0 && m.mode() & 0o022 == 0, "unsafe Core loader");
        Ok(())
    })?;
    ensure!(
        sha(raw) == expected,
        "Upgrade the paired Core optional-adapter loader before this agent package"
    );
    Ok(home)
}
pub fn guard_loader(expected: &str) -> Result<()> {
    ensure!(digest(expected), "missing Core loader binding");
    match core_status()?.as_deref() {
        None
        | Some(
            "not-installed" | "config-files" | "half-installed" | "unpacked" | "half-configured",
        ) => Ok(()),
        Some("installed" | "triggers-awaited" | "triggers-pending") => {
            require_loader(expected).map(|_| ())
        }
        _ => bail!("unknown Core state; preserve original cohort"),
    }
}
pub fn systemd() -> bool {
    Path::new(SYSTEMD).is_dir()
}
pub fn ctl(args: &[&str]) -> Result<String> {
    if systemd() {
        system(args)
    } else {
        Ok(String::new())
    }
}
pub fn properties(unit: &str, fields: &str) -> Result<BTreeMap<String, String>> {
    let output = system(&["show", unit, &format!("--property={fields}")])?;
    Ok(output
        .lines()
        .filter_map(|s| s.split_once('='))
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect())
}
pub fn prop<'a>(fields: &'a BTreeMap<String, String>, name: &str) -> &'a str {
    fields.get(name).map_or("", String::as_str)
}
pub fn reviewed_unit(unit: &BTreeMap<String, String>, vendor: &str) -> Result<()> {
    let path = prop(unit, "FragmentPath");
    ensure!(
        prop(unit, "LoadState") == "loaded"
            && (path == format!("{VENDOR}/{vendor}")
                || path == format!("/lib/systemd/system/{vendor}"))
            && prop(unit, "DropInPaths")
                .split_whitespace()
                .all(|d| d == ADAPTER),
        "expected reviewed systemd unit {vendor}"
    );
    Ok(())
}
pub fn stopped(unit: &str) -> Result<()> {
    if systemd() {
        let f = properties(unit, "MainPID,ActiveState")?;
        ensure!(
            prop(&f, "MainPID") == "0" && matches!(prop(&f, "ActiveState"), "inactive" | "failed"),
            "stop {unit} before continuing"
        );
    }
    Ok(())
}
pub fn as_user(uid: u32, gid: u32, supplementary: Option<u32>) -> Command {
    let mut c = cmd("/usr/bin/setpriv");
    c.args([
        "--no-new-privs",
        &format!("--reuid={uid}"),
        &format!("--regid={gid}"),
    ]);
    if let Some(group) = supplementary {
        c.arg(format!("--groups={group}"));
    } else {
        c.arg("--clear-groups");
    }
    c
}
pub fn pin(path: impl AsRef<Path>, file: &File) -> Result<()> {
    let path = fs::symlink_metadata(path)?;
    let fd = file.metadata()?;
    ensure!(
        path.ino() == fd.ino() && path.dev() == fd.dev(),
        "original file replaced"
    );
    Ok(())
}
