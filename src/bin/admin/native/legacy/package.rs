// SPDX-License-Identifier: EPL-2.0
//! Debian maintainer policy for existing legacy-root installations.
use super::*;
// Both services log to journald. Ubuntu delegates /var/log to the
// syslog group. Do not treat it as a trusted settings parent, create a
// privileged directory there, or recursively erase historical log files.
const MARKER: &[u8] = b"kura-management-agent-v1\n";
fn preflight() -> Result<()> {
    let known = (exists(host::MARKER_V1)? && raw(host::MARKER_V1, 0o644)? == MARKER)
        || (exists(MARK)? && private(MARK)? == MARKER);
    no_paths(&[
        "/etc/systemd/system/kura-management-agent.service",
        host::MARKER_V2,
    ])?;
    for name in [DIR, DATA, DAEMON] {
        if exists(name)? && !known {
            ensure!(
                fs::symlink_metadata(name)?.is_dir() && names(name)?.is_empty(),
                "preserve unpackaged Agent state"
            );
        }
    }
    Ok(())
}
fn ensure_empty(dir: &Path, deep: bool) -> Result<()> {
    if !exists(dir)? {
        return Ok(());
    }
    ensure!(
        fs::symlink_metadata(dir)?.is_dir(),
        "unexpected retained path"
    );
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        ensure!(
            deep && entry.file_type()?.is_dir(),
            "archive retained authorization or recovery records first"
        );
        ensure_empty(&entry.path(), true)?;
    }
    Ok(())
}
fn purge() -> Result<()> {
    writer::stopped()?;
    no_paths(&[ENROLLMENT])?;
    ensure!(
        !writer::nonempty("nm-ownership")?
            && !writer::nonempty("nm-template")?
            && !exists(data("enrollment"))?,
        "retained enrollment or network evidence"
    );
    for name in [
        "local-authorizations",
        "ordinary-boot/receipts",
        "firewall/boot-restore",
    ] {
        ensure_empty(&data(name), false)?;
    }
    for name in ["system-control", "recovery"] {
        ensure_empty(&data(name), true)?;
    }
    for (name, k) in [("network", "yaml"), ("firewall", "text")] {
        let path = data(&format!("{name}/confirmed.json"));
        if exists(&path)? {
            let value = decode(read(path, MAX_RECORD)?)?;
            ensure!(
                value[k].is_null() || value[k] == "",
                "hand over confirmed network and firewall state first"
            );
        }
    }
    let dropins = auth::dropins()?;
    let dirs = [DIR, DATA];
    for dir in dirs {
        host::parents(dir)?;
        if exists(dir)? {
            evidence::protected_dir(Path::new(dir))?;
        }
    }
    for file in dropins.values() {
        remove(file)?;
    }
    for dir in dirs {
        if exists(dir)? {
            fs::remove_dir_all(dir)?;
        }
    }
    host::ctl(&["daemon-reload"])?;
    Ok(())
}
fn reader(remove: bool) -> Result<()> {
    if !exists(Path::new(VENDOR).join(profile::READ_SOCKET))? {
        return Ok(());
    }
    host::ctl(&["stop", profile::READ_SOCKET])?;
    let reply = host::ctl(&[
        "list-units",
        "--all",
        "--no-legend",
        "--plain",
        "--no-pager",
        "kura-management-enrollment-reader@*.service",
    ])?;
    let mut units = vec!["stop"];
    for unit in reply.lines().filter_map(|s| s.split_whitespace().next()) {
        ensure!(
            unit.starts_with("kura-management-enrollment-reader@")
                && unit.ends_with(".service")
                && unit.len() <= 256,
            "unexpected reader instance"
        );
        units.push(unit);
    }
    if units.len() > 1 {
        host::ctl(&units)?;
    }
    if remove {
        host::ctl(&["disable", profile::READ_SOCKET])?;
    }
    Ok(())
}
fn configure() -> Result<()> {
    preflight()?;
    profile::ensure_group(host::GROUP)?;
    for dir in [DIR, DATA] {
        host::parents(dir)?;
        if exists(dir)? {
            evidence::protected_dir(Path::new(dir))?;
        } else {
            mkdir(dir)?;
        }
    }
    if !exists(MARK)? {
        create(MARK, MARKER)?;
    }
    let fresh = auth::init()?;
    host::ctl(&["daemon-reload"])?;
    writer::firewall()?;
    if fresh {
        host::ctl(&["enable", "--now", SERVICE])?;
        println!("Local Agent provisioned without identity. Remote management is disabled.");
    } else {
        println!(
            "Retained gateway settings and remote decision. Activate explicitly after maintenance."
        );
    }
    Ok(())
}
pub fn dispatch(meta: &Json, args: &[String]) -> Result<()> {
    let script = field(meta, "script")?;
    let action = args.first().context("missing dpkg action")?.as_str();
    let loader = field(meta, "coreLoaderSha256")?;
    match (script, action) {
        ("preinst", "install" | "upgrade") => {
            preflight()?;
            host::guard_loader(loader)?;
            if action != "upgrade"
                || args.len() != 3
                || !fence::upgrade(meta, &args[1], &args[2], false)?
            {
                writer::stopped()?;
            }
        }
        ("prerm", "failed-upgrade") => {
            preflight()?;
            ensure!(
                args.len() == 3 && fence::upgrade(meta, &args[1], &args[2], true)?,
                "original NetworkManager admission required"
            );
        }
        ("postinst", "configure") => configure()?,
        ("prerm", "remove" | "upgrade" | "deconfigure") => {
            writer::stopped()?;
            fence::stop_reader(action == "remove")?;
            reader(action == "remove")?;
            host::ctl(&["stop", SERVICE])?;
            if action == "remove" {
                if writer::firewall()? {
                    host::ctl(&["disable", FIREWALL])?;
                }
                host::ctl(&["disable", SERVICE])?;
            }
        }
        ("postrm", "remove" | "purge") => {
            if action == "purge" {
                purge()?;
            }
            host::ctl(&["daemon-reload"])?;
        }
        _ => {}
    }
    Ok(())
}
