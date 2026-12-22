// SPDX-License-Identifier: EPL-2.0
//! The four Debian maintainers are self-contained copies of the controller,
//! including the release pins. Never run code from the replacement package
//! during old-prerm, or from the removed installation during postrm.
use super::*;
fn retained() -> Result<bool> {
    for path in PROFILES {
        if exists(path)? {
            return Ok(true);
        }
    }
    Ok(false)
}
fn admission(pair: Option<&Json>, target: Option<&str>) -> Result<bool> {
    host::stopped(host::OLD_UNIT)?;
    host::stopped(UNIT)?;
    if retained()? {
        if let Some(pair) = pair
            && exists(PENDING)?
        {
            source::admit(pair, target)?;
            return Ok(true);
        }
        bail!("retained native profile requires original upgrade or removal maintenance")
    }
    no_paths(&[host::LEGACY, host::OLD_STATE])?;
    Ok(false)
}
fn native(meta: &Json, args: &[String]) -> Result<()> {
    let script = field(meta, "script")?;
    let action = args.first().context("missing dpkg action")?.as_str();
    let pair = &meta["pair"];
    let loader = field(meta, "coreLoaderSha256")?;
    if exists(REMOVALS.pending)? {
        match (script, action) {
            ("prerm", "remove") => return removal::admit(pair, loader),
            ("postrm", "remove" | "purge") => {
                host::ctl(&["daemon-reload"])?;
                return removal::finish(pair, loader, action == "purge");
            }
            ("preinst", "install") => {
                return successor::admit(pair, loader, args.get(2).map(String::as_str));
            }
            ("postinst", "configure") => {
                host::ctl(&["daemon-reload"])?;
                successor::finish(pair, loader)?;
                println!(
                    "Reinstalled the approved Agent release. Retained data and inactive units preserved."
                );
                return Ok(());
            }
            _ => {}
        }
    }
    match (script, action) {
        ("preinst", "install" | "upgrade") => {
            admission(Some(pair), None)?;
            host::guard_loader(loader)?;
        }
        ("postinst", "configure") => {
            profile::add_accounts()?;
            profile::profile_pair()?;
            host::ctl(&["daemon-reload"])?;
            if exists(PENDING)? {
                source::finish(pair)?;
                println!(
                    "Original source pair published. Identity and data retained. Units remain stopped."
                );
            } else {
                println!(
                    "Native payload configured. Initialize with the original request ID. Remote management remains disabled until registration."
                );
            }
        }
        ("prerm", "remove" | "upgrade" | "deconfigure") => {
            let upgrade = action == "upgrade";
            let target = args.get(1).map(String::as_str).filter(|_| upgrade);
            ensure!(
                !upgrade || target.is_some() || !exists(PENDING)?,
                "missing incoming package version"
            );
            if !admission(upgrade.then_some(pair), target)? {
                host::ctl(&["stop", profile::RELAY_SOCKET, profile::READ_SOCKET, UNIT])?;
                if action == "remove" {
                    host::ctl(&["disable", profile::RELAY_SOCKET, profile::READ_SOCKET, UNIT])?;
                }
            }
        }
        ("postrm", "remove" | "purge") => {
            ensure!(
                action != "purge" || !retained()?,
                "retained profile requires verified purge"
            );
            host::ctl(&["daemon-reload"])?;
        }
        _ => {}
    }
    Ok(())
}
pub fn dispatch(meta: &Json, args: &[String]) -> Result<()> {
    match field(meta, "profile")? {
        VERSION => native(meta, args),
        hook::LEGACY_VERSION => legacy::package::dispatch(meta, args),
        _ => bail!("unsupported Agent package profile"),
    }
}
