// SPDX-License-Identifier: EPL-2.0
//! Short-lived gateway administration. No network listener, no setuid bit.
//! The service manager or a local administrator selects a single operation.
#[path = "admin/common.rs"]
mod common;
#[path = "admin/gateway.rs"]
mod gateway;
#[cfg(any(target_os = "linux", test))]
#[path = "admin/grant.rs"]
mod grant;
#[path = "admin/help.rs"]
mod help;
#[cfg(target_os = "linux")]
#[path = "admin/host.rs"]
mod host;
#[cfg(target_os = "linux")]
#[path = "admin/native/mod.rs"]
mod native;
#[cfg(target_os = "linux")]
#[path = "admin/nm.rs"]
mod nm;
#[cfg(target_os = "linux")]
#[path = "admin/packages.rs"]
mod packages;
#[path = "admin/pair.rs"]
mod pair;
#[cfg(target_os = "linux")]
#[path = "admin/rights.rs"]
mod rights;
#[path = "admin/tls.rs"]
mod tls;
use anyhow::{Result, bail, ensure};

fn main() -> std::process::ExitCode {
    // All process-wide initialization runs on this single thread before
    // starting any worker or the TLS runtime.
    unsafe {
        libc::umask(0o077);
    }
    let args: Vec<_> = std::env::args().skip(1).collect();
    match dispatch(&args) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("Gateway operation refused: {e}");
            std::process::ExitCode::FAILURE
        }
    }
}

fn dispatch(args: &[String]) -> Result<()> {
    #[cfg(target_os = "linux")]
    if let Some(meta) = native::hook::running()? {
        return native::lifecycle::dispatch(&meta, args);
    }
    let Some((action, rest)) = args.split_first() else {
        bail!("operation required")
    };
    #[cfg(target_os = "linux")]
    if action == "stage-reader" && rest.is_empty() {
        return rights::serve(false);
    }
    ensure!(
        unsafe { libc::geteuid() } == 0,
        "local administrator required"
    );
    if help::show(action, rest)? {
        return Ok(());
    }
    match action.as_str() {
        #[cfg(target_os = "linux")]
        "stage-relay" if rest.is_empty() => return rights::serve(true),
        #[cfg(target_os = "linux")]
        "nm-deactivate" if rest.is_empty() => return nm::deactivate(),
        #[cfg(target_os = "linux")]
        "fence-reader" if rest.len() == 1 => return nm::reader(&rest[0]),
        #[cfg(target_os = "linux")]
        "packages" if rest.is_empty() => return packages::serve(),
        #[cfg(target_os = "linux")]
        "auto-bridge" => return native::bridge::main(rest),
        #[cfg(target_os = "linux")]
        "native" => return native::cli::main(rest),
        #[cfg(target_os = "linux")]
        "legacy" => return native::legacy_cli::main(rest),
        "gateway" => return gateway::main(rest),
        "pair" => return pair::main(rest),
        "version" if rest.is_empty() => println!("{}", env!("CARGO_PKG_VERSION")),
        _ => bail!("unknown administration command"),
    }
    Ok(())
}
