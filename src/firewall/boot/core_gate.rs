//! Root-only startup evidence from the socket-activated Netfilter observer.

use super::{Firewall, Guard, admit, canonical_root_at};
use crate::nm::handover::initialization::{BootImage, require_native_core_boot};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    fs,
    io::{self, Read, Write},
    os::{
        fd::{AsRawFd, RawFd},
        unix::{
            fs::{FileTypeExt, MetadataExt},
            net::UnixStream,
        },
    },
    path::Path,
    time::{Duration, Instant},
};
use uuid::Uuid;

const SOCKET: &str = "/run/kura-management-nm-core-boot.sock";
const SOCKET_UNIT: &str = "kura-management-nm-core-boot.socket";

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Proof {
    state: BootState,
    boot_id: Uuid,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
enum BootState {
    OriginalEpoch,
    Rebound,
    HandbackReleased,
}

fn peer(socket: RawFd) -> Result<libc::ucred> {
    let mut credentials = std::mem::MaybeUninit::<libc::ucred>::uninit();
    let mut length = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    ensure!(
        unsafe {
            libc::getsockopt(
                socket,
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                credentials.as_mut_ptr().cast(),
                &mut length,
            )
        } == 0
            && length as usize == std::mem::size_of::<libc::ucred>(),
        "FORBIDDEN: Core boot observation peer credentials unavailable"
    );
    Ok(unsafe { credentials.assume_init() })
}

pub(super) fn check() -> Result<Value> {
    ensure!(
        unsafe { libc::geteuid() } == 0,
        "FORBIDDEN: Core boot check requires root"
    );
    let activation = crate::process::run_isolated(
        Path::new("/usr/bin/systemctl"),
        &["--no-ask-password", "start", SOCKET_UNIT],
        Duration::from_secs(6),
    )?;
    ensure!(
        activation.status.success(),
        "UNAVAILABLE: Core boot observation socket: {}",
        String::from_utf8_lossy(&activation.stderr).trim()
    );

    let metadata = fs::symlink_metadata(SOCKET)?;
    ensure!(
        metadata.file_type().is_socket()
            && metadata.uid() == 0
            && metadata.gid() == 0
            && metadata.mode() & 0o7777 == 0o600,
        "FORBIDDEN: unexpected Core boot observation socket"
    );
    let stream = UnixStream::connect(SOCKET)?;
    stream.set_read_timeout(Some(Duration::from_secs(20)))?;
    let credentials = peer(stream.as_raw_fd())?;
    ensure!(
        credentials.pid == 1 && credentials.uid == 0 && credentials.gid == 0,
        "FORBIDDEN: Core boot observation socket must belong to local PID 1"
    );
    // Each connection requests one live observation and sends no data or FDs.
    let mut response = Vec::new();
    stream.take(513).read_to_end(&mut response)?;
    ensure!(
        response.len() <= 512 && response.ends_with(b"\n"),
        "CONFLICT: missing or incomplete Core boot observation"
    );
    let proof: Proof =
        serde_json::from_slice(&response).context("CONFLICT: invalid Core boot proof")?;
    Ok(serde_json::to_value(proof)?)
}

pub(crate) fn serve() -> Result<()> {
    ensure!(
        std::env::current_exe()? == Path::new("/usr/bin/yofc-management-agent")
            && unsafe { libc::geteuid() } == 0
            && peer(io::stdin().as_raw_fd())?.uid == 0,
        "FORBIDDEN: installed Core boot observation and root peer required"
    );
    let root = canonical_root_at(Path::new(crate::nm::writer_broker::STATE))?;
    let _guard = Guard::observe_existing_shared_for(root, Duration::from_secs(3))?;
    admit(root)?;
    let firewall = Firewall::with_state(root.into(), root.join("firewall"), None);
    let proof = require_native_core_boot(root, || {
        BootImage::observe(
            || {
                Ok(serde_json::from_str(
                    &firewall.run_nft(&["-j", "-p", "list", "ruleset"], None)?,
                )?)
            },
            Instant::now() + Duration::from_secs(12),
        )
    })?;
    let mut output = io::stdout().lock();
    serde_json::to_writer(&mut output, &proof)?;
    output.write_all(b"\n")?;
    output.flush()?;
    Ok(())
}
