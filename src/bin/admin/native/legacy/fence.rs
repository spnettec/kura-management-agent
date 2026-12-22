// SPDX-License-Identifier: EPL-2.0
//! NetworkManager maintenance only admits the exact reviewed candidate,
//! previous process and stop proof. Do not start a network writer here.
use super::*;
fn daemon() -> Result<BTreeMap<String, String>> {
    ensure!(host::systemd(), "installed systemd service required");
    let v = host::properties(SERVICE, "FragmentPath,ExecStart,ActiveState,MainPID")?;
    let path = host::prop(&v, "FragmentPath");
    ensure!(
        (path == format!("{VENDOR}/{SERVICE}") || path == format!("/lib/systemd/system/{SERVICE}"))
            && host::prop(&v, "ExecStart")
                .starts_with(&format!("{{ path={DAEMON} ; argv[]={DAEMON} ;")),
        "different installed Agent service"
    );
    Ok(v)
}
pub fn publish(op: &str) -> Result<()> {
    uuid(op)?;
    let vendor = format!("{VENDOR}/{FENCE}");
    let v = public(format!("{SHARE}/root-fence.json"))?;
    keys(
        &v,
        &[
            "schemaVersion",
            "unitPath",
            "coreLoaderSha256",
            "unitSha256",
            "sourceManifestSha256",
            "setupSha256",
            "binarySha256",
            "bridgeSha256",
        ],
    )?;
    ensure!(
        v["schemaVersion"] == 1
            && v["unitPath"] == vendor
            && raw(host::MARKER_V1, 0o644)? == b"kura-management-agent-v1\n",
        "legacy fence profile required"
    );
    host::guard_loader(field(&v, "coreLoaderSha256")?)?;
    for (name, file, mode, max) in [
        ("unitSha256", vendor.as_str(), 0o644, 65536),
        ("sourceManifestSha256", host::SOURCE, 0o644, 2 * MAX_RECORD),
        ("setupSha256", TOOL, 0o755, archive::MAX_HOOK),
        ("binarySha256", DAEMON, 0o755, 64 * MAX_RECORD),
        ("bridgeSha256", host::BRIDGE, 0o644, 8 * MAX_RECORD),
    ] {
        host::versioned_file(file, mode, max, field(&v, name)?)?;
    }
    let instance = FENCE.replace("@.", &format!("@{op}."));
    let unit = host::properties(
        &instance,
        "LoadState,FragmentPath,DropInPaths,ActiveState,User,Group,NoNewPrivileges,ProtectSystem,CapabilityBoundingSet",
    )?;
    host::reviewed_unit(&unit, FENCE)?;
    for (k, expected) in [
        ("DropInPaths", ""),
        ("ActiveState", "activating"),
        ("User", "root"),
        ("Group", host::GROUP),
        ("NoNewPrivileges", "yes"),
        ("ProtectSystem", "strict"),
        ("CapabilityBoundingSet", ""),
    ] {
        ensure!(
            unit.get(k).is_some_and(|s| s == expected),
            "fence unit differs from package"
        );
    }
    let service = daemon()?;
    let pid = host::prop(&service, "MainPID");
    ensure!(
        host::prop(&service, "ActiveState") == "active"
            && !pid.starts_with('0')
            && pid
                .parse::<u32>()
                .is_ok_and(|v| v > 0 && v.to_string() == pid),
        "installed Agent process required"
    );
    run(
        cmd(DAEMON).args(["publish-original-nm-fence", op, pid]),
        &[],
        65536,
        85,
    )?;
    Ok(())
}
pub fn stop_reader(remove: bool) -> Result<()> {
    let vendor = format!("{VENDOR}/{FENCE_SOCKET}");
    if !exists(&vendor)? {
        return Ok(());
    }
    let meta = public(format!("{SHARE}/root-fence-reader.json"))?;
    host::versioned_file(&vendor, 0o644, 65536, field(&meta, "socketSha256")?)?;
    if host::systemd() {
        host::reviewed_unit(
            &host::properties(FENCE_SOCKET, "LoadState,FragmentPath,DropInPaths")?,
            FENCE_SOCKET,
        )?;
    }
    host::ctl(&["stop", FENCE_SOCKET])?;
    if remove {
        host::ctl(&["disable", FENCE_SOCKET])?;
    }
    Ok(())
}
pub fn upgrade(meta: &Json, old: &str, new: &str, before_stop: bool) -> Result<bool> {
    let pair = &meta["pair"];
    let pin = field(pair, "binarySha256")?;
    ensure!(
        digest(pin)
            && transition::valid_version(old)
            && transition::valid_version(new)
            && pair["version"] == new,
        "candidate release differs"
    );
    let path = |suffix: &str| etc(&format!("nm-continuity/{pin}.{suffix}"));
    let observed = exists(path("observed.json"))?;
    let normal = exists(path("json"))?;
    if !observed && !normal {
        return Ok(false);
    }
    ensure!(normal != observed, "ambiguous NM upgrade");
    host::require_loader(field(meta, "coreLoaderSha256")?)?;
    let bytes = raw_bounded(path(if observed { "observed.json" } else { "json" }), 16384)?;
    let hash = sha(&bytes);
    if normal {
        let record = decode(bytes)?;
        ensure!(
            record["schemaVersion"] == 1
                && record["oldVersion"] == old
                && record["newVersion"] == new
                && record["candidateBinarySha256"] == pin,
            "upgrade admission differs"
        );
    }
    let candidate = path("bin");
    host::versioned_file(
        candidate.to_str().context("missing candidate")?,
        0o500,
        64 * MAX_RECORD,
        pin,
    )?;
    host::versioned_file(
        host::BRIDGE,
        0o644,
        8 * MAX_RECORD,
        field(pair, "bridgeSha256")?,
    )?;
    let map = auth::check(true)?;
    auth::offline(&map)?;
    let marker = path(if observed { "observed-stop" } else { "stop" });
    let stop = format!("{hash}\n");
    let stopped = exists(&marker)?;
    ensure!(
        if stopped {
            private(&marker)? == stop.as_bytes()
        } else {
            before_stop
        },
        "original stop intent required"
    );
    let phase = if stopped {
        "before-unpack"
    } else {
        "before-stop"
    };
    if !stopped || observed {
        daemon()?;
    }
    let mut command = cmd("/usr/bin/setpriv");
    command
        .args(["--regid=kura-management", "--clear-groups"])
        .arg(&candidate);
    if observed {
        ensure!(
            ["AGENT_FIREWALL_WRITE", "AGENT_KURA_FIREWALL_WRITE"]
                .iter()
                .all(|n| map.get(*n).is_none_or(|v| v == "0")),
            "close firewall writes before review"
        );
        let v = decode(run(
            command.args(["original-firewall-observed-upgrade", phase, old, new]),
            &[],
            MAX_RECORD,
            70,
        )?)?;
        ensure!(
            v["schemaVersion"] == 1
                && v["phase"] == phase
                && v["dispatchAuthorized"] == false
                && v["admissionSha256"] == hash,
            "firewall observation differs"
        );
        assert_digest(&v, "transactionSha256")?;
        writer::guard(false, Some(field(&v, "transactionSha256")?))?;
    } else {
        writer::guard(true, None)?;
        run(
            command.args(["check-original-nm-upgrade", old, new, phase]),
            &[],
            65536,
            70,
        )?;
    }
    if !stopped {
        create(marker, stop)?;
        system(&["stop", SERVICE])?;
    }
    host::stopped(SERVICE)?;
    Ok(true)
}
