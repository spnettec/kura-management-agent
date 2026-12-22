// SPDX-License-Identifier: EPL-2.0
//! Admit only a complete native package. Keep historical script handling in
//! hook::previous: old payloads are upgrade inputs, never candidate programs.
use super::*;
use archive::{Entries, MAX_HOOK, Policy};
use transition as tr;
const WRAPPERS: [(&str, &str); 3] = [
    ("/usr/sbin/kura-agent-setup", "native"),
    ("/usr/sbin/kura-agent-pair", "pair"),
    ("/usr/bin/yofcgw", "gateway"),
];
const OBSERVER: &str = "/usr/lib/yofc-agent-bridge/yofc-agent-bridge";
const OBSERVER_UNIT: &str = "/usr/lib/systemd/system/yofc-agent-bridge-observer.service";
const DOC: &str = "/usr/share/doc/kura-management-agent";
const EXAMPLES: [&str; 5] = [
    "agent.env.example",
    "system-control.json.example",
    "recovery.conf.example",
    "core-snapshot-validator.json.example",
    "network.conf.example",
];
const UNITS: [&str; 7] = [
    host::OLD_UNIT,
    "kura-management-package-updater.socket",
    "kura-management-package-updater@.service",
    "yofc-jvm-observer@.service",
    "yofc-agent-bridge.path",
    "yofc-agent-bridge.service",
    "yofc-agent-bridge.timer",
];

pub struct Candidate {
    pub pins: Json,
    pub version: String,
    pub bridge: Json,
    pub bridge_meta: Json,
    pub material: Json,
    pub assets: Json,
    pub prerm: Vec<u8>,
    pub postrm: Vec<u8>,
    pub image: Vec<u8>,
}
fn inventory(inspect: bool) -> BTreeMap<String, usize> {
    let mut files = profile::file_set(true, true)
        .into_iter()
        .map(|path| (path, 0))
        .collect::<BTreeMap<_, _>>();
    for p in [host::SOURCE, host::PROFILE, host::MARKER_V2, JAVA, READER] {
        files.insert(p.to_owned(), 2 * MAX_RECORD);
    }
    files.insert(
        DAEMON.into(),
        if inspect {
            archive::MAX_DEB as usize
        } else {
            0
        },
    );
    files.insert(host::BRIDGE.into(), 0);
    for (p, _) in WRAPPERS {
        files.insert(p.into(), 4096);
    }
    files.insert(format!("{SHARE}/kura-nm-startup.conf"), 0);
    files.insert(OBSERVER.into(), 0);
    files.insert(OBSERVER_UNIT.into(), 0);
    for doc in EXAMPLES {
        files.insert(format!("{DOC}/{doc}"), 0);
    }
    for name in UNITS {
        files.insert(format!("{VENDOR}/{name}"), 0);
    }
    files
}
fn validate_layout(files: &Entries, expected: &mut BTreeMap<String, usize>) -> Result<()> {
    if !files.contains_key(OBSERVER) {
        expected.remove(OBSERVER);
        expected.remove(OBSERVER_UNIT);
    }
    ensure!(
        files.keys().eq(expected.keys()),
        "incomplete native program, metadata or unit payload"
    );
    for (path, entry) in files {
        let executable = [DAEMON, OBSERVER, TOOL].contains(&path.as_str())
            || WRAPPERS.iter().any(|(p, _)| *p == path);
        ensure!(
            entry.mode == if executable { 0o755 } else { 0o644 },
            "wrong package mode for {path}"
        );
    }
    for (path, action) in WRAPPERS {
        ensure!(
            files[path].data == format!("#!/bin/sh\nexec {TOOL} {action} \"$@\"\n").as_bytes(),
            "unexpected entry point {path}"
        );
    }
    ensure!(
        files[host::MARKER_V2].data == b"kura-management-agent-v2\n",
        "missing native marker"
    );
    Ok(())
}
fn metadata(files: &Entries) -> Result<()> {
    let source = decode(&files[host::SOURCE].data)?;
    ensure!(
        source["siblingSourceRequired"] == false,
        "incomplete native source"
    );
    let records = profile::source_records(&source)?;
    for (path, native) in [(host::PROFILE, true), (READER, false)] {
        profile::paired_files(
            &decode(&files[path].data)?,
            &source,
            native,
            false,
            |path| {
                Ok(files
                    .get(path)
                    .context("incomplete native metadata")?
                    .sha
                    .clone())
            },
        )?;
    }
    for (path, entry) in files {
        if path.starts_with(VENDOR)
            || path.starts_with(DOC)
            || path == &format!("{SHARE}/kura-nm-startup.conf")
        {
            let name = path.rsplit('/').next().context("missing payload source")?;
            ensure!(
                records.get(&format!("packaging/{name}")) == Some(&entry.sha),
                "unpaired packaged source {name}"
            );
        }
    }
    Ok(())
}
pub fn read_candidate(path: &Path, expected: &str, inspect: bool) -> Result<Candidate> {
    archive::verify(path, expected, archive::MAX_DEB)?;
    let mut payload = inventory(inspect);
    let mut files = archive::entries(path, false, Policy::Exact(&payload))?;
    validate_layout(&files, &mut payload)?;
    metadata(&files)?;
    let mut allowed = BTreeMap::from([("/control".to_string(), MAX_RECORD)]);
    for role in tr::CONTROLS {
        allowed.insert(format!("/{role}"), MAX_HOOK);
    }
    let mut control = archive::entries(path, true, Policy::Exact(&allowed))?;
    ensure!(
        control.keys().eq(allowed.keys()),
        "incomplete maintainer control set"
    );
    let fields = archive::control(&control["/control"].data)?;
    let version = fields
        .get("version")
        .context("missing Agent version")?
        .to_owned();
    ensure!(
        fields.get("package").is_some_and(|s| s == AGENT)
            && fields.get("architecture") == Some(&archive::architecture()?)
            && tr::valid_version(&version),
        "package or architecture changed"
    );
    let pins = json!({"binarySha256":files[DAEMON].sha,"unitSha256":files[VENDOR_UNIT].sha,"sourceManifestSha256":files[host::SOURCE].sha});
    let bridge = tr::bridge_data(&files[JAVA].data, &files[host::BRIDGE].sha)?;
    let bridge_meta = decode(&files[JAVA].data)?;
    let material =
        json!({"publisherPairSha256":files[READER].sha,"relayPairSha256":files[host::PROFILE].sha});
    let mut assets = json!({});
    for (name, row) in &files {
        assets[name] = json!([row.mode, row.sha]);
    }
    for role in tr::CONTROLS {
        let row = &control[&format!("/{role}")];
        ensure!(row.mode == 0o755, "wrong maintainer mode");
        hook::verify(
            &row.data,
            role,
            &pins,
            field(&bridge, "coreLoaderSha256")?,
            &files[TOOL].sha,
            &version,
        )?;
        assets[format!("/var/lib/dpkg/info/{AGENT}.{role}")] = json!([row.mode, row.sha]);
    }
    let image = files.remove(DAEMON).context("missing Agent")?.data;
    ensure!(
        !inspect || image.starts_with(b"\x7fELF"),
        "unreviewed retained inspector"
    );
    archive::verify(path, expected, archive::MAX_DEB)?;
    Ok(Candidate {
        pins,
        version,
        bridge,
        bridge_meta,
        material,
        assets,
        prerm: control.remove("/prerm").context("missing prerm")?.data,
        postrm: control.remove("/postrm").context("missing postrm")?.data,
        image,
    })
}
pub fn installed_assets(assets: &Json) -> Result<()> {
    for (name, row) in object(assets)? {
        if name.starts_with(&format!("{DOC}/")) && !exists(name)? {
            continue;
        }
        let mode = u32::try_from(row[0].as_u64().context("missing package file mode")?)?;
        let limit = if name == DAEMON {
            archive::MAX_DEB as usize
        } else {
            MAX_HOOK
        };
        ensure!(
            sha(host::asset(name, mode, limit)?) == row[1],
            "installed code or maintainer differs: {name}"
        );
    }
    Ok(())
}
pub fn absent() -> Result<()> {
    let parent = Path::new("/opt/eclipse");
    if exists(parent)? {
        ensure!(
            fs::symlink_metadata(parent)?.is_dir()
                && !names(parent)?.iter().any(|s| s.starts_with("kura")),
            "retained Core installation"
        );
    }
    no_paths(&["/var/lib/kura-key-service", "/var/lib/kura-key-recovery"])?;
    if exists("/etc/kura")? {
        check_dir("/etc/kura", 0, 0, 0o755)?;
        ensure!(
            names("/etc/kura")?.is_empty(),
            "preserve Core configuration"
        );
    }
    host::asset("/var/lib/dpkg/status", 0o644, 16 * MAX_RECORD)?;
    ensure!(
        host::core_status()?.is_none(),
        "retained Core package state"
    );
    if host::systemd() {
        for unit in [
            CORE,
            "kura-key-service.socket",
            "kura-key-service.service",
            "kura-key-recovery.service",
        ] {
            let (status, out) = run_status(
                cmd("/usr/bin/systemctl").args(["show", unit, "--property=LoadState"]),
                &[],
                4096,
                10,
            )?;
            ensure!(
                matches!(status.code(), Some(0 | 1))
                    && std::str::from_utf8(&out)?.trim() == "LoadState=not-found",
                "installed Core unit {unit}"
            );
        }
    }
    Ok(())
}
pub fn stopped(loader: &str) -> Result<Json> {
    let version = archive::installed("kura-core")?;
    let home = host::require_loader(loader)?;
    let f = host::properties(
        CORE,
        "ActiveState,MainPID,Job,FragmentPath,ExecMainStartTimestampMonotonic",
    )?;
    ensure!(
        host::prop(&f, "ActiveState") == "inactive"
            && host::prop(&f, "MainPID") == "0"
            && f.get("Job").is_some_and(|s| s.is_empty())
            && matches!(
                host::prop(&f, "FragmentPath"),
                core::UNIT_PATH | "/lib/systemd/system/kura.service"
            ),
        "stop packaged Kura Main before maintenance"
    );
    let last = host::prop(&f, "ExecMainStartTimestampMonotonic").parse::<u64>()?;
    Ok(
        json!({"root":tr::root()?,"version":version,"home":home,"unitSha256":sha(raw(core::UNIT_PATH,0o644)?),"lastStarted":last}),
    )
}
pub fn verify_java(ticket: &Json) -> Result<Json> {
    let (old, new) = tr::java(ticket, false)?;
    ensure!(
        stopped(field(old, "coreLoaderSha256")?)? == ticket["javaBridgeTransition"]["core"],
        "original stopped Core changed during bridge maintenance"
    );
    Ok(new.clone())
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Adapter {
    Same,
    Java,
    Loader,
    InstalledLoader,
}
pub fn check_adapter(candidate: &Candidate, old: &Json, kind: Adapter) -> Result<()> {
    if kind == Adapter::Same {
        ensure!(
            *old == candidate.bridge,
            "Java/Core change requires joint maintenance"
        );
        return Ok(());
    }
    let old_meta = public(JAVA)?;
    let new = &candidate.bridge_meta;
    ensure!(
        old_meta != *new && *old != candidate.bridge,
        "expected a different adapter"
    );
    if kind == Adapter::Java {
        tr::only_changes(&old_meta, new, &["sha256", "version"])?;
        ensure!(
            old_meta["sha256"] != new["sha256"]
                && regex::Regex::new(r"^[0-9]+\.[0-9]+\.[0-9]+(?:\.[A-Za-z0-9_-]+)?$")?
                    .is_match(field(new, "version")?),
            "unexpected Java adapter"
        );
    } else {
        tr::only_changes(&old_meta, new, &["coreLoaderSha256"])?;
        if kind == Adapter::Loader {
            absent()?;
        }
    }
    Ok(())
}
pub fn inspector(ticket: &Json) -> Result<Vec<u8>> {
    let business = &ticket["retainedBusiness"];
    business::bundle(business, ticket)?;
    let candidate = read_candidate(
        Path::new(field(business, "packagePath")?),
        field(ticket, "packageSha256")?,
        true,
    )?;
    let expected = if has(ticket, "installedCoreLoader") {
        tr::java(ticket, true)?.1
    } else {
        &ticket["bridge"]
    };
    ensure!(
        candidate.bridge == *expected
            && candidate.pins == tr::pins(&ticket["identity"])?
            && candidate.version == ticket["packageVersion"],
        "changed retained inspector"
    );
    Ok(candidate.image)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn allowlist_has_no_interpreted_programs() {
        let files = inventory(true);
        assert!(files.contains_key(TOOL));
        assert!(files.contains_key(DAEMON));
        assert!(!files.keys().any(|s| s.ends_with(".py")));
        assert_eq!(files[DAEMON], archive::MAX_DEB as usize);
    }
    #[test]
    fn wrapper_must_only_dispatch_the_fixed_command() {
        let mut expected = inventory(false);
        let mut files = expected
            .keys()
            .map(|n| {
                (
                    n.clone(),
                    archive::Entry {
                        mode: if n == TOOL || n == DAEMON || n == OBSERVER {
                            0o755
                        } else {
                            0o644
                        },
                        data: vec![],
                        sha: sha([]),
                    },
                )
            })
            .collect::<Entries>();
        for (path, action) in WRAPPERS {
            files.insert(
                path.into(),
                archive::Entry {
                    mode: 0o755,
                    sha: sha([]),
                    data: format!("#!/bin/sh\nexec {TOOL} {action} \"$@\"\n").into_bytes(),
                },
            );
        }
        files.get_mut(host::MARKER_V2).unwrap().data = b"kura-management-agent-v2\n".to_vec();
        validate_layout(&files, &mut expected).unwrap();
        files.get_mut(WRAPPERS[0].0).unwrap().data.push(b'x');
        assert!(validate_layout(&files, &mut expected).is_err());
    }
}
