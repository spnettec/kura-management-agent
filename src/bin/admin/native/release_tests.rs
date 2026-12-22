// SPDX-License-Identifier: EPL-2.0
//! Check the five *built* packages without installing anything or executing
//! maintainer programs. The test only needs read access to reviewed artifacts.
use super::*;

const BRIDGE_TOOL: &str = "/usr/lib/yofc-agent-bridge/yofc-agent-admin";
const OBSERVER: &str = "/usr/lib/yofc-agent-bridge/yofc-agent-bridge";
const LOGS: &str = "/usr/lib/yofc-agent-logs/yofc-agent-logs";

fn verify_scripts(path: &str, data: &[u8]) -> Result<()> {
    let source = std::str::from_utf8(data)?;
    let lower = source.to_ascii_lowercase();
    ensure!(
        !lower.contains("python") && !lower.contains(".py"),
        "interpreter in {path}"
    );
    Ok(())
}

fn inspect_tar(
    deb: &Path,
    role: &str,
    controls: bool,
    binaries: &BTreeMap<&str, String>,
    version: &str,
) -> Result<()> {
    let mode = if controls {
        "--ctrl-tarfile"
    } else {
        "--fsys-tarfile"
    };
    let stream = cmd("/usr/bin/dpkg-deb").arg(mode).arg(deb).output()?;
    ensure!(stream.status.success(), "dpkg-deb failed");
    let mut tar = tar::Archive::new(stream.stdout.as_slice());
    let mut found = BTreeSet::new();
    let main = matches!(role, VERSION | hook::LEGACY_VERSION);
    for entry in tar.entries()? {
        let mut member = entry?;
        let path = member.path()?.to_string_lossy().to_string();
        let name = path.strip_prefix("./").context("unexpected path")?;
        let header = member.header();
        let mode = header.mode()?;
        ensure!(
            header.uid()? == 0 && header.gid()? == 0 && mode & 0o7022 == 0,
            "ownership or mode of {path}"
        );
        if header.entry_type().is_dir() {
            ensure!(!name.contains("__pycache__"));
            continue;
        }
        let full = format!("/{name}");
        ensure!(
            header.entry_type().is_file() && found.insert(full.clone()),
            "unexpected member {path}"
        );
        ensure!(
            ![".py", ".pyc", ".pyo", ".pyz"]
                .iter()
                .any(|s| name.ends_with(s)),
            "interpreter file {path}"
        );
        let mut data = Vec::new();
        member.read_to_end(&mut data)?;
        if controls {
            if name == "control" {
                verify_scripts(name, &data)?;
                ensure!(
                    std::str::from_utf8(&data)?
                        .lines()
                        .any(|s| s == format!("Version: {version}"))
                );
            } else if transition::CONTROLS.contains(&name) {
                ensure!(mode == 0o755);
                if main {
                    let meta = hook::parse(&data, name)?;
                    ensure!(meta["adminSha256"] == binaries[TOOL] && meta["profile"] == role);
                    ensure!(
                        meta["version"] == version
                            && meta["pair"]["binarySha256"] == binaries[DAEMON]
                    );
                } else {
                    ensure!(data.starts_with(b"#!/bin/sh\n"));
                    verify_scripts(name, &data)?;
                }
            } else {
                bail!("unexpected control member {path}");
            }
        } else if let Some(expected) = binaries.get(full.as_str()) {
            ensure!(
                data.starts_with(b"\x7fELF") && mode == 0o755 && sha(&data) == *expected,
                "unverified ELF {path}"
            );
        } else if mode & 0o111 != 0 {
            let action = match name {
                "usr/sbin/kura-agent-setup" if role == VERSION => "native",
                "usr/sbin/kura-agent-setup" if role == hook::LEGACY_VERSION => "legacy",
                "usr/sbin/kura-agent-pair" if role == VERSION => "pair",
                "usr/bin/yofcgw" if role == VERSION => "gateway",
                _ => bail!("unexpected executable {path}"),
            };
            ensure!(data == format!("#!/bin/sh\nexec {TOOL} {action} \"$@\"\n").as_bytes());
        } else if name.starts_with("usr/lib/systemd/") {
            verify_scripts(name, &data)?;
            for line in std::str::from_utf8(&data)?
                .lines()
                .filter(|l| l.starts_with("Exec"))
            {
                if line.contains("yofc-agent-admin") {
                    let expected = if role == "bridge" { BRIDGE_TOOL } else { TOOL };
                    ensure!(line.contains(expected), "unresolved admin in {line}");
                }
            }
        }
    }
    let required = if controls {
        let mut v = vec!["/control", "/postinst", "/prerm", "/postrm"];
        if main || role == "bridge" {
            v.push("/preinst");
        }
        v
    } else {
        match role {
            VERSION => vec![
                DAEMON,
                TOOL,
                OBSERVER,
                "/usr/bin/yofcgw",
                "/usr/sbin/kura-agent-setup",
                "/usr/sbin/kura-agent-pair",
            ],
            hook::LEGACY_VERSION => vec![DAEMON, TOOL, "/usr/sbin/kura-agent-setup"],
            "bridge" => vec![BRIDGE_TOOL, OBSERVER],
            "logs" => vec![LOGS],
            "nm" => vec!["/usr/lib/systemd/system/kura-management-nm-observer@.service"],
            _ => unreachable!(),
        }
    };
    for name in required {
        ensure!(found.contains(name), "missing {name}");
    }
    Ok(())
}

#[test]
#[ignore = "set YOFC_AGENT_TEST_RELEASE to the reviewed five-package output directory"]
fn built_debs_have_only_reviewed_executables() -> Result<()> {
    let root = PathBuf::from(std::env::var("YOFC_AGENT_TEST_RELEASE")?).canonicalize()?;
    let mut binaries = BTreeMap::new();
    for path in [DAEMON, TOOL, BRIDGE_TOOL, OBSERVER, LOGS] {
        let name = Path::new(path).file_name().unwrap();
        binaries.insert(path, sha(fs::read(root.join("bin").join(name))?));
    }
    let mut version = None;
    for role in [VERSION, hook::LEGACY_VERSION, "bridge", "logs", "nm"] {
        let dir = root.join(role);
        let receipt = decode(&fs::read(dir.join("package.json"))?)?;
        let name = Path::new(field(&receipt, "package")?)
            .file_name()
            .context("missing deb name")?;
        let deb = dir.join(name);
        ensure!(
            sha(fs::read(&deb)?) == receipt["sha256"],
            "changed {role} package"
        );
        let control = cmd("/usr/bin/dpkg-deb")
            .arg("-f")
            .arg(&deb)
            .arg("Version")
            .output()?;
        ensure!(control.status.success());
        let this = std::str::from_utf8(&control.stdout)?.trim();
        ensure!(
            version.get_or_insert_with(|| this.to_owned()) == this
                && transition::valid_version(this)
        );
        for controls in [true, false] {
            inspect_tar(&deb, role, controls, &binaries, this)
                .with_context(|| format!("check {role}, controls={controls}"))?;
        }
    }
    Ok(())
}
