// SPDX-License-Identifier: EPL-2.0
//! Core-first loader updates and companion archives. The approved service,
//! versioned home and original data-directory inode survive the exchange.
use super::*;
use regex::Regex;
use transition as tr;
use zeroize::Zeroizing;
const KEY_FILE: &str = "/var/lib/kura-key-service/journal.key";
const RECEIPTS: &str = "/var/lib/kura-package-configure";
const DOMAIN: &[u8] = b"kura-core-postinst-v1\0";
#[derive(Clone, Copy)]
pub struct Deb<'a> {
    pub path: &'a Path,
    pub digest: &'a str,
}
pub struct Release {
    pub pin: Json,
    pub unit: Vec<u8>,
    pub home: String,
    pub loader: Vec<u8>,
    pub handoff: bool,
}
impl Deb<'_> {
    pub fn inspect(self, pkg: &str) -> Result<Release> {
        ensure!(
            tr::COMPANIONS.contains(&pkg),
            "only companion archives accepted"
        );
        let core = pkg == "kura-core";
        archive::verify(self.path, self.digest, archive::MAX_COMPANION)?;
        let fields = String::from_utf8(output(
            cmd("/usr/bin/dpkg-deb")
                .args(["-W", "--showformat=${Package} ${Version} ${Architecture}"])
                .arg(self.path),
        )?)?;
        let parts = fields.split_whitespace().collect::<Vec<_>>();
        let architecture = if core {
            archive::architecture()?
        } else {
            "all".to_owned()
        };
        ensure!(
            parts.len() == 3 && parts[0] == pkg && parts[2] == architecture,
            "wrong companion identity or architecture"
        );
        let previous = archive::installed(pkg)?;
        archive::newer(parts[1], &previous)?;
        let roles =
            tr::CONTROLS.map(|k| Regex::new(&format!("^/{k}$")).expect("fixed control name"));
        let controls = archive::entries(self.path, true, archive::Policy::Selected(&roles))?;
        let mut hashes = json!({});
        for name in tr::CONTROLS {
            hashes[name] = json!(controls[&format!("/{name}")].sha);
        }
        let pin = json!({"sha256":self.digest,"previousVersion":previous,"version":parts[1],"controls":hashes});
        let patterns = if core {
            vec![
                Regex::new(r"^/opt/eclipse/kura_[A-Za-z0-9.+~_-]+_linux/install/kura\.service$")?,
                Regex::new(r"^/opt/eclipse/kura_[A-Za-z0-9.+~_-]+_linux/bin/gen_config_ini\.sh$")?,
            ]
        } else {
            vec![Regex::new(&format!(
                "^{}$",
                regex::escape(core::NET_TEMPLATE)
            ))?]
        };
        let files = archive::entries(self.path, false, archive::Policy::Selected(&patterns))?;
        archive::verify(self.path, self.digest, archive::MAX_COMPANION)?;
        let select = |idx: usize| {
            files
                .iter()
                .find(|(k, _)| patterns[idx].is_match(k))
                .context("missing companion data")
        };
        let (path, unit) = select(0)?;
        let mut release = Release {
            pin,
            unit: unit.data.clone(),
            home: String::new(),
            loader: vec![],
            handoff: false,
        };
        if core {
            let (loader_path, loader) = select(1)?;
            let home = path.split('/').nth(3).context("missing Core home")?;
            ensure!(
                loader_path.split('/').nth(3) == Some(home),
                "Core loader and service have different installation roots"
            );
            release.home = home.to_owned();
            release.loader = loader.data.clone();
            let marker = b"# YOFC CORE RUNTIME DATA HANDOFF V1\n";
            release.handoff = ["/preinst", "/postinst"].iter().all(|role| {
                controls[*role]
                    .data
                    .windows(marker.len())
                    .any(|x| x == marker)
            });
        }
        Ok(release)
    }
}
pub fn key_pin() -> Result<String> {
    Ok(sha(host::asset(tr::KEY, 0o400, 32)?))
}
fn journal() -> Result<Zeroizing<Vec<u8>>> {
    let key = Zeroizing::new(raw(KEY_FILE, 0o600)?);
    ensure!(key.len() == 32, "missing original Core journal key");
    Ok(key)
}
pub fn verify_installed(name: &str, pin: &Json) -> Result<()> {
    ensure!(
        tr::COMPANIONS.contains(&name) && archive::installed(name)? == pin["version"],
        "configure the reviewed companion package first"
    );
    for role in tr::CONTROLS {
        ensure!(
            sha(host::asset(
                format!("/var/lib/dpkg/info/{name}.{role}"),
                0o755,
                2 * MAX_RECORD
            )?) == pin["controls"][role],
            "installed {name} maintainer differs"
        );
    }
    Ok(())
}
pub fn prepare(ticket: &Json, deb: Deb<'_>) -> Result<Json> {
    let (old, new) = tr::java(ticket, true)?;
    let current = candidate::stopped(field(old, "coreLoaderSha256")?)?;
    let package = deb.inspect("kura-core")?;
    archive::newer(
        field(ticket, "packageVersion")?,
        &archive::installed(AGENT)?,
    )?;
    ensure!(
        package.handoff
            && Path::new(field(&current, "home")?)
                .file_name()
                .is_some_and(|s| s == package.home.as_str())
            && sha(&package.unit) == current["unitSha256"]
            && sha(&package.loader) == new["coreLoaderSha256"],
        "reviewed Core must keep its service and data layout"
    );
    Ok(
        json!({"core":current,"package":package.pin,"keySha256":key_pin()?,"journalKeySha256":sha(journal()?.as_slice())}),
    )
}
pub fn verify(ticket: &Json, after: bool) -> Result<Json> {
    tr::peer(ticket)?;
    let proof = &ticket["installedCoreLoader"];
    let core = &proof["core"];
    let pin = &proof["package"];
    let (old, new) = tr::java(ticket, true)?;
    let key = journal()?;
    ensure!(
        proof["journalKeySha256"] == sha(key.as_slice()) && proof["keySha256"] == key_pin()?,
        "Core maintenance keys changed"
    );
    if !after {
        ensure!(
            candidate::stopped(field(old, "coreLoaderSha256")?)? == *core,
            "stopped Core changed before loader update"
        );
        return Ok(old.clone());
    }
    let current = candidate::stopped(field(new, "coreLoaderSha256")?)?;
    ensure!(
        current["version"] == pin["version"]
            && current["lastStarted"]
                .as_u64()
                .context("missing Core timestamp")?
                <= core["lastStarted"]
                    .as_u64()
                    .context("missing original timestamp")?
            && ["root", "home", "unitSha256"]
                .iter()
                .all(|k| current[*k] == core[*k]),
        "configure the reviewed Core before installing its Agent"
    );
    verify_installed("kura-core", pin)?;
    let (op, manifest) = core::released()?;
    check_dir(RECEIPTS, 0, 0, 0o700)?;
    let dir = Path::new(RECEIPTS).join(&op);
    check_dir(&dir, 0, 0, 0o700)?;
    let read_phase =
        |name: &str| core::signed(&raw(dir.join(format!("{name}.json")), 0o600)?, &key, DOMAIN);
    let ready = read_phase("ready")?;
    let recovery = &ready["recovery"];
    keys(recovery, &["mode", "device", "inode"])?;
    ensure!(
        ready["schema"] == 1
            && ready["phase"] == "ready"
            && ready["maintenanceId"] == op
            && ready["packageVersion"] == pin["version"]
            && ready["postinstSha256"] == pin["controls"]["postinst"]
            && ready["manifestSha256"] == manifest
            && recovery["mode"] == "upgrade",
        "original READY receipt changed"
    );
    let capture = core::signed(
        &raw(dir.join("upgrade-capture.json"), 0o600)?,
        &key,
        b"kura-core-preinst-capture-v1\0",
    )?;
    let root = &core["root"];
    let expected = json!({"schema":2,"maintenanceId":op,"bootId":root["boot"],"stage":{"device":recovery["device"],"inode":recovery["inode"]},
   "root":{"device":root["device"],"inode":root["inode"]},"oldVersion":pin["previousVersion"],"newVersion":pin["version"]});
    ensure!(
        object(&expected)?.iter().all(|(k, v)| capture[k] == *v),
        "original Core capture differs from loader maintenance"
    );
    for phase in ["brokers-resumed", "configured"] {
        let mut expected = ready.clone();
        expected["phase"] = json!(phase);
        ensure!(
            read_phase(phase)? == expected,
            "Core configuration not completed"
        );
    }
    Ok(new.clone())
}
fn directory_change(before: &Json, after: &Json) -> Result<()> {
    let before = before.as_array().context("missing original directory")?;
    let after = after.as_array().context("missing installed directory")?;
    ensure!(
        before.len() == 10
            && after.len() == 10
            && before[4].as_u64().is_some_and(|m| m & 0o170000 == 0o040000)
            && before[..8] == after[..8]
            && before[9].is_null()
            && after[9].is_null(),
        "original runtime data directory identity changed"
    );
    Ok(())
}
pub fn restore_ctime(
    root: &Json,
    pin: &Json,
    path: &str,
    before: &Json,
    state: &mut Json,
) -> Result<()> {
    let after = &state[path];
    directory_change(before, after)?;
    let home = Path::new(path)
        .parent()
        .and_then(Path::file_name)
        .and_then(|v| v.to_str())
        .context("missing Core home")?;
    check_dir(RECEIPTS, 0, 0, 0o700)?;
    let key = journal()?;
    let mut found = 0;
    for op in names(RECEIPTS)? {
        let dir = Path::new(RECEIPTS).join(&op);
        if !fs::symlink_metadata(&dir)?.is_dir() {
            continue;
        }
        let proof = dir.join("runtime-data-handoff.json");
        if !exists(&proof)? {
            continue;
        }
        let bytes = raw(&proof, 0o600)?;
        let record = decode(&bytes)?;
        if record["packageVersion"] != pin["version"]
            || record["postinstSha256"] != pin["controls"]["postinst"]
        {
            continue;
        }
        let record = core::signed(&bytes, &key, DOMAIN)?;
        ensure!(
            record["schema"] == 1
                && record["phase"] == "runtime-data-handoff"
                && record["maintenanceId"] == op,
            "invalid data handoff"
        );
        let recovery = &record["recovery"];
        if recovery["root"] == json!({"device":root["device"],"inode":root["inode"]})
            && recovery["bootId"] == root["boot"]
            && recovery["home"] == home
            && recovery["originalDirectory"]
                == json!({"device":before[0],"inode":before[1],"ctimeNs":before[8]})
            && recovery["installedCtimeNs"] == after[8]
        {
            found += 1;
        }
    }
    ensure!(
        found == 1,
        "missing unique original Core runtime data handoff"
    );
    // Normalize only the authenticated directory timestamp for comparison.
    state[path] = before.clone();
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exchange_never_justifies_inode_or_owner_changes() {
        let a = json!([1, 2, 3, 4, 0o40700, 5, 6, 7, 8, null]);
        let mut b = a.clone();
        b[8] = json!(9);
        assert!(directory_change(&a, &b).is_ok());
        for idx in [0, 1, 2, 3, 4, 5, 6, 7, 9] {
            let mut c = b.clone();
            c[idx] = json!(43);
            assert!(directory_change(&a, &c).is_err());
        }
    }
}
