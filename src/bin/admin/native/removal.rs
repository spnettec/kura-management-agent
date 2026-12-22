// SPDX-License-Identifier: EPL-2.0
//! Bind removal, purge and reinstall hooks to one authenticated intent.
//! Dpkg may invoke postrm when the entire installed program is gone.
use super::*;
use transition as tr;
pub fn version(states: &[&str], selection: bool) -> Result<String> {
    let format = if selection {
        "-f=${Status}\n${Version}\n"
    } else {
        "-f=${db:Status-Status}\n${Version}\n"
    };
    let bytes = output(cmd("/usr/bin/dpkg-query").args(["-W", format, AGENT]))?;
    let fields = std::str::from_utf8(&bytes)?.lines().collect::<Vec<_>>();
    ensure!(
        fields.len() == 2 && states.contains(&fields[0]) && tr::valid_version(fields[1]),
        "unexpected dpkg phase or version"
    );
    Ok(fields[1].to_owned())
}
fn previous(name: &str) -> Result<Option<&'static str>> {
    Ok(match name {
        "remove-admitted" => None,
        "removed" => Some("remove-admitted"),
        "purged" | "install-admitted" => Some("removed"),
        "reinstalled" => Some("install-admitted"),
        _ => bail!("unknown retained removal phase"),
    })
}
fn staged(path: &Path, tmp: &Path, data: &[u8], write: bool) -> Result<bool> {
    // Recognize an interrupted publication from a pre-Rust maintainer.
    host::parents(path)?;
    let parent = path.parent().context("missing receipt directory")?;
    check_dir(parent, 0, 0, 0o700)?;
    let mut stream = file(tmp)?;
    let before = stream.metadata()?;
    let linked = exists(path)?;
    ensure!(
        before.is_file()
            && before.uid() == 0
            && before.gid() == 0
            && before.mode() & 0o7777 == 0o600
            && before.len() == data.len() as u64
            && before.nlink() == if linked { 2 } else { 1 }
            && (!linked || stamp(&before) == stamp(&fs::symlink_metadata(path)?)),
        "unsafe staged reinstall receipt"
    );
    let mut raw = Vec::new();
    Read::by_ref(&mut stream)
        .take(data.len() as u64 + 1)
        .read_to_end(&mut raw)?;
    ensure!(
        raw == data && stamp(&before) == stamp(&fs::symlink_metadata(tmp)?),
        "staged reinstall receipt changed"
    );
    if write {
        stream.sync_all()?;
        if !linked {
            fs::hard_link(tmp, path)?;
        }
        remove(tmp)?;
    }
    Ok(linked || write)
}
pub fn phase(t: &Json, name: &str, write: bool) -> Result<bool> {
    let op = id(t)?;
    let path = REMOVALS.file(op, &format!("{name}.json"))?;
    let row = approval::phase_record(t, name)?;
    let predecessor = previous(name)?;
    if name == "reinstalled" {
        let tmp = path.with_file_name(".reinstalled.json.native-new");
        if exists(&tmp)? {
            ensure!(
                retained::ticket()? == *t && phase(t, "install-admitted", false)?,
                "unbound staged reinstall receipt"
            );
            return staged(&path, &tmp, &encode(&row)?, write);
        }
    }
    let saved = optional(&path, 0o600)?;
    if saved.is_none() && !write {
        return Ok(false);
    }
    if let Some(prev) = predecessor {
        ensure!(
            phase(t, prev, false)?,
            "previous removal phase was not admitted"
        );
    }
    if let Some(existing) = saved {
        ensure!(existing == row, "changed removal receipt");
        if write && name == "reinstalled" {
            sync(path.parent().context("missing phase directory")?)?;
        }
    } else {
        save(&path, &row)?;
    }
    Ok(true)
}
fn result(op: &str, phase: &str) -> Json {
    json!({"schemaVersion":1,"requestId":op,"phase":phase,"unitStarted":false})
}
pub fn status(init: &str, op: &str) -> Result<Json> {
    retained::initial(Some(init))?;
    let Some(t) = REMOVALS.maybe(op, "intent.json")? else {
        return Ok(result(op, "NOT_FOUND"));
    };
    ensure!(
        t["schemaVersion"] == 1
            && id(&t)? == op
            && t["initializationId"] == init
            && t["initializationReceiptSha256"] == sha(raw(INIT, 0o600)?),
        "different original installation"
    );
    let mut label = "PREPARED";
    for (name, value) in [
        ("reinstalled", "REINSTALLED"),
        ("install-admitted", "INSTALL_ADMITTED"),
        ("purged", "PURGED"),
        ("removed", "REMOVED"),
        ("remove-admitted", "REMOVE_ADMITTED"),
    ] {
        if phase(&t, name, false)? {
            label = value;
            break;
        }
    }
    let pending = exists(REMOVALS.pending)? && retained::ticket()? == t;
    if label == "REINSTALLED" && pending {
        label = "INSTALL_ADMITTED";
    }
    ensure!(
        label == "REINSTALLED" || pending,
        "lost original removal marker"
    );
    Ok(result(op, label))
}
pub fn prepare(
    init: &str,
    op: &str,
    package: &Path,
    expected: &str,
    enrolled: bool,
    local: bool,
) -> Result<Json> {
    ensure!(!(enrolled && local), "select one removal profile");
    retained::initial(Some(init))?;
    uuid(op)?;
    if exists(REMOVALS.pending)? {
        let t = retained::ticket()?;
        ensure!(
            id(&t)? == op
                && t["packageSha256"] == expected
                && has(&t, "binding") == enrolled
                && has(&t, "localPeer") == local,
            "retain original removal request and package"
        );
        return status(init, op);
    }
    approval::inactive()?;
    if REMOVALS.maybe(op, "reinstalled.json")?.is_some() {
        return status(init, op);
    }
    let _locks = acquire_dpkg()?;
    let desc = approval::check(false)?;
    retained::stopped(true)?;
    let bridge = tr::bridge()?;
    let home = retained::home(field(&bridge, "coreLoaderSha256")?)?;
    let incoming = candidate::read_candidate(package, expected, enrolled)?;
    candidate::check_adapter(&incoming, &bridge, candidate::Adapter::Same)?;
    let version = version(&["installed"], false)?;
    ensure!(
        incoming.pins == tr::pins(&desc)?
            && incoming.version == version
            && incoming.prerm == hook::installed("prerm")?,
        "removal package differs from installed pair"
    );
    candidate::installed_assets(&incoming.assets)?;
    let mut t = json!({"requestId":op,"schemaVersion":1,"initializationId":init,"initializationReceiptSha256":sha(raw(INIT,0o600)?),
        "identity":desc,"bridge":bridge,"packageSha256":expected,"packageVersion":version,"coreHome":home,"assets":incoming.assets});
    if enrolled || local {
        let (proof, inventory) = if enrolled {
            retained::enrolled_proof(&desc, &bridge, &incoming.image, init)?
        } else {
            retained::local_proof(&desc, &bridge)?
        };
        t[if enrolled { "binding" } else { "localPeer" }] = proof;
        t["state"] = inventory;
    } else {
        t["state"] = retained::bare(&desc, &bridge, &desc)?;
    }
    if let Some(mount) = state::overlay(&t["state"])? {
        t["rootOverlay"] = mount;
    }
    archive::verify(package, expected, archive::MAX_DEB)?;
    REMOVALS.create(op)?;
    REMOVALS.write(op, "intent.json", &t)?;
    save(REMOVALS.pending, &t)?;
    status(init, op)
}
pub fn original(init: &str, op: &str) -> Result<Json> {
    retained::initial(Some(init))?;
    let t = retained::ticket()?;
    ensure!(
        op == id(&t)? && t["initializationId"] == init,
        "retain original removal operation"
    );
    retained::verify(
        &t,
        &tr::pins(&t["identity"])?,
        field(&t["bridge"], "coreLoaderSha256")?,
        false,
    )?;
    Ok(t)
}
fn original_digest(t: &Json) -> Result<&str> {
    let proof = &t["assets"][POSTRM];
    ensure!(
        proof[0] == 0o755 && proof[1].as_str().is_some_and(digest),
        "invalid original postrm"
    );
    Ok(proof[1].as_str().context("missing postrm hash")?)
}
fn recovered(t: &Json, pair: &Json) -> Result<Json> {
    let op = id(t)?;
    let Some(row) = REMOVALS.maybe(op, "postrm-recovery.json")? else {
        return Ok(pair.clone());
    };
    let old = original_digest(t)?;
    let bytes = host::asset(
        REMOVALS.file(op, "postrm-recovery.previous")?,
        0o600,
        archive::MAX_HOOK,
    )?;
    assert_digest(&row, "reviewedPackageSha256")?;
    ensure!(
        row["schemaVersion"] == 1
            && id(&row)? == op
            && old == sha(bytes)
            && row["originalPostrmSha256"] == old
            && row["intentSha256"] == hash(t)?
            && row["reviewedPair"] == *pair
            && row["postrmSha256"] == sha(hook::installed("postrm")?),
        "postrm recovery proof differs"
    );
    tr::pins(&t["identity"])
}
pub fn recover(init: &str, op: &str, package: &Path, expected: &str) -> Result<Json> {
    let _held = acquire_dpkg()?;
    let t = original(init, op)?;
    ensure!(
        version(&["deinstall ok half-installed"], true)? == t["packageVersion"]
            && phase(&t, "remove-admitted", false)?
            && !phase(&t, "removed", false)?,
        "only admitted unfinished postrm can recover"
    );
    let incoming = candidate::read_candidate(package, expected, false)?;
    candidate::check_adapter(&incoming, &t["bridge"], candidate::Adapter::Same)?;
    let old = original_digest(&t)?;
    let new_hash = sha(&incoming.postrm);
    ensure!(old != new_hash, "different postrm required");
    archive::verify(package, expected, archive::MAX_DEB)?;
    let row = json!({"schemaVersion":1,"requestId":op,"intentSha256":hash(&t)?,"reviewedPackageSha256":expected,"reviewedPair":incoming.pins,
        "originalPostrmSha256":old,"postrmSha256":new_hash});
    let previous = hook::installed("postrm")?;
    let saved = REMOVALS.maybe(op, "postrm-recovery.json")?;
    if sha(&previous) == old {
        ensure!(saved.is_none_or(|v| v == row), "different postrm recovery");
        immutable(
            REMOVALS.file(op, "postrm-recovery.previous")?,
            previous,
            0o600,
        )?;
        REMOVALS.write(op, "postrm-recovery.json", &row)?;
        replace(POSTRM, incoming.postrm, 0o755)?;
    } else {
        ensure!(
            saved.as_ref() == Some(&row) && sha(previous) == new_hash,
            "unreviewed postrm"
        );
    }
    recovered(&t, &incoming.pins)?;
    Ok(result(op, "POSTRM_READY"))
}
pub fn admit(pair: &Json, loader: &str) -> Result<()> {
    let t = retained::ticket()?;
    retained::verify(&t, pair, loader, true)?;
    ensure!(
        version(&["half-configured"], false)? == t["packageVersion"]
            && !phase(&t, "remove-admitted", false)?,
        "removal already admitted or installed version changed"
    );
    phase(&t, "remove-admitted", true)?;
    Ok(())
}
pub fn finish(pair: &Json, loader: &str, purge: bool) -> Result<()> {
    let t = retained::ticket()?;
    retained::verify(&t, &recovered(&t, pair)?, loader, false)?;
    ensure!(
        version(
            &[if purge {
                "config-files"
            } else {
                "half-installed"
            }],
            false
        )? == t["packageVersion"],
        "installed version changed during removal"
    );
    phase(&t, if purge { "purged" } else { "removed" }, true)?;
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reinstall_requires_removal_but_not_purge() {
        assert_eq!(
            previous("purged").unwrap(),
            previous("install-admitted").unwrap()
        );
        for start in ["purged", "reinstalled"] {
            let mut chain = vec![start];
            while let Some(p) = previous(chain.last().unwrap()).unwrap() {
                chain.push(p);
            }
            assert!(chain.ends_with(&["removed", "remove-admitted"]));
        }
        assert!(previous("admit").is_err());
    }
    #[test]
    fn hook_recovery_checks_original_mode_and_digest() {
        let mut t = json!({"assets":{(POSTRM):[493,"b".repeat(64)]}});
        original_digest(&t).unwrap();
        t["assets"][POSTRM][0] = json!(511);
        assert!(original_digest(&t).is_err());
    }
}
