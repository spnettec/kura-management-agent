// SPDX-License-Identifier: EPL-2.0
//! Reinstallation can replay the original package or an explicitly
//! reviewed successor. Publish a source transition in the latter case.
use super::*;
use removal::{phase, version};
use transition as tr;
pub fn prepare(init: &str, op: &str, package: &Path, expected: &str) -> Result<Json> {
    let _locks = acquire_dpkg()?;
    let t = removal::original(init, op)?;
    ensure!(
        !has(&t, "localPeer"),
        "restore the original local-peer package before upgrading"
    );
    ensure!(
        phase(&t, "removed", false)? && !phase(&t, "install-admitted", false)?,
        "successor review requires completed removal"
    );
    if phase(&t, "purged", false)? {
        let (s, v) = run_status(
            cmd("/usr/bin/dpkg-query").args(["-W", "-f=${Status}", AGENT]),
            &[],
            4096,
            30,
        )?;
        ensure!(
            s.code() == Some(1) && v.is_empty(),
            "original purge is incomplete"
        );
    } else {
        ensure!(
            version(&["deinstall ok config-files"], true)? == t["packageVersion"],
            "original removed package changed"
        );
    }
    let incoming = candidate::read_candidate(package, expected, has(&t, "binding"))?;
    candidate::check_adapter(&incoming, &t["bridge"], candidate::Adapter::Same)?;
    archive::newer(&incoming.version, field(&t, "packageVersion")?)?;
    ensure!(
        !exists(Path::new(SOURCES.dir).join(op))? && tr::pins(&t["identity"])? != incoming.pins,
        "successor requires a new release and unused source id"
    );
    let mut desc = t["identity"].clone();
    for key in tr::PINS {
        desc[key] = incoming.pins[key].clone();
    }
    let mut plan = json!({"schemaVersion":1,"requestId":op,"intentSha256":hash(&t)?,"previousPair":SOURCES.current()?,"identity":desc,
        "packageVersion":incoming.version,"packageSha256":expected,"assets":incoming.assets});
    if let Some(binding) = t.get("binding") {
        let (old, digest) = history::material_original()?;
        let previous = history::current(MATERIAL, &old, &digest)?;
        let mut grant = plan.clone();
        grant["previousIdentity"] = t["identity"].clone();
        grant["initializationId"] = json!(init);
        publication::bind(
            &mut grant,
            &binding["peer"],
            Some(&previous),
            &incoming.material,
        )?;
        for k in ["peerTransition", "materialTransition"] {
            plan[k] = grant[k].clone();
        }
        history::verify_plan(&t, &plan)?;
        {
            let _held = state::locks(&desc)?;
            ensure!(
                business::inspect(&incoming.image, &desc, init)? == binding["business"],
                "candidate cannot authenticate original business state"
            );
        }
        ensure!(
            removal::original(init, op)? == t,
            "removal changed during inspection"
        );
    }
    archive::verify(package, expected, archive::MAX_DEB)?;
    REMOVALS.write(op, "successor.json", &plan)?;
    Ok(json!({"schemaVersion":1,"requestId":op,"phase":"SUCCESSOR_READY","unitStarted":false}))
}
struct Publication<'a> {
    path: &'a str,
    mode: u32,
    old: Option<Vec<u8>>,
    new: Vec<u8>,
}
impl<'a> Publication<'a> {
    fn json(path: &'a str, mode: u32, old: &Json, new: &Json) -> Result<Self> {
        Ok(Self {
            path,
            mode,
            old: (!old.is_null()).then(|| encode(old)).transpose()?,
            new: encode(new)?,
        })
    }
    fn observe(&self, bytes: Option<&[u8]>, pending: &mut bool) -> Result<bool> {
        if bytes == self.old.as_deref() {
            *pending |= bytes != Some(self.new.as_slice());
            Ok(false)
        } else {
            ensure!(
                !*pending && bytes == Some(self.new.as_slice()),
                "unexpected successor publication order"
            );
            Ok(true)
        }
    }
}
fn enrolled(t: &Json, plan: &Json, result: &Json, ptr: &Json) -> Result<()> {
    let op = id(t)?;
    let peer = &plan["peerTransition"];
    let material = &plan["materialTransition"];
    let identity = &plan["identity"];
    enrollment::stopped(&peer["incoming"], true)?;
    let (observed, _) = approval::material_context(
        identity,
        field(material, "authorizationId")?,
        &peer["incoming"],
    )?;
    ensure!(
        observed == material["incoming"],
        "installed successor grant differs"
    );
    let entries = [
        Publication::json(IDENTITY, 0o644, &t["identity"], identity)?,
        Publication::json(PEER, 0o644, &peer["previous"], &peer["incoming"])?,
        Publication {
            path: RELAY,
            mode: 0o600,
            old: Some(tr::private_material(&material["previous"])?),
            new: tr::private_material(&material["incoming"])?,
        },
        Publication::json(
            MATERIAL.public,
            0o644,
            &material["previous"],
            &material["incoming"],
        )?,
        Publication::json(SOURCES.current, 0o600, &plan["previousPair"], ptr)?,
    ];
    let mut updated = vec![];
    let mut pending = false;
    for entry in &entries {
        let current = exists(entry.path)?
            .then(|| raw(entry.path, entry.mode))
            .transpose()?;
        if entry.observe(current.as_deref(), &mut pending)? {
            updated.push(entry.path);
        }
    }
    let folder = Path::new(SOURCES.dir).join(op);
    let added = exists(&folder)?;
    let created = !has(&t["state"], SOURCES.dir) && exists(SOURCES.dir)?;
    if created {
        check_dir(SOURCES.dir, 0, 0, 0o700)?;
        ensure!(
            names(SOURCES.dir)?.is_subset(&set(&[op])),
            "unexpected successor history"
        );
    }
    let saved = SOURCES.maybe(op, "result.json")?;
    if added {
        check_dir(&folder, 0, 0, 0o700)?;
        ensure!(
            names(&folder)?
                == if saved.is_some() {
                    set(&["result.json"])
                } else {
                    BTreeSet::new()
                },
            "unexpected successor records"
        );
    }
    ensure!(
        saved
            .as_ref()
            .map_or_else(|| updated.is_empty(), |v| v == result),
        "successor publication proof changed"
    );
    let current = if updated.contains(&SOURCES.current) {
        identity
    } else {
        &t["identity"]
    };
    let published = if updated.contains(&IDENTITY) {
        identity
    } else {
        &t["identity"]
    };
    let mut binding = t["binding"].clone();
    binding["peer"] = peer[if updated.contains(&PEER) {
        "incoming"
    } else {
        "previous"
    }]
    .clone();
    let inventory = retained::enrolled(
        current,
        &t["bridge"],
        &binding,
        published,
        added.then_some(folder.as_path()),
    )?;
    retained::compare(t, inventory, &updated, added || created)?;
    SOURCES.create(op)?;
    SOURCES.write(op, "result.json", result)?;
    for item in entries {
        replace(item.path, item.new, item.mode)?;
    }
    history::namespace(None, false)?;
    let local = approval::peer(identity, false)?;
    approval::material(identity, local.as_ref())?;
    approval::check_switch(identity, false)?;
    transport::check(identity, false)?;
    Ok(())
}
fn finish_plan(t: &Json, plan: &Json, pair: &Json, loader: &str) -> Result<()> {
    let identity = &plan["identity"];
    ensure!(
        phase(t, "install-admitted", false)? && tr::pins(identity)? == *pair,
        "successor not admitted"
    );
    retained::root(t, loader, true)?;
    ensure!(
        profile::descriptor()? == *identity && tr::bridge()? == t["bridge"],
        "installed successor changed"
    );
    candidate::installed_assets(&plan["assets"])?;
    ensure!(
        version(&["unpacked", "half-configured"], false)? == plan["packageVersion"],
        "installed successor version differs"
    );
    let op = id(t)?;
    let result = history::successor_result(t, plan)?;
    let ptr = history::pointer(op, &result)?;
    if has(t, "binding") {
        return enrolled(t, plan, &result, &ptr);
    }
    let published = public(IDENTITY)?;
    let current = SOURCES.current()?.unwrap_or_default();
    let changed = published == *identity;
    ensure!(
        (published == t["identity"] || changed)
            && (current == plan["previousPair"] || current == ptr)
            && (current != ptr || changed)
            && (!changed || SOURCES.get(op, "result.json")? == result),
        "successor publication outside removal proof"
    );
    let chain = if current == ptr {
        identity
    } else {
        &t["identity"]
    };
    let inventory = retained::bare(chain, &t["bridge"], &published)?;
    retained::compare(t, inventory, if changed { &[IDENTITY] } else { &[] }, false)?;
    SOURCES.create(op)?;
    SOURCES.write(op, "result.json", &result)?;
    replace_json(IDENTITY, identity, 0o644)?;
    replace_json(SOURCES.current, &ptr, 0o600)?;
    history::namespace(None, false)?;
    Ok(())
}
pub fn admit(pair: &Json, loader: &str, incoming: Option<&str>) -> Result<()> {
    let t = retained::ticket()?;
    let plan = history::successor(&t)?;
    let expected = plan.as_ref().unwrap_or(&t);
    ensure!(
        tr::pins(&expected["identity"])? == *pair,
        "incoming package differs from removal plan"
    );
    retained::verify(&t, &tr::pins(&t["identity"])?, loader, false)?;
    let selected = if let Some(v) = incoming {
        v.to_owned()
    } else {
        version(&["half-installed"], false)?
    };
    ensure!(
        selected == expected["packageVersion"],
        "unexpected reinstall version"
    );
    phase(&t, "install-admitted", true)?;
    Ok(())
}
pub fn finish(pair: &Json, loader: &str) -> Result<()> {
    let t = retained::ticket()?;
    if let Some(plan) = history::successor(&t)? {
        finish_plan(&t, &plan, pair, loader)?;
    } else {
        retained::verify(&t, pair, loader, true)?;
        ensure!(
            version(&["unpacked", "half-configured"], false)? == t["packageVersion"],
            "original package version differs"
        );
    }
    phase(&t, "reinstalled", true)?;
    remove(REMOVALS.pending)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn publication_resumes_only_in_declared_order() {
        let one = Publication::json("one", 0o600, &json!(null), &json!(1)).unwrap();
        let two = Publication::json("two", 0o600, &json!(1), &json!(2)).unwrap();
        let mut blocked = false;
        assert!(!one.observe(None, &mut blocked).unwrap());
        assert!(two.observe(Some(&two.new), &mut blocked).is_err());
        let mut blocked = false;
        assert!(one.observe(Some(&one.new), &mut blocked).unwrap());
        assert!(!two.observe(Some(&one.new), &mut blocked).unwrap());
        assert!(one.observe(Some(b"unknown"), &mut false).is_err());
    }
}
