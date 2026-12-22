// SPDX-License-Identifier: EPL-2.0
//! Cold-read the original state even after dpkg has removed the program.
//! Verification accepts no replacement material or inferred permissions.
use super::*;
use assets::{Capture, Scope};
pub fn initial(expected: Option<&str>) -> Result<Json> {
    check_dir(ADMIN, 0, 0, 0o700)?;
    let initial = profile::initialization(expected)?;
    state::check_initial(&initial, &initial["identity"])?;
    Ok(initial)
}
pub fn ticket() -> Result<Json> {
    let initial = initial(None)?;
    let ticket = load(REMOVALS.pending)?;
    ensure!(
        ticket["schemaVersion"] == 1
            && ticket["initializationId"] == initial["operationId"]
            && ticket["initializationReceiptSha256"] == sha(raw(INIT, 0o600)?)
            && REMOVALS.get(id(&ticket)?, "intent.json")? == ticket,
        "original removal identity or intent changed"
    );
    Ok(ticket)
}
pub fn stopped(present: bool) -> Result<()> {
    assets::stopped()?;
    host::stopped(CORE)?;
    for unit in [UNIT, profile::RELAY_SOCKET, profile::READ_SOCKET] {
        let f = host::properties(unit, "ActiveState,UnitFileState,DropInPaths")?;
        let state = f
            .get("UnitFileState")
            .context("missing service selection")?;
        ensure!(
            host::prop(&f, "ActiveState") == "inactive"
                && host::prop(&f, "DropInPaths")
                    .split_whitespace()
                    .all(|p| p == host::ADAPTER)
                && (state == "disabled" || (!present && state.is_empty())),
            "stop and disable the Agent and both sockets first"
        );
    }
    Ok(())
}
fn base(identity: &Json, bridge: &Json, published: &Json, peer: Option<&Json>) -> Result<Json> {
    let original = initial(None)?;
    let account = profile::account()?;
    ensure!(
        identity["uid"] == account.uid
            && identity["gid"] == account.gid
            && identity["readerGid"] == account.reader,
        "retained account changed"
    );
    profile::validate_dirs(identity)?;
    ensure!(
        public(IDENTITY)? == *published,
        "original public identity changed"
    );
    history::verify_chain(&original, identity, Some(bridge))?;
    if let Some(peer) = peer {
        let observed = core::inspect(identity, bridge, false)?;
        let approved = assets::without(
            peer,
            &[
                "schemaVersion",
                "profile",
                "requestId",
                "initializationId",
                "nativeIdentitySha256",
                "controlGid",
            ],
        )?;
        ensure!(
            observed == approved
                && public(PEER)? == *peer
                && core::members(identity)? == ["kurad"]
                && peer["controlGid"] == identity["gid"]
                && peer["initializationId"] == original["operationId"],
            "retained Kura grant changed"
        );
    } else {
        ensure!(
            names(PUBLIC)? == set(&["agent.json", "continuity.json"])
                && core::members(identity)?.is_empty()
                && !exists(PENDING)?
                && raw(ENV, 0o600)? == profile::settings(None, false).as_bytes(),
            "not the original unbound profile"
        );
        state::check_initial(&original, identity)?;
    }
    Ok(original)
}
pub fn bare(identity: &Json, bridge: &Json, published: &Json) -> Result<Json> {
    base(identity, bridge, published, None)?;
    let _held = state::locks(identity)?;
    let mut assets = Capture::default();
    assets.paths.insert(IDENTITY.into());
    assets.snapshot(
        identity,
        "installation",
        Scope {
            skip_switch: true,
            skip_endpoint: true,
            ..Default::default()
        },
        None,
    )
}
fn tree(
    capture: &mut Capture,
    path: &Path,
    except: Option<&Path>,
    owner: Option<(u32, u32)>,
) -> Result<()> {
    let mut todo = vec![path.to_owned()];
    while let Some(dir) = todo.pop() {
        let before = fs::symlink_metadata(&dir)?;
        ensure!(before.is_dir(), "unsafe inventory root");
        for name in names(&dir)? {
            let item = dir.join(name);
            let path = item.to_str().context("unexpected inventory path")?;
            if Some(item.as_path()) == except || path == REMOVALS.pending || path == REMOVALS.dir {
                continue;
            }
            let m = fs::symlink_metadata(&item)?;
            ensure!(m.is_dir() || m.is_file(), "unsupported retained entry");
            capture.paths.insert(path.to_owned());
            if let Some(who) = owner {
                capture.owners.insert(path.to_owned(), who);
            }
            if m.is_dir() {
                todo.push(item);
            }
        }
        ensure!(
            stamp(&before) == stamp(&fs::symlink_metadata(&dir)?),
            "retained directory changed"
        );
    }
    Ok(())
}
fn records(skip: Option<&Path>) -> Result<Capture> {
    let mut capture = Capture::default();
    for p in [ADMIN, ETC, PUBLIC] {
        tree(&mut capture, Path::new(p), skip, None)?;
    }
    Ok(capture)
}
pub fn local(identity: &Json, bridge: &Json, local: &Json) -> Result<Json> {
    keys(
        local,
        &[
            "peer",
            "materialAuthorizationId",
            "remoteSwitchAuthorizationId",
        ],
    )?;
    let peer = &local["peer"];
    base(identity, bridge, identity, Some(peer))?;
    ensure!(
        !exists(enrollment::source(peer)?)?,
        "enrollment requires separate maintenance"
    );
    let mut public_names = set(&["agent.json", "continuity.json", "kura-peer.json"]);
    for (k, j) in [
        ("materialAuthorizationId", MATERIAL),
        ("remoteSwitchAuthorizationId", SWITCH),
    ] {
        if !local[k].is_null() {
            valid_id(local, k)?;
            ensure!(
                public(j.public)?["requestId"] == local[k],
                "different retained peer authority"
            );
            public_names.insert(
                j.public
                    .rsplit('/')
                    .next()
                    .context("missing filename")?
                    .to_owned(),
            );
        }
    }
    ensure!(names(PUBLIC)? == public_names, "unexpected public binding");
    let _locks = state::locks(identity)?;
    records(None)?.snapshot(
        identity,
        "installation",
        Scope {
            skip_switch: true,
            skip_endpoint: true,
            relay: !local["materialAuthorizationId"].is_null(),
            online: false,
        },
        None,
    )
}
pub fn local_proof(identity: &Json, bridge: &Json) -> Result<(Json, Json)> {
    let peer = approval::peer(identity, false)?.context("original paired peer required")?;
    enrollment::stopped(&peer, true)?;
    let material = approval::material(identity, Some(&peer))?.unwrap_or_default();
    Capture::default().proof(SWITCH)?;
    let switch = approval::check_switch(identity, false)?.unwrap_or_default();
    let proof = json!({"peer":peer,"materialAuthorizationId":material["requestId"],"remoteSwitchAuthorizationId":switch["requestId"]});
    let state = local(identity, bridge, &proof)?;
    Ok((proof, state))
}
pub fn enrolled(
    identity: &Json,
    bridge: &Json,
    binding: &Json,
    published: &Json,
    except: Option<&Path>,
) -> Result<Json> {
    keys(binding, &["peer", "enrollment", "business"])?;
    transition::summary(&binding["enrollment"], false, false)?;
    let peer = &binding["peer"];
    let initial = base(identity, bridge, published, Some(peer))?;
    let root = enrollment::source(peer)?;
    let data = root.parent().context("missing Core data directory")?;
    let owner = (grant::uid(peer, "kuraUid")?, grant::uid(peer, "kuraGid")?);
    let _held = state::locks(identity)?;
    let mut capture = records(except)?;
    for path in [
        data.to_owned(),
        data.join("management-enrollment-context-v1"),
        root.clone(),
    ] {
        let key = path.to_str().context("missing path")?.to_owned();
        capture.paths.insert(key.clone());
        capture.owners.insert(key, owner);
    }
    tree(&mut capture, &root, None, Some(owner))?;
    capture.paths.insert(STATE.into());
    tree(&mut capture, Path::new(STATE), None, None)?;
    let report = &binding["business"];
    business::report(report, identity, installation(&initial)?, None)?;
    ensure!(
        report["inventory"]["unresolvedExecutions"] == 0,
        "unsettled enrolled business"
    );
    capture.fingerprint(identity, true, Some(report))
}
pub fn enrolled_proof(
    desc: &Json,
    bridge: &Json,
    image: &[u8],
    init: &str,
) -> Result<(Json, Json)> {
    let peer = approval::peer(desc, false)?.context("original paired peer required")?;
    approval::material(desc, Some(&peer))?.context("material approval required")?;
    let report = business::inspect(image, desc, init)?;
    let (before, binding) = enrollment::snapshot(
        desc,
        &peer,
        enrollment::Options {
            report: Some(&report),
            ..Default::default()
        },
    )?;
    let proof = json!({"peer":peer,"enrollment":binding,"business":report});
    let state = enrolled(desc, bridge, &proof, desc, None)?;
    ensure!(
        object(&before)?.iter().all(|(k, v)| state[k] == *v),
        "enrolled data changed during removal review"
    );
    Ok((proof, state))
}
pub fn compare(ticket: &Json, mut state: Json, updated: &[&str], added: bool) -> Result<()> {
    let mut original = ticket["state"].clone();
    if let Some(mount) = ticket.get("rootOverlay") {
        let current = state::overlay(&state)?.context("changed overlay")?;
        ensure!(
            current["overlaySha256"] == mount["overlaySha256"],
            "changed overlay backing"
        );
        for value in original
            .as_object_mut()
            .context("missing overlay state")?
            .values_mut()
        {
            ensure!(
                value[0] == mount["device"] && value.is_array(),
                "unexpected original overlay device"
            );
            value[0] = current["device"].clone();
        }
    }
    let a = original.as_object_mut().context("invalid original state")?;
    let b = state.as_object_mut().context("invalid observed state")?;
    for path in updated {
        b.remove(*path).context("missing published path")?;
        a.remove(*path);
    }
    if added {
        let stamp = b.remove(SOURCES.dir).context("missing source directory")?;
        if let Some(before) = a.remove(SOURCES.dir) {
            let n = before[5].as_u64().context("missing link count")?;
            ensure!(
                (0..5).all(|i| stamp[i] == before[i])
                    && stamp[5]
                        .as_u64()
                        .is_some_and(|x| x == n || x == n.saturating_add(1)),
                "changed source history directory"
            );
        }
    }
    ensure!(original == state, "original native removal data changed");
    Ok(())
}
pub fn home(loader: &str) -> Result<Json> {
    host::guard_loader(loader)?;
    if matches!(
        host::core_status()?.as_deref(),
        Some("installed" | "triggers-awaited" | "triggers-pending")
    ) {
        return Ok(json!(host::require_loader(loader)?));
    }
    Ok(Json::Null)
}
pub fn root(t: &Json, loader: &str, present: bool) -> Result<()> {
    ensure!(
        t["bridge"]["coreLoaderSha256"] == loader && home(loader)? == t["coreHome"],
        "changed Core installation or loader during retained removal"
    );
    stopped(present)
}
pub fn verify(t: &Json, pair: &Json, loader: &str, present: bool) -> Result<()> {
    let desc = &t["identity"];
    let bridge = &t["bridge"];
    ensure!(
        transition::pins(desc)? == *pair,
        "different original removal release"
    );
    root(t, loader, present)?;
    if present {
        ensure!(
            profile::descriptor()? == *desc && transition::bridge()? == *bridge,
            "different native payload"
        );
        candidate::installed_assets(&t["assets"])?;
    } else {
        for path in object(&t["assets"])?
            .keys()
            .filter(|p| !p.starts_with("/var/lib/dpkg/info/"))
        {
            ensure!(!exists(path)?, "incomplete Agent removal");
        }
    }
    let state = if let Some(binding) = t.get("binding") {
        if present {
            enrollment::stopped(&binding["peer"], true)?;
        }
        enrolled(desc, bridge, binding, desc, None)?
    } else if let Some(local_peer) = t.get("localPeer") {
        if present {
            enrollment::stopped(&local_peer["peer"], true)?;
        }
        local(desc, bridge, local_peer)?
    } else {
        bare(desc, bridge, desc)?
    };
    compare(t, state, &[], false)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn successor_cannot_hide_unrelated_changes() {
        let t = json!({"state":{"identity":[1],"business":[42]}});
        assert!(
            compare(
                &t,
                json!({"identity":[2],"business":[42]}),
                &["identity"],
                false
            )
            .is_ok()
        );
        assert!(
            compare(
                &t,
                json!({"identity":[2],"business":[43]}),
                &["identity"],
                false
            )
            .is_err()
        );
        assert!(compare(&t, json!({"business":[42]}), &["identity"], false).is_err());
    }
}
