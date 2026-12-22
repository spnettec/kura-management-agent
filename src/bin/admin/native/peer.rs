// SPDX-License-Identifier: EPL-2.0
//! Local peer authorization, enrollment material and remote-switch operations.
use super::*;
use approval as auth;
use assets::Scope;

pub fn status(j: Journal, op: &str) -> Result<Json> {
    uuid(op)?;
    let pending = j.pending()?;
    ensure!(
        pending.as_ref().is_none_or(|t| t["requestId"] == op),
        "preserve the original authorization UUID"
    );
    let ack = j.maybe(op, "published.json")?;
    if ack.is_none() || (j != SWITCH && pending.is_some()) {
        let unknown = pending.is_some() || exists(j.file(op, "intent.json")?)?;
        if !unknown {
            j.no_orphan()?;
            ensure!(
                j != SWITCH,
                "original remote-switch authorization not found"
            );
        }
        let mut reply = json!({"schemaVersion":1,"requestId":op,"state":if unknown{"UNKNOWN"}else{"NOT_FOUND"},"replayed":false});
        if j == SWITCH {
            reply["unitStarted"] = Json::Bool(false);
            reply["remoteEnabled"] = Json::Bool(false);
        }
        return Ok(reply);
    }
    let bytes = raw(j.file(op, "result.json")?, 0o600)?;
    let result = decode(&bytes)?;
    let ack = ack.context("missing acknowledgment")?;
    let grant_hash = if j == PEERS {
        hash(&result["peer"])?
    } else if j == MATERIAL {
        field(&result, "publicSha256")?.to_owned()
    } else {
        auth::validate_grant(&result["grant"])?;
        ensure!(
            auth::expected_result(&j.get(op, "intent.json")?)? == result,
            "changed switch receipt"
        );
        hash(&result["grant"])?
    };
    ensure!(
        digest(&grant_hash)
            && id(&result)? == op
            && result["unitStarted"] == false
            && ack
                == json!({"schemaVersion":1,"requestId":op,"resultSha256":sha(bytes),"publicSha256":grant_hash}),
        "original grant publication changed"
    );
    let ready = auth::check(false).is_ok() && j.current()?.is_some_and(|p| p["requestId"] == op);
    let mut reply = json!({"schemaVersion":1,"requestId":op,"state":"APPLIED","currentReadiness":if ready{"READY"}else{"REFUSED"},"remoteEnabled":false,"unitStarted":false,"replayed":false});
    if j == PEERS {
        reply["kuraUid"] = result["peer"]["kuraUid"].clone();
    }
    if j == SWITCH {
        reply["canControl"] = json!(ready);
    }
    Ok(reply)
}
pub fn pair_proof(desc: &Json) -> Result<Json> {
    let init = load(INIT)?;
    let pair = state::pair(desc, installation(&init)?)?;
    let report = business::installed(desc, installation(&init)?)?;
    let inventory = &report["inventory"];
    ensure!(
        inventory["unresolvedExecutions"] == 0,
        "running or uncertain task"
    );
    Ok(json!({"pair":pair,"tasks":inventory["logicalSha256"]}))
}
pub fn stopped() -> Result<()> {
    host::stopped(CORE)?;
    host::stopped(UNIT)
}
fn local_snapshot(desc: &Json, online: bool) -> Result<Json> {
    if !online {
        return assets::initial(desc, Scope::default(), &[]);
    }
    stopped()?;
    let _locks = state::locks(desc)?;
    let mut v = pair_proof(desc)?;
    for (path, mode) in [
        (IDENTITY, 0o644),
        (CONTINUITY, 0o644),
        (INIT, 0o600),
        (ENV, 0o600),
    ] {
        v[path] = json!(sha(raw(path, mode)?));
    }
    for name in [
        ".native-profile-v1",
        "results.sqlite",
        "results.sqlite-wal",
        "results.sqlite.plan-key",
        "remote-management.json",
    ] {
        let path = Path::new(STATE).join(name);
        if name == "results.sqlite-wal" && !exists(&path)? {
            continue;
        }
        v[name] = business::fingerprint(
            &path,
            grant::uid(desc, "uid")?,
            grant::uid(desc, "gid")?,
            0o600,
            state::LIMIT,
        )?;
    }
    Ok(v)
}
fn dispatch_record(op: &str) -> Json {
    json!({"schemaVersion":1,"requestId":op,"user":"kurad","group":host::GROUP})
}
fn authorize_peer(desc: &Json, op: &str, online: bool) -> Result<Json> {
    stopped()?;
    ensure!(
        auth::peer(desc, false)?.is_none() && core::members(desc)?.is_empty(),
        "existing control-group authority requires maintenance"
    );
    let init = load(INIT)?;
    let local = core::peer(
        desc,
        &transition::bridge()?,
        op,
        installation(&init)?,
        false,
    )?;
    let state = local_snapshot(desc, online)?;
    let old = raw(ENV, 0o600)?;
    let incoming = auth::change(
        &old,
        "AGENT_KURA_UID",
        "4294967295",
        &grant::uid(&local, "kuraUid")?.to_string(),
    )?;
    let ticket = json!({"schemaVersion":1,"requestId":op,"peer":local,"state":state,
    "initializationReceiptSha256":sha(raw(INIT,0o600)?),"previousEnvSha256":sha(&old),"incomingEnvSha256":sha(&incoming)});
    auth::index(PEERS, &ticket, &old, &incoming)?;
    ensure!(
        core::members(desc)?.is_empty(),
        "Kura group changed before dispatch"
    );
    PEERS.write(op, "group-dispatch.json", &dispatch_record(op))?;
    // Never retry this command on completion. Reconcile only through membership.
    output(cmd("/usr/bin/gpasswd").args(["--add", "kurad", host::GROUP]))?;
    Ok(ticket)
}
fn finish_peer(desc: &Json, t: &Json, online: bool) -> Result<()> {
    stopped()?;
    let op = id(t)?;
    let init = load(INIT)?;
    ensure!(
        t["peer"]
            == core::peer(
                desc,
                &transition::bridge()?,
                op,
                installation(&init)?,
                false
            )?
            && t["initializationReceiptSha256"] == sha(raw(INIT, 0o600)?)
            && core::members(desc)? == ["kurad"]
            && PEERS.get(op, "group-dispatch.json")? == dispatch_record(op),
        "original Kura authorization is unresolved; do not redispatch"
    );
    let (old, new) = auth::env_pair(PEERS, t)?;
    let current = raw(ENV, 0o600)?;
    ensure!(
        (current == old || current == new)
            && new
                == auth::change(
                    &old,
                    "AGENT_KURA_UID",
                    "4294967295",
                    &grant::uid(&t["peer"], "kuraUid")?.to_string()
                )?,
        "original peer environment changed"
    );
    let before = assets::without(&t["state"], &[ENV])?;
    ensure!(
        assets::without(&local_snapshot(desc, online)?, &[ENV])? == before,
        "original native state changed during peer authorization"
    );
    if current != new {
        replace(ENV, &new, 0o600)?;
    }
    let result = json!({"schemaVersion":1,"requestId":op,"initializationId":init["operationId"],"initializationReceiptSha256":t["initializationReceiptSha256"],
    "peer":t["peer"],"stateFingerprintSha256":hash(&before)?,"envSha256":t["incomingEnvSha256"],"unitStarted":false});
    auth::publish_grant(PEERS, &t["peer"], &result)?;
    auth::peer(desc, false)?.context("missing published peer")?;
    Ok(())
}
fn material_state(desc: &Json) -> Result<Json> {
    let scope = Scope {
        skip_switch: true,
        skip_endpoint: true,
        relay: exists(RELAY)?,
        online: false,
    };
    assets::initial(desc, scope, &[])
}
fn material_inputs(desc: &Json, op: &str) -> Result<(Json, Vec<u8>)> {
    let peer = auth::peer(desc, false)?.context("original peer required")?;
    auth::material_context(desc, op, &peer)
}
fn authorize_material(desc: &Json, op: &str) -> Result<Json> {
    host::stopped(UNIT)?;
    ensure!(!auth::has_material()?, "existing material authorization");
    let (public, private) = material_inputs(desc, op)?;
    let ticket = json!({"schemaVersion":1,"requestId":op,"public":public,"relayGrantSha256":sha(&private),
   "peerResultSha256":history::peer_original()?.1,"state":material_state(desc)?});
    auth::install(MATERIAL, &ticket)?;
    immutable(MATERIAL.file(op, "relay-grant.json")?, private, 0o600)?;
    Ok(ticket)
}
fn finish_material(desc: &Json, t: &Json) -> Result<()> {
    host::stopped(UNIT)?;
    let op = id(t)?;
    let (public, private) = material_inputs(desc, op)?;
    let digest = history::peer_original()?.1;
    ensure!(
        public == t["public"]
            && t["peerResultSha256"] == digest
            && t["relayGrantSha256"] == sha(&private)
            && raw(MATERIAL.file(op, "relay-grant.json")?, 0o600)? == private
            && material_state(desc)? == t["state"],
        "original material context or state changed"
    );
    immutable(RELAY, &private, 0o600)?;
    let result = json!({"schemaVersion":1,"requestId":op,"peerAuthorizationId":public["peerAuthorizationId"],"peerResultSha256":digest,"publicSha256":hash(&public)?,
    "relayGrantSha256":t["relayGrantSha256"],"stateFingerprintSha256":hash(&t["state"])?,"unitStarted":false,"remoteEnabled":false});
    auth::publish_grant(MATERIAL, &public, &result)?;
    auth::material(desc, auth::peer(desc, false)?.as_ref())?
        .context("missing published material")?;
    Ok(())
}
fn switch_snapshot(
    desc: &Json,
    local: &Json,
    expected: Option<&Json>,
    repair: bool,
) -> Result<(Json, Json)> {
    assets::stopped()?;
    host::stopped(CORE)?;
    let relay = auth::has_material()?;
    if relay {
        enrollment::stopped(local, true)?;
    }
    no_paths(&[INIT_PENDING, PENDING, PEERS.pending, MATERIAL.pending])?;
    let scope = Scope {
        skip_switch: true,
        relay,
        ..Scope::default()
    };
    if exists(format!("{STATE}/enrollment"))? {
        if !repair {
            auth::material(desc, auth::peer(desc, false)?.as_ref())?
                .context("retained identity requires material authority")?;
        }
        enrollment::snapshot(
            desc,
            local,
            enrollment::Options {
                expected,
                scope,
                ..Default::default()
            },
        )
    } else {
        ensure!(expected.is_none(), "original retained identity disappeared");
        Ok((assets::initial(desc, scope, &[])?, Json::Null))
    }
}
fn enable(old: &[u8]) -> Result<Vec<u8>> {
    auth::change(old, "AGENT_KURA_REMOTE_MANAGEMENT", "0", "1")
}
fn authorize_switch(desc: &Json, op: &str) -> Result<Json> {
    ensure!(
        auth::check_switch(desc, false)?.is_none(),
        "remote switch already granted"
    );
    auth::peer(desc, false)?.context("local Kura authority required")?;
    let (grant, original, local) = auth::delegation(desc, op, false)?;
    let (state, summary) = switch_snapshot(desc, &local, None, false)?;
    let old = raw(ENV, 0o600)?;
    let new = enable(&old)?;
    ensure!(
        sha(&old) == original["envSha256"],
        "expected original remote switch environment"
    );
    let t = json!({"schemaVersion":1,"requestId":op,"grant":grant,"state":state,"retainedEnrollment":summary,"identityAtGrant":desc,
    "sourcePairAtGrant":SOURCES.current()?,"initializationReceiptSha256":sha(raw(INIT,0o600)?),"previousEnvSha256":sha(&old),"incomingEnvSha256":sha(&new)});
    auth::index(SWITCH, &t, &old, &new)?;
    Ok(t)
}
fn repair_index(desc: &Json, t: &Json) -> Result<()> {
    let op = id(t)?;
    let files = ["intent.json", "previous.env", "incoming.env"];
    let mut prefix = 0;
    for (i, name) in files.iter().enumerate() {
        if exists(SWITCH.file(op, name)?)? {
            ensure!(i == prefix, "interrupted switch index is not a prefix");
            prefix += 1;
        }
    }
    if prefix == files.len() {
        return Ok(());
    }
    let old = raw(ENV, 0o600)?;
    let new = enable(&old)?;
    let local = auth::switch_intent(desc, t, &old, &new, false)?;
    let (state, summary) = switch_snapshot(
        desc,
        &local,
        t.get("retainedEnrollment").filter(|v| !v.is_null()),
        true,
    )?;
    ensure!(
        state == t["state"]
            && summary == t["retainedEnrollment"]
            && *desc == t["identityAtGrant"]
            && SOURCES.current()?.unwrap_or_default() == t["sourcePairAtGrant"]
            && load(SWITCH.pending)? == *t,
        "interrupted remote switch changed before publication"
    );
    history::verify_chain(&load(INIT)?, desc, None)?;
    auth::index(SWITCH, t, &old, &new)
}
fn finish_switch(desc: &Json, t: &Json) -> Result<()> {
    let (old, new) = auth::env_pair(SWITCH, t)?;
    let local = auth::switch_intent(desc, t, &old, &new, false)?;
    ensure!(
        *desc == t["identityAtGrant"]
            && SOURCES.current()?.unwrap_or_default() == t["sourcePairAtGrant"]
            && public(IDENTITY)? == *desc,
        "original switch code pair changed"
    );
    history::verify_chain(&load(INIT)?, desc, None)?;
    let current = raw(ENV, 0o600)?;
    ensure!(
        current == old || current == new,
        "preserve changed remote environment"
    );
    let (state, summary) = switch_snapshot(
        desc,
        &local,
        t.get("retainedEnrollment").filter(|v| !v.is_null()),
        false,
    )?;
    ensure!(
        summary == t["retainedEnrollment"]
            && assets::without(&state, &[ENV])? == assets::without(&t["state"], &[ENV])?,
        "retained switch state changed"
    );
    if current == old {
        ensure!(
            state[ENV] == t["state"][ENV],
            "changed remote environment metadata"
        );
        replace(ENV, &new, 0o600)?;
    }
    auth::publish_grant(SWITCH, &t["grant"], &auth::expected_result(t)?)?;
    auth::check_switch(desc, false)?.context("missing published switch")?;
    Ok(())
}
fn finish(desc: &Json, j: Journal, ticket: &Json, online: bool) -> Result<Json> {
    let op = id(ticket)?;
    ensure!(
        j.get(op, "intent.json")? == *ticket && load(j.pending)? == *ticket,
        "original authorization intent changed"
    );
    if j == PEERS {
        finish_peer(desc, ticket, online)?;
    } else if j == MATERIAL {
        finish_material(desc, ticket)?;
    } else if j == SWITCH {
        finish_switch(desc, ticket)?;
    } else {
        bail!("unknown approval");
    }
    remove(j.pending)?;
    auth::check(false)?;
    status(j, op)
}
pub fn authorize(j: Journal, op: &str, online: bool) -> Result<Json> {
    uuid(op)?;
    if exists(j.pending)? || exists(j.file(op, "intent.json")?)? {
        return status(j, op);
    }
    auth::check(false)?;
    let _held = acquire_dpkg()?;
    let desc = auth::check(false)?;
    let ticket = if j == PEERS {
        authorize_peer(&desc, op, online)?
    } else if j == MATERIAL {
        authorize_material(&desc, op)?
    } else if j == SWITCH {
        authorize_switch(&desc, op)?
    } else {
        bail!("unknown authorization")
    };
    finish(&desc, j, &ticket, online)
}
pub fn complete(j: Journal, op: &str, online: bool) -> Result<Json> {
    let (_locks, pending) = j.guard(op)?;
    let Some(ticket) = pending else {
        return status(j, op);
    };
    let (desc, _) = history::namespace(None, false)?;
    if j == SWITCH {
        repair_index(&desc, &ticket)?;
    }
    finish(&desc, j, &ticket, online)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn switch_enable_changes_only_one_field() {
        let before = profile::settings(Some(432), false);
        assert_eq!(
            enable(before.as_bytes()).unwrap(),
            profile::settings(Some(432), true).as_bytes()
        );
        assert!(enable(profile::settings(Some(432), true).as_bytes()).is_err());
    }
    #[test]
    fn grant_result_does_not_copy_execution_state() {
        let v = json!({"schemaVersion":1,"requestId":new_id(),"state":{"input":[1,2,3]}});
        let result = auth::expected_result(&v).unwrap();
        assert!(!has(&result, "state"));
        assert_eq!(result["stateFingerprintSha256"], hash(&v["state"]).unwrap());
        assert_eq!(result["remoteEnabled"], false);
    }
}
