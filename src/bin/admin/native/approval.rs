// SPDX-License-Identifier: EPL-2.0
//! Bounded, idempotent publication of local grants. A lost reply can
//! complete the same request, but cannot repeat a dispatched group change.
use super::*;

pub fn install(j: Journal, ticket: &Json) -> Result<()> {
    let op = id(ticket)?;
    save(j.pending, ticket)?;
    j.create(op)?;
    j.write(op, "intent.json", ticket)
}
pub fn index(j: Journal, ticket: &Json, previous: &[u8], incoming: &[u8]) -> Result<()> {
    install(j, ticket)?;
    let op = id(ticket)?;
    immutable(j.file(op, "previous.env")?, previous, 0o600)?;
    immutable(j.file(op, "incoming.env")?, incoming, 0o600)
}
pub fn env_pair(j: Journal, ticket: &Json) -> Result<(Vec<u8>, Vec<u8>)> {
    let op = id(ticket)?;
    let previous = raw(j.file(op, "previous.env")?, 0o600)?;
    let incoming = raw(j.file(op, "incoming.env")?, 0o600)?;
    ensure!(
        sha(&previous) == ticket["previousEnvSha256"]
            && sha(&incoming) == ticket["incomingEnvSha256"],
        "authorization environment files changed"
    );
    Ok((previous, incoming))
}
pub fn change(original: &[u8], key: &str, before: &str, after: &str) -> Result<Vec<u8>> {
    let text = std::str::from_utf8(original)?;
    let settings = profile::parse_env(text)?;
    ensure!(
        settings.get(key).is_some_and(|s| s == before),
        "expected original unbound environment"
    );
    let needle = format!("{key}={before}\n");
    ensure!(
        text.split_inclusive('\n').filter(|s| *s == needle).count() == 1,
        "invalid environment field"
    );
    let incoming = text
        .split_inclusive('\n')
        .map(|s| {
            if s == needle {
                format!("{key}={after}\n")
            } else {
                s.to_owned()
            }
        })
        .collect::<String>();
    Ok(incoming.into_bytes())
}
pub fn publish_grant(j: Journal, value: &Json, result: &Json) -> Result<()> {
    let op = id(result)?;
    ensure!(
        id(value)? == op && id(&load(j.pending)?)? == op,
        "different pending authorization"
    );
    j.write(op, "result.json", result)?;
    let ptr = history::pointer(op, result)?;
    if j == SWITCH {
        immutable(j.public, encode(value)?, 0o644)?;
    }
    if let Some(current) = j.current()? {
        ensure!(current == ptr, "original grant pointer changed");
    } else {
        replace_json(j.current, &ptr, 0o600)?;
    }
    if j != SWITCH {
        immutable(j.public, encode(value)?, 0o644)?;
    }
    j.write(
        op,
        "published.json",
        &history::published(op, result, value)?,
    )
}
pub fn expected_result(ticket: &Json) -> Result<Json> {
    let mut v = assets::without(ticket, &["state"])?;
    v["stateFingerprintSha256"] = json!(hash(&ticket["state"])?);
    v["unitStarted"] = Json::Bool(false);
    v["remoteEnabled"] = Json::Bool(false);
    Ok(v)
}
pub fn authority_core(desc: &Json, original: &Json, digest: &str, starting: bool) -> Result<Json> {
    let mut allowed = vec![];
    let mut bridge = transition::bridge()?;
    if let Some(ticket) = SOURCES.pending()?.filter(|p| has(p, "peerTransition")) {
        let t = transition::peer(&ticket)?;
        ensure!(
            t["authorizationId"] == original["requestId"]
                && t["authorizationResultSha256"] == digest,
            "different Kura authority in maintenance"
        );
        history::authority(
            PEERS,
            &original["peer"],
            digest,
            &t["previous"],
            &ticket["previousPair"],
        )?;
        allowed.push(t["previous"].clone());
        if SOURCES.maybe(id(&ticket)?, "intent.json")?.as_ref() == Some(&ticket) {
            allowed.push(t["incoming"].clone());
            if has(&ticket, "installedCoreLoader") {
                let (old, new) = transition::java(&ticket, true)?;
                let version =
                    host::dpkg("kura-core", "${Version}")?.context("no installed Core")?;
                bridge = if ticket["installedCoreLoader"]["core"]["version"] == version {
                    old.clone()
                } else {
                    new.clone()
                };
            }
        }
    } else {
        allowed.push(history::current(PEERS, &original["peer"], digest)?);
    }
    let current = core::inspect(desc, &bridge, starting)?;
    ensure!(core::members(desc)? == ["kurad"], "unreviewed Kura group");
    for peer in allowed {
        let approved = assets::without(
            &peer,
            &[
                "schemaVersion",
                "profile",
                "requestId",
                "initializationId",
                "nativeIdentitySha256",
                "controlGid",
            ],
        )?;
        if current == approved || core::removed(&current, &approved)? {
            return Ok(current);
        }
    }
    bail!("original Kura peer scope changed")
}
pub fn validate_grant(v: &Json) -> Result<()> {
    keys(
        v,
        &[
            "schemaVersion",
            "profile",
            "requestId",
            "initializationId",
            "peerAuthorizationId",
            "peerAuthorizationResultSha256",
            "nativeUid",
            "controlGid",
            "kuraUid",
            "kuraGid",
            "canControl",
            "unitStarted",
            "remoteEnabled",
        ],
    )?;
    ensure!(
        v["schemaVersion"] == 1
            && v["profile"] == "local-kura-remote-switch-v1"
            && v["canControl"] == true
            && v["unitStarted"] == false
            && v["remoteEnabled"] == false,
        "invalid remote switch scope"
    );
    for name in ["nativeUid", "controlGid", "kuraUid", "kuraGid"] {
        grant::uid(v, name)?;
    }
    for name in ["requestId", "initializationId", "peerAuthorizationId"] {
        valid_id(v, name)?;
    }
    assert_digest(v, "peerAuthorizationResultSha256")
}
pub fn delegation(desc: &Json, op: &str, starting: bool) -> Result<(Json, Json, Json)> {
    let (original, digest) = history::peer_original()?;
    let local = authority_core(desc, &original, &digest, starting)?;
    let grant = json!({"schemaVersion":1,"profile":"local-kura-remote-switch-v1","requestId":uuid(op)?,"initializationId":load(INIT)?["operationId"],
   "peerAuthorizationId":original["requestId"],"peerAuthorizationResultSha256":digest,"nativeUid":desc["uid"],"controlGid":desc["gid"],
   "kuraUid":local["kuraUid"],"kuraGid":local["kuraGid"],"canControl":true,"unitStarted":false,"remoteEnabled":false});
    validate_grant(&grant)?;
    Ok((grant, original, local))
}
pub fn switch_intent(
    desc: &Json,
    v: &Json,
    old: &[u8],
    new: &[u8],
    starting: bool,
) -> Result<Json> {
    keys(
        v,
        &[
            "schemaVersion",
            "requestId",
            "grant",
            "initializationReceiptSha256",
            "previousEnvSha256",
            "incomingEnvSha256",
            "state",
            "retainedEnrollment",
            "identityAtGrant",
            "sourcePairAtGrant",
        ],
    )?;
    let (grant, original, local) = delegation(desc, id(v)?, starting)?;
    ensure!(
        v["schemaVersion"] == 1
            && v["grant"] == grant
            && change(old, "AGENT_KURA_REMOTE_MANAGEMENT", "0", "1")? == new
            && sha(old) == v["previousEnvSha256"]
            && sha(new) == v["incomingEnvSha256"]
            && v["previousEnvSha256"] == original["envSha256"]
            && v["initializationReceiptSha256"] == sha(raw(INIT, 0o600)?),
        "original remote-switch scope or environment changed"
    );
    if !v["retainedEnrollment"].is_null() {
        transition::summary(&v["retainedEnrollment"], false, false)?;
    }
    Ok(local)
}
pub fn check_switch(desc: &Json, starting: bool) -> Result<Option<Json>> {
    SWITCH.no_orphan()?;
    let Some(ptr) = SWITCH.current()? else {
        return Ok(None);
    };
    let result = history::pointed(SWITCH, &ptr)?;
    let op = id(&result)?;
    let ticket = SWITCH.get(op, "intent.json")?;
    let (old, new) = env_pair(SWITCH, &ticket)?;
    switch_intent(desc, &ticket, &old, &new, starting)?;
    let grant = &ticket["grant"];
    ensure!(
        result == expected_result(&ticket)?
            && SWITCH.get(op, "published.json")? == history::published(op, &result, grant)?
            && public(SWITCH.public)? == *grant
            && raw(ENV, 0o600)? == new,
        "remote switch authority differs from original publication"
    );
    Ok(Some(result))
}
pub fn verify_env(desc: &Json, original: &Json, starting: bool) -> Result<()> {
    let current = raw(ENV, 0o600)?;
    if let Some(ticket) = SWITCH.pending()? {
        let (old, new) = env_pair(SWITCH, &ticket)?;
        switch_intent(desc, &ticket, &old, &new, starting)?;
        ensure!(
            SWITCH.get(id(&ticket)?, "intent.json")? == ticket
                && (current == old || current == new)
                && ticket["previousEnvSha256"] == original["envSha256"],
            "unreviewed pending environment"
        );
    } else if let Some(result) = check_switch(desc, starting)? {
        ensure!(
            result["previousEnvSha256"] == original["envSha256"]
                && result["incomingEnvSha256"] == sha(current),
            "invalid remote switch history"
        );
    } else {
        ensure!(
            original["envSha256"] == sha(current),
            "peer environment differs from its grant"
        );
    }
    Ok(())
}
pub fn peer(desc: &Json, starting: bool) -> Result<Option<Json>> {
    if !exists(PEER)? && !exists(PEERS.current)? {
        return Ok(None);
    }
    let (original, digest) = history::peer_original()?;
    let expected = core::peer(
        desc,
        &transition::bridge()?,
        id(&original)?,
        field(&original, "initializationId")?,
        starting,
    )?;
    let effective = history::current(PEERS, &original["peer"], &digest)?;
    ensure!(
        core::members(desc)? == ["kurad"]
            && (effective == expected || core::removed(&expected, &effective)?),
        "Kura peer or control group changed"
    );
    verify_env(desc, &original, starting)?;
    Ok(Some(effective))
}
pub fn has_material() -> Result<bool> {
    Ok(MATERIAL.present()? || exists(RELAY)?)
}
pub fn material_context(desc: &Json, op: &str, local: &Json) -> Result<(Json, Vec<u8>)> {
    enrollment::source(local)?;
    let publisher = profile::reader_pair()?;
    profile::no_override(
        "kura-management-agent-enrollment",
        &[profile::RELAY_SOCKET, profile::RELAY_UNIT],
    )?;
    profile::exact_unit(profile::RELAY_SOCKET, profile::RELAY_SOCKET)?;
    profile::exact_unit(
        "kura-management-agent-enrollment@admission.service",
        profile::RELAY_UNIT,
    )?;
    ensure!(
        profile::descriptor()? == *desc,
        "source identity changed during grant"
    );
    let relay = sha(raw(host::PROFILE, 0o644)?);
    let mut v = json!({"schemaVersion":1,"profile":"staged-enrollment-reader-v1","requestId":uuid(op)?,"peerAuthorizationId":id(local)?,
  "nativeIdentitySha256":hash(desc)?,"agentUid":desc["uid"],"agentGid":desc["gid"],"readerGid":desc["readerGid"],
  "sourceUid":local["kuraUid"],"sourceRoot":grant::SOURCE,"upstreamSocket":grant::UPSTREAM,"socket":grant::SOCKET,
  "publisherPairSha256":publisher,"relayPairSha256":relay,"relayGrantSha256":sha([]),"remoteEnabled":false});
    let private = transition::private_material(&v)?;
    v["relayGrantSha256"] = json!(sha(&private));
    Ok((v, private))
}
pub fn material(desc: &Json, local: Option<&Json>) -> Result<Option<Json>> {
    if !has_material()? {
        return Ok(None);
    }
    let (original, digest) = history::material_original()?;
    let (v, private) = material_context(
        desc,
        id(&original)?,
        local.context("Kura peer grant required")?,
    )?;
    ensure!(
        history::current(MATERIAL, &original, &digest)? == v && raw(RELAY, 0o600)? == private,
        "current material differs from original authority"
    );
    Ok(Some(v))
}
pub fn phase_record(ticket: &Json, phase: &str) -> Result<Json> {
    Ok(
        json!({"schemaVersion":1,"requestId":id(ticket)?,"phase":phase,"intentSha256":hash(ticket)?}),
    )
}
pub fn inactive() -> Result<()> {
    no_paths(&[REMOVALS.pending])?;
    for op in REMOVALS.records()? {
        let ticket = REMOVALS.get(&op, "intent.json")?;
        ensure!(id(&ticket)? == op, "lost original removal marker");
        for phase in [
            "remove-admitted",
            "removed",
            "install-admitted",
            "reinstalled",
        ] {
            ensure!(
                REMOVALS.get(&op, &format!("{phase}.json"))? == phase_record(&ticket, phase)?,
                "incomplete original removal"
            );
        }
    }
    Ok(())
}
pub fn check(starting: bool) -> Result<Json> {
    inactive()?;
    no_paths(&[
        INIT_PENDING,
        PENDING,
        PEERS.pending,
        MATERIAL.pending,
        SWITCH.pending,
        ENDPOINT.pending,
    ])?;
    for journal in [ENDPOINT, SWITCH, MATERIAL, PEERS, SOURCES] {
        journal.no_orphan()?;
    }
    host::stopped(host::OLD_UNIT)?;
    let (desc, init) = history::namespace(None, false)?;
    let local = peer(&desc, starting)?;
    ensure!(
        !profile::writes(installation(&init)?)? || local.is_some(),
        "configuration writes require a Kura peer"
    );
    let uid = local
        .as_ref()
        .map(|v| grant::uid(v, "kuraUid"))
        .transpose()?;
    let expected = profile::settings(uid, check_switch(&desc, starting)?.is_some());
    ensure!(
        profile::parse_env(&String::from_utf8(raw(ENV, 0o600)?)?)?
            == profile::parse_env(&expected)?,
        "unreviewed native environment"
    );
    transport::check(&desc, starting)?;
    material(&desc, local.as_ref())?;
    if host::systemd() {
        let info = host::properties(UNIT, "LoadState,FragmentPath,DropInPaths,User,Group")?;
        host::reviewed_unit(&info, UNIT)?;
        ensure!(
            host::prop(&info, "FragmentPath") == VENDOR_UNIT
                && host::prop(&info, "User") == AGENT
                && host::prop(&info, "Group") == host::GROUP,
            "unexpected native unit identity"
        );
    }
    Ok(desc)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn environment_change_is_a_single_exact_assignment() {
        let raw = b"X=AGENT_KURA_UID=4294967295\nAGENT_KURA_UID=4294967295\n";
        assert_eq!(
            change(raw, "AGENT_KURA_UID", "4294967295", "123").unwrap(),
            b"X=AGENT_KURA_UID=4294967295\nAGENT_KURA_UID=123\n"
        );
        assert!(change(b"X=0\nX=0\n", "X", "0", "1").is_err());
        assert!(change(b"X=1\n", "X", "0", "1").is_err());
    }
    #[test]
    fn grant_does_not_itself_enable_remote_management() {
        let mut grant = json!({"schemaVersion":1,"profile":"local-kura-remote-switch-v1","requestId":new_id(),"initializationId":new_id(),
    "peerAuthorizationId":new_id(),"peerAuthorizationResultSha256":sha([]),"nativeUid":1,"controlGid":2,"kuraUid":3,"kuraGid":4,
    "canControl":true,"unitStarted":false,"remoteEnabled":false});
        assert!(validate_grant(&grant).is_ok());
        grant["remoteEnabled"] = json!(true);
        assert!(validate_grant(&grant).is_err());
    }
}
