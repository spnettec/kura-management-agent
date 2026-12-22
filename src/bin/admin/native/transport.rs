// SPDX-License-Identifier: EPL-2.0
//! Endpoint overrides preserve the original enrollment and must not enable
//! the transport or replace the authority through a different server.
use super::*;
use approval as auth;

fn addr(s: &str) -> Result<(String, u16)> {
    ensure!(s.len() <= 512, "endpoint too long");
    let (_, host, port) = tls::authority(s.strip_suffix('/').unwrap_or(s), false)?;
    Ok((host.to_ascii_lowercase(), port))
}
fn config(v: &Json) -> Result<()> {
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
            "gatewayId",
            "originalEndpoint",
            "endpoint",
            "identityReceiptSha256",
            "minimumBindingGeneration",
            "unitStarted",
            "remoteEnabled",
        ],
    )?;
    let n = v["schemaVersion"]
        .as_u64()
        .context("missing transport version")?;
    ensure!(
        (1..=3).contains(&n)
            && v["profile"] == format!("native-transport-endpoint-v{n}")
            && v["minimumBindingGeneration"]
                .as_i64()
                .is_some_and(|x| x > 0)
            && v["unitStarted"] == false
            && v["remoteEnabled"] == false
            && enrollment::gateway(field(v, "gatewayId")?),
        "invalid transport configuration"
    );
    for k in ["requestId", "initializationId", "peerAuthorizationId"] {
        valid_id(v, k)?;
    }
    for k in ["peerAuthorizationResultSha256", "identityReceiptSha256"] {
        assert_digest(v, k)?;
    }
    for k in ["nativeUid", "controlGid"] {
        grant::uid(v, k)?;
    }
    let original = field(v, "originalEndpoint")?;
    let selected = field(v, "endpoint")?;
    let (from, to) = (addr(original)?, addr(selected)?);
    ensure!(
        (n == 3 || from.0 == to.0)
            && (n != 1 || original.trim_end_matches('/') != selected.trim_end_matches('/')),
        "changed transport host without approval"
    );
    Ok(())
}
fn anchors(desc: &Json, starting: bool) -> Result<(Json, Json)> {
    let (original, digest) = history::peer_original()?;
    let local = auth::authority_core(desc, &original, &digest, starting)?;
    Ok((
        json!({"initializationId":load(INIT)?["operationId"],"peerAuthorizationId":original["requestId"],"peerAuthorizationResultSha256":digest,"nativeUid":desc["uid"],"controlGid":desc["gid"]}),
        local,
    ))
}
fn receipt(desc: &Json) -> Result<(Json, String)> {
    let raw = state::runtime_file(enrollment::ACTIVE, desc, 16384)?;
    let v = decode(&raw)?;
    let generation = v["bindingGeneration"]
        .as_i64()
        .context("missing original identity")?;
    ensure!(
        generation >= 1
            && v["schema"]
                == if generation == 1 {
                    "yofc.agent.enrollment.v1"
                } else {
                    "yofc.agent.enrollment.v2"
                }
            && enrollment::gateway(field(&v["material"], "gatewayId")?),
        "invalid original identity"
    );
    addr(field(&v["material"], "endpoint")?)?;
    Ok((v, sha(raw)))
}
fn validate_proof(proof: &Json, target: &str) -> Result<()> {
    keys(
        proof,
        &["currentEndpoint", "targetEndpoint", "serverKeySha256"],
    )?;
    assert_digest(proof, "serverKeySha256")?;
    ensure!(
        proof["targetEndpoint"] == target
            && addr(field(proof, "currentEndpoint")?)? != addr(target)?,
        "invalid original center TLS proof"
    );
    Ok(())
}
fn proof(desc: &Json, current: &str, target: &str) -> Result<Json> {
    let v = business::reader(
        &business::installed_image(desc)?,
        desc,
        &["verify-retained-transport-authority", current, target],
    )?;
    validate_proof(&v, target)?;
    ensure!(
        v["currentEndpoint"] == current,
        "endpoint changed during TLS proof"
    );
    Ok(v)
}
pub fn settled(report: &Json, identity: &Json, init: &str, state: &Json) -> Result<()> {
    business::report(report, identity, init, Some(state))?;
    let inv = &report["inventory"];
    ensure!(
        inv["unresolvedExecutions"] == 0
            && object(&inv["executionStates"])?.keys().all(|k| matches!(
                k.as_str(),
                "SUCCEEDED" | "FAILED" | "EXPIRED" | "ROLLED_BACK" | "CANCELLED"
            )),
        "unresolved original executions"
    );
    Ok(())
}
fn validate<'a>(ticket: &'a Json, anchor: &Json) -> Result<&'a Json> {
    let n = ticket["schemaVersion"]
        .as_u64()
        .context("missing ticket version")?;
    let mut required = vec![
        "schemaVersion",
        "requestId",
        "config",
        "state",
        "retainedEnrollment",
        "identityAtConfiguration",
        "sourcePairAtConfiguration",
        "initializationReceiptSha256",
    ];
    if n >= 2 {
        required.push("retainedBusiness");
    }
    if n >= 3 {
        required.push("previousPublication");
    }
    if n == 4 {
        required.push("serverAuthority");
    }
    keys(ticket, &required)?;
    let v = &ticket["config"];
    config(v)?;
    ensure!(
        (1..=4).contains(&n)
            && id(ticket)? == id(v)?
            && v["schemaVersion"] == (n - 1).max(1)
            && object(anchor)?.iter().all(|(k, x)| v[k] == *x)
            && ticket["initializationReceiptSha256"] == sha(raw(INIT, 0o600)?),
        "different transport peer or installation"
    );
    let summary = &ticket["retainedEnrollment"];
    transition::summary(summary, true, false)?;
    ensure!(
        v["identityReceiptSha256"] == summary["identityReceiptSha256"]
            && v["minimumBindingGeneration"] == summary["bindingGeneration"],
        "changed transport identity summary"
    );
    if n >= 2 {
        settled(
            &ticket["retainedBusiness"],
            &ticket["identityAtConfiguration"],
            field(v, "initializationId")?,
            &ticket["state"],
        )?;
    }
    let previous = &ticket["previousPublication"];
    if n == 3 || (n == 4 && !previous.is_null()) {
        keys(previous, &["schemaVersion", "requestId", "sha256"])?;
        ensure!(
            previous["schemaVersion"] == 1 && id(previous)? != id(v)?,
            "invalid predecessor"
        );
        assert_digest(previous, "sha256")?;
    }
    if n == 4 {
        let proof = &ticket["serverAuthority"];
        validate_proof(proof, field(v, "endpoint")?)?;
        let host = addr(field(v, "originalEndpoint")?)?.0;
        ensure!(
            addr(field(v, "endpoint")?)?.0 != host
                || addr(field(proof, "currentEndpoint")?)?.0 != host,
            "unexpected cross-host proof"
        );
    }
    Ok(v)
}
fn published(op: &str, anchor: &Json) -> Result<(Json, Json)> {
    let t = ENDPOINT.get(op, "intent.json")?;
    let v = validate(&t, anchor)?;
    let result = ENDPOINT.get(op, "result.json")?;
    ensure!(
        id(&t)? == op
            && result == auth::expected_result(&t)?
            && ENDPOINT.get(op, "published.json")? == history::published(op, &result, v)?,
        "changed endpoint publication receipt"
    );
    let ptr = history::pointer(op, &result)?;
    Ok((result, ptr))
}
fn chain(start: &Json, anchor: &Json, exclude: Option<&str>) -> Result<Json> {
    let mut ptr = start.clone();
    let mut seen = BTreeSet::new();
    let mut current = None;
    while !ptr.is_null() {
        let op = id(&ptr)?;
        ensure!(
            Some(op) != exclude && seen.insert(op.to_owned()),
            "cyclic transport history"
        );
        let (result, expected) = published(op, anchor)?;
        ensure!(ptr == expected, "endpoint history changed");
        if current.is_none() {
            current = Some(result["config"].clone());
        }
        ptr = result["previousPublication"].clone();
    }
    Ok(current.unwrap_or_default())
}
pub fn check(desc: &Json, starting: bool) -> Result<Option<Json>> {
    ENDPOINT.no_orphan()?;
    let Some(ptr) = ENDPOINT.current()? else {
        return Ok(None);
    };
    let (anchor, _) = anchors(desc, starting)?;
    let v = chain(&ptr, &anchor, None)?;
    let (receipt, digest) = receipt(desc)?;
    let material = &receipt["material"];
    let generation = receipt["bindingGeneration"]
        .as_i64()
        .context("missing generation")?;
    let minimum = v["minimumBindingGeneration"]
        .as_i64()
        .context("missing minimum generation")?;
    let endpoint = field(material, "endpoint")?.trim_end_matches('/');
    ensure!(
        public(ENDPOINT.public)? == v
            && material["gatewayId"] == v["gatewayId"]
            && generation >= minimum
            && (generation > minimum || digest == v["identityReceiptSha256"])
            && ["endpoint", "originalEndpoint"].iter().any(|k| v[*k]
                .as_str()
                .is_some_and(|s| s.trim_end_matches('/') == endpoint)),
        "current transport or enrollment changed"
    );
    Ok(Some(v))
}
pub fn status(op: &str) -> Result<Json> {
    uuid(op)?;
    let pending = ENDPOINT.pending()?;
    if !exists(ENDPOINT.file(op, "result.json")?)? || !exists(ENDPOINT.file(op, "published.json")?)?
    {
        ensure!(
            pending.as_ref().is_none_or(|t| t["requestId"] == op),
            "preserve the original transport request"
        );
        ensure!(
            pending.is_some() || exists(ENDPOINT.file(op, "intent.json")?)?,
            "transport request not found"
        );
        return Ok(json!({"schemaVersion":1,"requestId":op,"state":"UNKNOWN","replayed":false}));
    }
    let desc = profile::descriptor()?;
    published(op, &anchors(&desc, false)?.0)?;
    let ready =
        auth::check(false).is_ok() && ENDPOINT.current()?.is_some_and(|p| p["requestId"] == op);
    Ok(
        json!({"schemaVersion":1,"requestId":op,"state":"APPLIED","currentReadiness":if ready{"READY"}else{"REFUSED"},"unitStarted":false,"remoteEnabled":false,"replayed":false}),
    )
}
pub fn inspect(init: &str) -> Result<Json> {
    let desc = profile::descriptor()?;
    let (state, v) = if let Some(t) = ENDPOINT.pending()? {
        ("PENDING", validate(&t, &anchors(&desc, false)?.0)?.clone())
    } else if let Some(v) = check(&desc, false)? {
        ("CONFIGURED", v)
    } else {
        anchors(&desc, false)?;
        let address = receipt(&desc)?.0["material"]["endpoint"].clone();
        (
            "UNCONFIGURED",
            json!({"originalEndpoint":address,"endpoint":address,"initializationId":init}),
        )
    };
    ensure!(
        v["initializationId"] == uuid(init)?,
        "different transport initialization"
    );
    Ok(
        json!({"initializationId":init,"state":state,"requestId":v["requestId"],"originalEndpoint":v["originalEndpoint"],"endpoint":v["endpoint"]}),
    )
}
fn stopped(local: &Json) -> Result<()> {
    no_paths(&[
        INIT_PENDING,
        PENDING,
        PEERS.pending,
        MATERIAL.pending,
        SWITCH.pending,
    ])?;
    assets::stopped()?;
    enrollment::stopped(local, true)
}
fn snapshot(
    desc: &Json,
    local: &Json,
    expected: Option<&Json>,
    report: Option<&Json>,
) -> Result<(Json, Json)> {
    enrollment::snapshot(
        desc,
        local,
        enrollment::Options {
            scope: assets::Scope {
                skip_endpoint: true,
                ..Default::default()
            },
            expected,
            allow_renewed: true,
            report,
            ..Default::default()
        },
    )
}

pub fn configure(op: &str, endpoint: &str, previous: Option<&str>) -> Result<Json> {
    uuid(op)?;
    let target = addr(endpoint)?;
    if let Some(op) = previous {
        uuid(op)?;
    }
    if let Some(t) = ENDPOINT.pending()?.or(ENDPOINT.maybe(op, "intent.json")?) {
        ensure!(
            id(&t)? == op
                && t["config"]["endpoint"] == endpoint
                && t["previousPublication"]["requestId"].as_str() == previous,
            "transport request parameters changed"
        );
        return status(op);
    }
    auth::check(false)?;
    let _held = acquire_dpkg()?;
    let desc = auth::check(false)?;
    let (anchor, local) = anchors(&desc, false)?;
    stopped(&local)?;
    let current = check(&desc, false)?;
    ensure!(
        current.as_ref().map(id).transpose()? == previous,
        "review the current transport before replacement"
    );
    let prior = ENDPOINT.current()?;
    let (receipt, digest) = receipt(&desc)?;
    let original = field(&receipt["material"], "endpoint")?;
    let selected = if let Some(v) = &current {
        field(v, "endpoint")?
    } else {
        original
    };
    ensure!(addr(selected)? != target, "same transport endpoint");
    let report = business::installed(&desc, field(&anchor, "initializationId")?)?;
    let (state, summary) = snapshot(&desc, &local, None, Some(&report))?;
    settled(&report, &desc, field(&anchor, "initializationId")?, &state)?;
    ensure!(
        summary["identityReceiptSha256"] == digest,
        "enrollment changed during configuration"
    );
    let cross = addr(original)?.0 != target.0 || addr(selected)?.0 != target.0;
    let version = if cross {
        3
    } else if previous.is_some() {
        2
    } else {
        1
    };
    let mut config = json!({"schemaVersion":version,"profile":format!("native-transport-endpoint-v{version}"),"requestId":op,
    "gatewayId":receipt["material"]["gatewayId"],"originalEndpoint":original,"endpoint":endpoint,"identityReceiptSha256":digest,
    "minimumBindingGeneration":summary["bindingGeneration"],"unitStarted":false,"remoteEnabled":false});
    config
        .as_object_mut()
        .context("missing endpoint")?
        .extend(object(&anchor)?.clone());
    let mut t = json!({"schemaVersion":version+1,"requestId":op,"config":config,"state":state,"retainedEnrollment":summary,"retainedBusiness":report,
  "identityAtConfiguration":desc,"sourcePairAtConfiguration":SOURCES.current()?,"initializationReceiptSha256":sha(raw(INIT,0o600)?)});
    if version >= 2 {
        t["previousPublication"] = json!(prior);
    }
    if cross {
        let Ok(proof) = proof(&desc, selected, endpoint) else {
            return Ok(
                json!({"schemaVersion":1,"requestId":op,"state":"REJECTED","reason":"TLS_AUTHORITY_UNVERIFIED","replayed":false}),
            );
        };
        t["serverAuthority"] = proof;
    }
    validate(&t, &anchor)?;
    auth::install(ENDPOINT, &t)?;
    finish(&t)
}
pub fn complete(op: &str) -> Result<Json> {
    let (_held, pending) = ENDPOINT.guard(op)?;
    if let Some(t) = pending {
        finish(&t)
    } else {
        status(op)
    }
}
fn finish(t: &Json) -> Result<Json> {
    let desc = profile::descriptor()?;
    let (anchor, local) = anchors(&desc, false)?;
    let v = validate(t, &anchor)?;
    let op = id(t)?;
    stopped(&local)?;
    ensure!(
        desc == t["identityAtConfiguration"]
            && SOURCES.current()?.unwrap_or_default() == t["sourcePairAtConfiguration"]
            && public(IDENTITY)? == desc
            && load(ENDPOINT.pending)? == *t,
        "transport code epoch or request changed"
    );
    history::verify_chain(&load(INIT)?, &desc, None)?;
    let report = if let Some(expected) = t.get("retainedBusiness") {
        let report = business::installed(&desc, field(v, "initializationId")?)?;
        ensure!(report == *expected, "transport business state changed");
        Some(report)
    } else {
        None
    };
    let (state, summary) = snapshot(
        &desc,
        &local,
        Some(&t["retainedEnrollment"]),
        report.as_ref(),
    )?;
    ensure!(
        state == t["state"] && summary == t["retainedEnrollment"],
        "transport retained state changed"
    );
    let (receipt, digest) = receipt(&desc)?;
    ensure!(
        v["gatewayId"] == receipt["material"]["gatewayId"]
            && v["originalEndpoint"] == receipt["material"]["endpoint"]
            && v["minimumBindingGeneration"] == receipt["bindingGeneration"]
            && v["identityReceiptSha256"] == digest,
        "retained identity changed"
    );
    let previous = &t["previousPublication"];
    let prior = chain(previous, &anchor, Some(op))?;
    let source = if prior.is_null() {
        field(v, "originalEndpoint")?
    } else {
        ensure!(
            prior["gatewayId"] == v["gatewayId"]
                && addr(field(&prior, "endpoint")?)? != addr(field(v, "endpoint")?)?,
            "different endpoint predecessor"
        );
        field(&prior, "endpoint")?
    };
    if t["schemaVersion"] == 4 {
        ensure!(
            t["serverAuthority"]["currentEndpoint"] == source,
            "TLS proof belongs to another predecessor"
        );
    }
    let result = auth::expected_result(t)?;
    let ptr = history::pointer(op, &result)?;
    let current = ENDPOINT.current()?.unwrap_or_default();
    let public = optional(ENDPOINT.public, 0o644)?.unwrap_or_default();
    ensure!(
        (current == *previous || current == ptr)
            && (public == prior || public == *v)
            && (current != ptr || public == *v),
        "current transport publication changed"
    );
    auth::install(ENDPOINT, t)?;
    ENDPOINT.write(op, "result.json", &result)?;
    replace_inner(Path::new(ENDPOINT.public), &encode(v)?, 0o644, true)?;
    replace_inner(Path::new(ENDPOINT.current), &encode(&ptr)?, 0o600, true)?;
    ENDPOINT.write(op, "published.json", &history::published(op, &result, v)?)?;
    check(&desc, false)?;
    remove(ENDPOINT.pending)?;
    auth::check(false)?;
    status(op)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn authority_compares_host_and_port() {
        assert_eq!(
            addr("https://Host.test/").unwrap(),
            addr("https://host.test:443").unwrap()
        );
        assert_ne!(
            addr("https://host.test:8443").unwrap(),
            addr("https://host.test").unwrap()
        );
        for bad in [
            "https://host.test:0",
            "https://user@host.test",
            "https://host.test/path",
            "http://host.test",
            "https://host.test?x",
            "https://host.test#x",
            "https://host.test:",
        ] {
            assert!(addr(bad).is_err(), "{bad}");
        }
    }
    #[test]
    fn cross_host_proof_is_bound_to_the_new_target() {
        let proof = json!({"currentEndpoint":"https://old.test","targetEndpoint":"https://next.test","serverKeySha256":sha([])});
        assert!(validate_proof(&proof, "https://next.test").is_ok());
        assert!(validate_proof(&proof, "https://other.test").is_err());
    }
}
