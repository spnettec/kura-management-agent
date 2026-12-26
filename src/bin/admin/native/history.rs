// SPDX-License-Identifier: EPL-2.0
//! Walk source publications backwards. No use of an operation ID as an
//! authorization, nor of a successful package install as a replacement grant.
use super::*;
use transition as tr;

const REQUIRED: &[&str] = &[
    "schemaVersion",
    "requestId",
    "initializationId",
    "initializationReceiptSha256",
    "previousPair",
    "previousIdentity",
    "identity",
    "packageSha256",
    "stateFingerprintSha256",
    "unitStarted",
];
const TRANSITIONS: &[&str] = &[
    "loaderTransition",
    "installedCoreLoader",
    "javaBridgeTransition",
    "peerTransition",
    "materialTransition",
    "retainedEnrollment",
    "retainedBusiness",
    "companionTransition",
];

pub fn pointer(op: &str, value: &Json) -> Result<Json> {
    Ok(json!({"schemaVersion":1,"requestId":uuid(op)?,"sha256":hash(value)?}))
}
pub fn published(op: &str, result: &Json, grant: &Json) -> Result<Json> {
    Ok(
        json!({"schemaVersion":1,"requestId":uuid(op)?,"resultSha256":hash(result)?,"publicSha256":hash(grant)?}),
    )
}
fn take<'a>(pointer: &'a Json, seen: &mut BTreeSet<String>) -> Result<&'a str> {
    keys(pointer, &["schemaVersion", "requestId", "sha256"])?;
    let op = id(pointer)?;
    ensure!(
        pointer["schemaVersion"] == 1 && seen.len() < 256 && seen.insert(op.to_owned()),
        "invalid or cyclic publication history"
    );
    assert_digest(pointer, "sha256")?;
    Ok(op)
}
pub fn pointed(j: Journal, pointer: &Json) -> Result<Json> {
    let op = take(pointer, &mut BTreeSet::new())?;
    let bytes = raw(j.file(op, "result.json")?, 0o600)?;
    let value = decode(&bytes)?;
    ensure!(
        sha(&bytes) == pointer["sha256"] && value["schemaVersion"] == 1 && id(&value)? == op,
        "original publication checksum or request differs"
    );
    Ok(value)
}
pub fn peer_original() -> Result<(Json, String)> {
    let ptr = PEERS
        .current()?
        .context("original Kura peer authorization missing")?;
    let result = pointed(PEERS, &ptr)?;
    let op = id(&result)?;
    keys(
        &result,
        &[
            "schemaVersion",
            "requestId",
            "initializationId",
            "initializationReceiptSha256",
            "peer",
            "stateFingerprintSha256",
            "envSha256",
            "unitStarted",
        ],
    )?;
    let published = PEERS.get(op, "published.json")?;
    ensure!(
        result["initializationId"] == load(INIT)?["operationId"]
            && result["initializationReceiptSha256"] == sha(raw(INIT, 0o600)?)
            && published
                == json!({"schemaVersion":1,"requestId":op,"resultSha256":ptr["sha256"],"publicSha256":hash(&result["peer"])?})
            && result["unitStarted"] == false,
        "Kura peer authority differs from its original installation"
    );
    Ok((result, field(&ptr, "sha256")?.to_owned()))
}
pub fn material_original() -> Result<(Json, String)> {
    let ptr = MATERIAL
        .current()?
        .context("original material authorization missing")?;
    let result = pointed(MATERIAL, &ptr)?;
    let op = id(&result)?;
    let ticket = MATERIAL.get(op, "intent.json")?;
    keys(
        &ticket,
        &[
            "schemaVersion",
            "requestId",
            "public",
            "relayGrantSha256",
            "peerResultSha256",
            "state",
        ],
    )?;
    let public = &ticket["public"];
    let private = tr::private_material(public)?;
    let (peer, peer_sha) = peer_original()?;
    let expected = json!({"schemaVersion":1,"requestId":op,"peerAuthorizationId":peer["requestId"],"peerResultSha256":peer_sha,
   "publicSha256":hash(public)?,"relayGrantSha256":sha(&private),"stateFingerprintSha256":hash(&ticket["state"])?,"unitStarted":false,"remoteEnabled":false});
    ensure!(
        ticket["schemaVersion"] == 1
            && id(&ticket)? == op
            && id(public)? == op
            && public["peerAuthorizationId"] == peer["requestId"]
            && ticket["peerResultSha256"] == peer_sha
            && ticket["relayGrantSha256"] == sha(&private)
            && result == expected
            && raw(MATERIAL.file(op, "relay-grant.json")?, 0o600)? == private
            && MATERIAL.get(op, "published.json")?
                == json!({"schemaVersion":1,"requestId":op,"resultSha256":ptr["sha256"],"publicSha256":result["publicSha256"]}),
        "material authority changed after publication"
    );
    Ok((public.clone(), field(&ptr, "sha256")?.to_owned()))
}
pub fn authority(
    j: Journal,
    original: &Json,
    digest: &str,
    target: &Json,
    pointer: &Json,
) -> Result<()> {
    let mut seen = BTreeSet::new();
    let mut expected = target.clone();
    let mut ptr = pointer.clone();
    while !ptr.is_null() {
        take(&ptr, &mut seen)?;
        let value = pointed(SOURCES, &ptr)?;
        let transition = if j == PEERS && has(&value, "peerTransition") {
            Some(tr::peer(&value)?)
        } else if j == MATERIAL && has(&value, "materialTransition") {
            Some(tr::material(&value)?)
        } else {
            None
        };
        if let Some(t) = transition {
            if j == PEERS && t["authorizationId"] != original["requestId"] && expected == *original
            {
                let prior = uuid(field(t, "authorizationId")?)?;
                let dir = Path::new("/var/lib/yofc-agent-bridge").join(prior);
                if let Some(archived) = optional(dir.join("owner.json"), 0o600)?
                    && archived["requestId"] == prior
                    && archived == load(dir.join("withdraw.json"))?
                    && sha(raw(
                        dir.join("records").join(prior).join("result.json"),
                        0o600,
                    )?) == t["authorizationResultSha256"]
                {
                    break;
                }
            }
            ensure!(
                t["authorizationId"] == original["requestId"]
                    && t["authorizationResultSha256"] == digest
                    && t["incoming"] == expected,
                "source history differs from original authority"
            );
            expected = t["previous"].clone();
        }
        ptr = value
            .get("previousPair")
            .context("missing previous pair")?
            .clone();
    }
    ensure!(
        expected == *original,
        "current source lacks its original authority chain"
    );
    Ok(())
}
pub fn current(j: Journal, original: &Json, digest: &str) -> Result<Json> {
    let grant = public(j.public)?;
    authority(
        j,
        original,
        digest,
        &grant,
        &SOURCES.current()?.unwrap_or_default(),
    )?;
    if j == MATERIAL {
        ensure!(
            raw(MATERIAL.public, 0o644)? == encode(&grant)?
                && raw(RELAY, 0o600)? == tr::private_material(&grant)?,
            "material grant or private publication differs"
        );
    }
    Ok(grant)
}
pub fn source_result(ticket: &Json, desc: &Json) -> Result<Json> {
    let mut result = json!({"schemaVersion":1,"requestId":id(ticket)?,"initializationId":ticket["initializationId"],
 "initializationReceiptSha256":ticket["initializationReceiptSha256"],"previousPair":ticket["previousPair"],
 "previousIdentity":ticket["previousIdentity"],"identity":desc,"packageSha256":ticket["packageSha256"],
 "stateFingerprintSha256":hash(&ticket["state"])?,"unitStarted":false});
    for k in TRANSITIONS {
        if let Some(val) = ticket.get(*k) {
            result[*k] = val.clone();
        }
    }
    Ok(result)
}
pub fn verify_plan(ticket: &Json, plan: &Json) -> Result<()> {
    let fields = &[
        "schemaVersion",
        "requestId",
        "intentSha256",
        "previousPair",
        "identity",
        "assets",
        "packageVersion",
        "packageSha256",
    ];
    let binding = has(ticket, "binding");
    matches_fields(
        plan,
        fields,
        if binding {
            &[&["peerTransition", "materialTransition"]]
        } else {
            &[&[]]
        },
    )?;
    ensure!(
        plan["schemaVersion"] == 1
            && id(plan)? == id(ticket)?
            && plan["intentSha256"] == hash(ticket)?
            && plan["identity"] != ticket["identity"],
        "retained successor changed"
    );
    assert_digest(plan, "packageSha256")?;
    tr::only_changes(&ticket["identity"], &plan["identity"], &tr::PINS)?;
    if binding {
        let mut v = plan.clone();
        v["previousIdentity"] = ticket["identity"].clone();
        v["initializationId"] = ticket["initializationId"].clone();
        let pt = tr::peer(&v)?;
        let mt = tr::material(&v)?;
        let (peer, ps) = peer_original()?;
        let (material, ms) = material_original()?;
        ensure!(
            pt["previous"] == ticket["binding"]["peer"]
                && pt["authorizationId"] == peer["requestId"]
                && pt["authorizationResultSha256"] == ps
                && mt["authorizationId"] == material["requestId"]
                && mt["authorizationResultSha256"] == ms
                && ticket["state"][MATERIAL.public]
                    .as_array()
                    .and_then(|v| v.last())
                    .context("missing captured material")?
                    == &hash(&mt["previous"])?,
            "successor differs from original peer or captured material"
        );
        authority(
            MATERIAL,
            &material,
            &ms,
            &mt["previous"],
            &plan["previousPair"],
        )?;
    }
    Ok(())
}
pub fn successor(ticket: &Json) -> Result<Option<Json>> {
    let plan = REMOVALS.maybe(id(ticket)?, "successor.json")?;
    if let Some(p) = &plan {
        verify_plan(ticket, p)?;
    }
    Ok(plan)
}
pub fn successor_result(ticket: &Json, plan: &Json) -> Result<Json> {
    let mut v = plan.clone();
    for key in ["initializationId", "initializationReceiptSha256", "state"] {
        v[key] = ticket[key].clone();
    }
    v["previousIdentity"] = ticket["identity"].clone();
    let mut result = source_result(&v, &plan["identity"])?;
    result["retainedRemoval"] = json!({"intentSha256":hash(ticket)?,"successorSha256":hash(plan)?});
    Ok(result)
}
fn shape(value: &Json) -> Result<()> {
    matches_fields(
        value,
        REQUIRED,
        &[
            &[],
            &["retainedRemoval"],
            &["retainedRemoval", "peerTransition", "materialTransition"],
            &["loaderTransition"],
            &["javaBridgeTransition"],
            &["javaBridgeTransition", "peerTransition"],
            &["peerTransition"],
            &["loaderTransition", "installedCoreLoader", "peerTransition"],
            &[
                "loaderTransition",
                "installedCoreLoader",
                "peerTransition",
                "materialTransition",
            ],
            &[
                "loaderTransition",
                "installedCoreLoader",
                "peerTransition",
                "materialTransition",
                "retainedEnrollment",
                "retainedBusiness",
            ],
            &["peerTransition", "companionTransition"],
            &["peerTransition", "materialTransition"],
            &["peerTransition", "materialTransition", "retainedEnrollment"],
            &[
                "peerTransition",
                "materialTransition",
                "retainedEnrollment",
                "retainedBusiness",
            ],
        ],
    )?;
    tr::only_changes(&value["previousIdentity"], &value["identity"], &tr::PINS)?;
    Ok(())
}
pub fn verify_chain(
    initial: &Json,
    desc: &Json,
    current_bridge: Option<&Json>,
) -> Result<BTreeSet<String>> {
    let initial_hash = sha(raw(INIT, 0o600)?);
    let mut expected = desc.clone();
    let mut seen = BTreeSet::new();
    let mut bridge = current_bridge.cloned();
    let mut ptr = SOURCES.current()?.unwrap_or_default();
    while !ptr.is_null() {
        let op = take(&ptr, &mut seen)?;
        let v = pointed(SOURCES, &ptr)?;
        shape(&v)?;
        ensure!(
            v["identity"] == expected
                && v["initializationId"] == initial["operationId"]
                && v["initializationReceiptSha256"] == initial_hash
                && v["unitStarted"] == false,
            "publication differs from original initialization"
        );
        if has(&v, "loaderTransition") || has(&v, "javaBridgeTransition") {
            let (old, new) = tr::java(&v, has(&v, "loaderTransition"))?;
            if bridge.is_none() {
                bridge = Some(tr::bridge()?);
            }
            ensure!(
                bridge.as_ref() == Some(new),
                "bridge differs from original source history"
            );
            bridge = Some(old.clone());
        }
        if has(&v, "peerTransition") {
            tr::peer(&v)?;
        }
        if has(&v, "materialTransition") {
            tr::material(&v)?;
        }
        if has(&v, "retainedRemoval") {
            let request = REMOVALS.get(op, "intent.json")?;
            let plan = successor(&request)?.context("missing retained successor")?;
            ensure!(
                successor_result(&request, &plan)? == v,
                "changed retained removal receipt"
            );
        }
        let intent = SOURCES.maybe(op, "intent.json")?.unwrap_or_default();
        for k in [
            "installedCoreLoader",
            "javaBridgeTransition",
            "companionTransition",
            "retainedEnrollment",
            "retainedBusiness",
        ] {
            if has(&v, k) || has(&intent, k) {
                ensure!(
                    has(&intent, k) && source_result(&intent, &intent["identity"])? == v,
                    "maintenance intent differs for {k}"
                );
            }
        }
        if has(&v, "retainedEnrollment") {
            tr::summary(
                &v["retainedEnrollment"],
                false,
                has(&v, "installedCoreLoader"),
            )?;
        }
        if has(&v, "retainedBusiness") {
            business::bundle(&v["retainedBusiness"], &intent)?;
        }
        expected = v["previousIdentity"].clone();
        ptr = v["previousPair"].clone();
    }
    ensure!(
        expected == initial["identity"],
        "runtime changed without original maintenance proof"
    );
    Ok(seen)
}
pub fn namespace(expected: Option<&str>, allow_pending: bool) -> Result<(Json, Json)> {
    let desc = profile::descriptor()?;
    profile::validate_dirs(&desc)?;
    let initial = profile::initialization(expected)?;
    state::check_initial(&initial, &desc)?;
    let current = public(IDENTITY)?;
    if let Some(ticket) = SOURCES.pending()? {
        ensure!(
            allow_pending
                && ticket["schemaVersion"] == 1
                && ticket["initializationId"] == initial["operationId"]
                && ticket["initializationReceiptSha256"] == sha(raw(INIT, 0o600)?),
            "source update pending or different installation"
        );
        let op = id(&ticket)?;
        let previous = &ticket["previousIdentity"];
        let incoming = &ticket["identity"];
        for identity in [previous, incoming] {
            tr::only_changes(identity, &desc, &tr::PINS)?;
        }
        ensure!(
            [previous, incoming].contains(&&desc) && [previous, incoming].contains(&&current),
            "identity outside the authorized source transition"
        );
        if has(&ticket, "retainedBusiness") {
            business::bundle(&ticket["retainedBusiness"], &ticket)?;
        }
        let ptr = SOURCES.current()?.unwrap_or_default();
        if ptr == ticket["previousPair"] {
            verify_chain(&initial, previous, Some(&ticket["bridge"]))?;
        } else {
            ensure!(
                ptr["requestId"] == op,
                "pending source lost its original pointer"
            );
            verify_chain(&initial, incoming, None)?;
        }
    } else {
        ensure!(current == desc, "public native identity differs");
        verify_chain(&initial, &desc, None)?;
    }
    Ok((desc, initial))
}
pub fn status(op: &str) -> Result<Json> {
    uuid(op)?;
    if let Some(pending) = SOURCES.pending()? {
        ensure!(
            id(&pending)? == op,
            "retain original native maintenance UUID"
        );
        return Ok(json!({"schemaVersion":1,"requestId":op,"state":"UNKNOWN","replayed":false}));
    }
    let current = pointed(SOURCES, &load(SOURCES.current)?)?;
    ensure!(
        verify_chain(&load(INIT)?, &current["identity"], None)?.contains(op),
        "unpublished source result"
    );
    Ok(
        json!({"schemaVersion":1,"requestId":op,"state":"APPLIED","unitStarted":false,"replayed":false}),
    )
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn pointers_are_unique_bounded_and_authenticated() -> Result<()> {
        let mut seen = BTreeSet::new();
        for _ in 0..256 {
            let op = new_id();
            let ptr = pointer(&op, &json!({"requestId":op}))?;
            take(&ptr, &mut seen)?;
            assert!(take(&ptr, &mut seen).is_err());
        }
        assert!(take(&pointer(&new_id(), &Json::Null)?, &mut seen).is_err());
        Ok(())
    }
    #[test]
    fn incomplete_grants_are_never_valid_transition_shapes() -> Result<()> {
        let identity = json!({"uid":100,"binarySha256":"a"});
        let ticket = json!({"requestId":new_id(),"identity":identity,"previousIdentity":identity,"state":{"file":1}});
        let mut value = source_result(&ticket, &identity)?;
        shape(&value)?;
        value["materialTransition"] = json!({});
        assert!(shape(&value).is_err());
        value["peerTransition"] = json!({});
        shape(&value)?;
        value["identity"]["uid"] = json!(101);
        assert!(shape(&value).is_err());
        Ok(())
    }
}
