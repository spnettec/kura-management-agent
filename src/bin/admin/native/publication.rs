// SPDX-License-Identifier: EPL-2.0
//! Common two-phase publication for Agent, Core and Networking maintenance.
use super::*;
use transition as tr;
pub fn bind(
    ticket: &mut Json,
    local: &Json,
    material: Option<&Json>,
    incoming: &Json,
) -> Result<()> {
    let (_, digest) = history::peer_original()?;
    let identity = hash(&ticket["identity"])?;
    let mut peer = local.clone();
    peer["nativeIdentitySha256"] = json!(identity);
    let loader = has(ticket, "installedCoreLoader");
    if loader || has(ticket, "javaBridgeTransition") {
        let bridge = tr::java(ticket, loader)?.1;
        peer["coreLoaderSha256"] = bridge["coreLoaderSha256"].clone();
        peer["javaBridgeMetadataSha256"] = bridge["metadataSha256"].clone();
    }
    ticket["peerTransition"] = json!({"authorizationId":id(local)?,"authorizationResultSha256":digest,"previous":local,"incoming":peer});
    tr::peer(ticket)?;
    if let Some(previous) = material {
        let (_, digest) = history::material_original()?;
        let mut public = previous.clone();
        for k in ["publisherPairSha256", "relayPairSha256"] {
            public[k] = incoming[k].clone();
        }
        public["nativeIdentitySha256"] = json!(identity);
        public["relayGrantSha256"] = json!(sha(tr::private_material(&public)?));
        ticket["materialTransition"] = json!({"authorizationId":id(previous)?,"authorizationResultSha256":digest,"previous":previous,"incoming":public});
        tr::material(ticket)?;
    }
    Ok(())
}
pub fn local(ticket: &Json, desc: &Json, publishing: bool, loader: bool) -> Result<Json> {
    let t = tr::peer(ticket)?;
    let (original, digest) = history::peer_original()?;
    host::stopped(CORE)?;
    let mut allowed = vec![t["previous"].clone()];
    if publishing {
        allowed.push(t["incoming"].clone());
    }
    ensure!(
        allowed.contains(&public(PEER)?),
        "local peer changed during source maintenance"
    );
    // dpkg has installed the new bridge but the public identity still
    // belongs to the previous cohort until publish(). Verify the staged
    // metadata against the ticket without accepting a mixed on-disk peer.
    let bridge = if loader || (publishing && has(ticket, "javaBridgeTransition")) {
        let new = tr::java(ticket, loader)?.1;
        if !loader {
            ensure!(
                tr::bridge()? == *new,
                "installed Java bridge differs from intent"
            );
        }
        for v in &mut allowed {
            v["coreLoaderSha256"] = new["coreLoaderSha256"].clone();
            v["javaBridgeMetadataSha256"] = new["metadataSha256"].clone();
        }
        new.clone()
    } else {
        tr::bridge()?
    };
    let context = core::peer(
        desc,
        &bridge,
        field(t, "authorizationId")?,
        field(ticket, "initializationId")?,
        false,
    )?;
    ensure!(
        digest == t["authorizationResultSha256"]
            && id(&original)? == t["authorizationId"]
            && allowed.contains(&context)
            && core::members(desc)? == ["kurad"],
        "local authority changed during maintenance"
    );
    approval::verify_env(desc, &original, false)?;
    Ok(context)
}
pub fn material(ticket: &Json, desc: &Json, local: &Json, publishing: bool) -> Result<()> {
    let update = tr::material(ticket)?;
    let (original, digest) = history::material_original()?;
    history::authority(
        MATERIAL,
        &original,
        &digest,
        &update["previous"],
        &ticket["previousPair"],
    )?;
    let mut allowed = vec![&update["previous"]];
    if publishing {
        allowed.push(&update["incoming"]);
    }
    let current = raw(MATERIAL.public, 0o644)?;
    let private = raw(RELAY, 0o600)?;
    enrollment::stopped(local, has(ticket, "retainedEnrollment"))?;
    let (context, _) = approval::material_context(desc, field(update, "authorizationId")?, local)?;
    let mut valid_public = false;
    let mut valid_private = false;
    for v in &allowed {
        valid_public |= encode(v)? == current;
        valid_private |= tr::private_material(v)? == private;
    }
    ensure!(
        digest == update["authorizationResultSha256"]
            && id(&original)? == update["authorizationId"]
            && valid_private
            && valid_public
            && allowed.contains(&&context),
        "material changed during source maintenance"
    );
    Ok(())
}
pub fn publish(ticket: &Json, desc: &Json) -> Result<Json> {
    let op = id(ticket)?;
    let result = history::source_result(ticket, desc)?;
    let current = public(IDENTITY)?;
    ensure!(
        current == ticket["previousIdentity"] || current == *desc,
        "public native identity changed"
    );
    if current != *desc {
        replace_json(IDENTITY, desc, 0o644)?;
    }
    SOURCES.write(op, "result.json", &result)?;
    let ptr = history::pointer(op, &result)?;
    let current = SOURCES.current()?.unwrap_or_default();
    let companion = has(ticket, "companionTransition");
    ensure!(
        current == ticket["previousPair"] || current == ptr,
        "source publication pointer changed"
    );
    if current != ptr {
        replace_inner(Path::new(SOURCES.current), &encode(&ptr)?, 0o600, companion)?;
    }
    if let Some(incoming) = ticket.get("peerTransition").map(|v| &v["incoming"])
        && public(PEER)? != *incoming
    {
        replace_inner(Path::new(PEER), &encode(incoming)?, 0o644, companion)?;
    }
    if let Some(v) = ticket.get("materialTransition") {
        let public = &v["incoming"];
        replace(RELAY, tr::private_material(public)?, 0o600)?;
        replace_json(MATERIAL.public, public, 0o644)?;
    }
    if !companion {
        remove_mask(has(ticket, "installedCoreLoader"))?;
    }
    remove(PENDING)?;
    approval::check(false)?;
    history::status(op)
}
