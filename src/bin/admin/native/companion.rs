// SPDX-License-Identifier: EPL-2.0
//! Joint Core and Networking maintenance. Preserve the Agent identity and
//! limit the incoming unit to a subset of the previously granted capabilities.
use super::*;
use loader::Deb;
use transition as tr;

fn capabilities(data: &[u8]) -> Result<[BTreeSet<String>; 2]> {
    let mut in_service = false;
    let mut rows: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for line in std::str::from_utf8(data)?.lines().map(str::trim) {
        if line.starts_with('[') {
            in_service = line == "[Service]";
        } else if in_service
            && !line.starts_with(['#', ';'])
            && let Some((key, value)) = line.split_once('=')
        {
            rows.entry(key).or_default().push(value);
        }
    }
    for (key, value) in [
        ("User", "kurad"),
        ("Group", "kurad"),
        ("NoNewPrivileges", "yes"),
        (
            "ExecStart",
            "/bin/sh /opt/eclipse/kura/bin/start_kura_background.sh",
        ),
    ] {
        ensure!(
            rows.get(key).is_some_and(|v| v == &[value]),
            "unexpected Core unit contract for {key}"
        );
    }
    let parse = |name: &str| -> Result<BTreeSet<String>> {
        let values = rows.get(name).context("missing capability declaration")?;
        ensure!(values.len() == 1, "ambiguous capabilities");
        let caps = values[0]
            .split_whitespace()
            .map(str::to_owned)
            .collect::<BTreeSet<_>>();
        ensure!(
            caps.iter().all(|cap| cap.starts_with("cap_")
                && cap.len() > 4
                && cap
                    .bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_')),
            "invalid capabilities"
        );
        Ok(caps)
    };
    let caps = [
        parse("AmbientCapabilities")?,
        parse("CapabilityBoundingSet")?,
    ];
    ensure!(caps[0].is_subset(&caps[1]), "ambient exceeds bounding set");
    Ok(caps)
}
fn pin(local: &Json, op: Option<&str>, enrolled: bool) -> Result<Option<Json>> {
    let Some(op) = op else {
        ensure!(
            !enrolled && !approval::has_material()?,
            "name the original material authorization"
        );
        return Ok(None);
    };
    let (original, digest) = history::material_original()?;
    ensure!(
        id(&original)? == uuid(op)?,
        "different material authorization"
    );
    enrollment::stopped(local, enrolled)?;
    Ok(Some(
        json!({"requestId":op,"authorizationResultSha256":digest,"publicSha256":sha(raw(MATERIAL.public,0o644)?),"relayGrantSha256":sha(raw(RELAY,0o600)?)}),
    ))
}
fn material_assets(ticket: &Json, local: &Json, enrolled: bool) -> Result<Vec<String>> {
    let proof = &ticket["companionTransition"];
    let Some(bound) = proof.get("material") else {
        pin(local, None, enrolled)?;
        return Ok(vec![]);
    };
    let op = id(bound)?;
    ensure!(
        pin(local, Some(op), enrolled)?.as_ref() == Some(bound),
        "retained companion material changed"
    );
    let (original, digest) = history::material_original()?;
    let (context, private) = approval::material_context(&ticket["identity"], op, local)?;
    history::authority(
        MATERIAL,
        &original,
        &digest,
        &context,
        &ticket["previousPair"],
    )?;
    ensure!(
        raw(MATERIAL.public, 0o644)? == encode(&context)? && raw(RELAY, 0o600)? == private,
        "retained material differs from companion context"
    );
    let mut paths = vec![
        MATERIAL.public.into(),
        RELAY.into(),
        MATERIAL.current.into(),
    ];
    for name in [
        "intent.json",
        "result.json",
        "published.json",
        "relay-grant.json",
    ] {
        paths.push(MATERIAL.file(op, name)?.to_string_lossy().into());
    }
    Ok(paths)
}
fn snapshot(ticket: &Json, local: &Json, request: Option<&str>) -> Result<(Json, Json)> {
    let desc = &ticket["identity"];
    let proof = &ticket["companionTransition"];
    let enrolled = request.is_some() || has(proof, "enrollment");
    let paths = material_assets(ticket, local, enrolled)?;
    let extra = paths.iter().map(String::as_str).collect::<Vec<_>>();
    if enrolled {
        let report = business::installed(desc, field(ticket, "initializationId")?)?;
        if let Some(expected) = proof.get("enrollment") {
            ensure!(
                expected["journal"] == report,
                "companion business inventory changed"
            );
        }
        let options = enrollment::Options {
            expected: proof["enrollment"].get("binding"),
            report: Some(&report),
            request,
            extra: &extra,
            ..Default::default()
        };
        let (state, binding) = enrollment::snapshot(desc, local, options)?;
        return Ok((state, json!({"binding":binding,"journal":report})));
    }
    let delegation = approval::check_switch(desc, false)?.unwrap_or_default();
    ensure!(
        delegation["requestId"] == proof["remoteSwitchAuthorizationId"],
        "name the original remote-switch authorization"
    );
    let scope = assets::Scope {
        relay: has(proof, "material"),
        ..Default::default()
    };
    Ok((assets::initial(desc, scope, &extra)?, Json::Null))
}
fn state(ticket: &Json, publishing: bool) -> Result<Json> {
    let local = publication::local(ticket, &ticket["identity"], publishing, false)?;
    Ok(snapshot(ticket, &local, None)?.0)
}
pub struct Request<'a> {
    pub init: &'a str,
    pub op: &'a str,
    pub core: Deb<'a>,
    pub networking: Deb<'a>,
    pub material: Option<&'a str>,
    pub enrollment: Option<&'a str>,
    pub switch: Option<&'a str>,
}
impl Request<'_> {
    fn same(&self, ticket: &Json) -> Result<()> {
        let proof = &ticket["companionTransition"];
        ensure!(
            id(ticket)? == self.op
                && ticket["initializationId"] == self.init
                && proof["material"]["requestId"].as_str() == self.material
                && proof["enrollment"]["binding"]["requestId"].as_str() == self.enrollment
                && proof["remoteSwitchAuthorizationId"].as_str() == self.switch
                && proof["packages"]["kura-core"]["sha256"] == self.core.digest
                && proof["packages"]["kura-networking"]["sha256"] == self.networking.digest,
            "preserve original companion request and archives"
        );
        tr::peer(ticket)?;
        Ok(())
    }
    pub fn prepare(&self) -> Result<Json> {
        let op = uuid(self.op)?;
        let init = uuid(self.init)?;
        for id in [self.enrollment, self.material, self.switch]
            .into_iter()
            .flatten()
        {
            uuid(id)?;
        }
        ensure!(
            self.enrollment.is_none() || self.switch.is_none(),
            "enrollment already pins the switch authority"
        );
        let _held = acquire_dpkg()?;
        if let Some(ticket) = SOURCES.pending()? {
            self.same(&ticket)?;
            ensure!(
                ticket["companionTransition"]["root"] == tr::root()?,
                "different companion boot or root"
            );
            if !exists(SOURCES.file(op, "intent.json")?)? {
                ensure!(
                    state(&ticket, false)? == ticket["state"],
                    "interrupted companion state changed"
                );
                SOURCES.create(op)?;
                SOURCES.write(op, "intent.json", &ticket)?;
            }
            return history::status(op);
        }
        if let Some(ticket) = SOURCES.maybe(op, "intent.json")? {
            self.same(&ticket)?;
            return history::status(op);
        }
        let identity = approval::check(false)?;
        ensure!(
            !profile::writes(init)?
                && (self.enrollment.is_some() || transport::check(&identity, false)?.is_none()),
            "existing optional authority requires joint maintenance"
        );
        peer::stopped()?;
        for name in [SOURCES.current, PEER] {
            let path = Path::new(name);
            ensure!(
                !exists(path.with_file_name(format!(
                    ".{}.source-update-new",
                    path.file_name().unwrap().to_string_lossy()
                )))?,
                "resolve original source staging first"
            );
        }
        let local = approval::peer(&identity, false)?.context("original Kura peer required")?;
        ensure!(
            tr::NET_PINS.contains(&field(&local, "coreNetworkingDropInSha256")?),
            "unexpected Networking template"
        );
        let material = pin(&local, self.material, self.enrollment.is_some())?;
        let main = self.core.inspect("kura-core")?;
        let network = self.networking.inspect("kura-networking")?;
        let caps = capabilities(&main.unit)?;
        let prior = capabilities(&raw(core::UNIT_PATH, 0o644)?)?;
        ensure!(
            caps.iter()
                .zip(&prior)
                .all(|(new, old)| new.is_subset(old) && !new.contains("cap_net_raw"))
                && sha(&main.loader) == local["coreLoaderSha256"]
                && sha(&network.unit) == tr::NET,
            "new companion expands capabilities or changes the adapter"
        );
        let packages = json!({"kura-core":main.pin,"kura-networking":network.pin});
        let mut proof =
            json!({"packages":packages,"root":tr::root()?,"keySha256":loader::key_pin()?});
        if let Some(v) = material {
            proof["material"] = v;
        }
        if let Some(s) = self.switch {
            proof["remoteSwitchAuthorizationId"] = json!(s);
        }
        let mut incoming = local.clone();
        incoming["coreUnitSha256"] = json!(sha(&main.unit));
        incoming["coreNetworkingDropInSha256"] = json!(tr::NET);
        let mut ticket = json!({"schemaVersion":1,"requestId":op,"initializationId":init,"initializationReceiptSha256":sha(raw(INIT,0o600)?),
      "previousIdentity":identity,"identity":identity,"previousPair":SOURCES.current()?,"bridge":tr::bridge()?,"packageSha256":hash(&packages)?,
      "companionTransition":proof,"peerTransition":{"authorizationId":id(&local)?,"authorizationResultSha256":history::peer_original()?.1,
         "previous":local,"incoming":incoming}});
        if let Some(request) = self.enrollment {
            let data = enrollment::source(&local)?
                .parent()
                .context("missing data")?
                .to_owned();
            ensure!(
                main.handoff
                    && data
                        .parent()
                        .and_then(Path::file_name)
                        .is_some_and(|s| s == main.home.as_str()),
                "retained enrollment requires same-home data handoff"
            );
            let (state, mut binding) = snapshot(&ticket, &local, Some(request))?;
            binding["coreData"] = json!(data);
            ticket["companionTransition"]["enrollment"] = binding;
            ticket["state"] = state;
        } else {
            ticket["state"] = state(&ticket, false)?;
        }
        tr::peer(&ticket)?;
        approval::install(SOURCES, &ticket)?;
        history::status(op)
    }
}
pub fn complete(ticket: &Json) -> Result<Json> {
    ensure!(
        SOURCES.get(id(ticket)?, "intent.json")? == *ticket,
        "pending companion intent changed"
    );
    let update = tr::peer(ticket)?;
    let proof = &ticket["companionTransition"];
    peer::stopped()?;
    ensure!(
        tr::root()? == proof["root"]
            && loader::key_pin()? == proof["keySha256"]
            && profile::descriptor()? == ticket["identity"]
            && tr::bridge()? == ticket["bridge"],
        "companion maintenance root, key or identity changed"
    );
    for (name, pin) in object(&proof["packages"])? {
        loader::verify_installed(name, pin)?;
    }
    let current = core::peer(
        &ticket["identity"],
        &ticket["bridge"],
        field(update, "authorizationId")?,
        field(ticket, "initializationId")?,
        false,
    )?;
    let mut observed = state(ticket, true)?;
    if let Some(path) = proof["enrollment"]["coreData"].as_str() {
        loader::restore_ctime(
            &proof["root"],
            &proof["packages"]["kura-core"],
            path,
            &ticket["state"][path],
            &mut observed,
        )?;
    }
    ensure!(
        current == update["incoming"] && observed == ticket["state"],
        "installed companions or retained state differ"
    );
    publication::publish(ticket, &ticket["identity"])
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn main_may_not_expand_capabilities_or_change_user() {
        let unit=b"[Service]\nUser=kurad\nGroup=kurad\nNoNewPrivileges=yes\nExecStart=/bin/sh /opt/eclipse/kura/bin/start_kura_background.sh\nAmbientCapabilities=cap_net_admin\nCapabilityBoundingSet=cap_net_admin\n";
        assert!(capabilities(unit).is_ok());
        assert!(capabilities(&[unit.as_slice(), b"User=root\n"].concat()).is_err());
        let modified = String::from_utf8_lossy(unit).replace(
            "CapabilityBoundingSet=cap_net_admin",
            "CapabilityBoundingSet=cap_net_raw",
        );
        assert!(capabilities(modified.as_bytes()).is_err());
    }
}
