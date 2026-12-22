// SPDX-License-Identifier: EPL-2.0
//! Local rebind and same-center certificate renewal are distinct actions.
//! The operator never delegates a network writer when changing centers.
use super::*;
use credentials::{Bundle, Credentials, fingerprint};
use token::Token;
fn current(expected: u64, name: &str) -> Result<Settings> {
    operator(name)?;
    let map = auth::check(true)?;
    ensure!(
        bounded_generation(value(&map, GENERATION)?)? == expected,
        "gateway binding changed"
    );
    writer::stopped()?;
    check_dir(DIR, 0, 0, 0o700)?;
    Ok(map)
}
pub fn register(key: &Path, generation: u64, name: &str) -> Result<()> {
    let map = current(generation, name)?;
    let new = public_key(key)?;
    if exists(SIGNER)? {
        ensure!(
            public_key(Path::new(SIGNER))? == new,
            "explicit signer rotation required"
        );
        return Ok(());
    }
    let base = data("transfer-signer-registrations");
    mkdir(&base)?;
    let path = base.join(format!("generation-{generation}.json"));
    ensure!(
        !exists(&path)? && !exists(etc(".transfer-signer.pem.registering"))?,
        "retained signer registration"
    );
    let receipt = json!({"schema":"yofc.agent.transfer-signer-registration.v1","gatewayId":map[ID],"bindingGeneration":generation,"signerSha256":sha(&new),"operator":name});
    publish(SIGNER, &new, 0, 0, 0o644, false)?;
    ensure!(public_key(Path::new(SIGNER))? == new, "signer changed");
    create(path, encode(&receipt)?)?;
    auth::check(true)?;
    Ok(())
}
pub fn signer(key: &Path, generation: u64, name: &str, authorization: &Path) -> Result<()> {
    let map = current(generation, name)?;
    let old = public_key(Path::new(SIGNER))?;
    let new = public_key(key)?;
    let from = sha(spki(&old)?);
    let to = sha(spki(&new)?);
    ensure!(from != to, "unchanged signer");
    let claims = json!({"schema":"yofc.agent.transfer-signer-rotation.v1","gatewayId":map[ID],"bindingGeneration":generation,
        "fromSignerSpkiSha256":from,"toSignerSpkiSha256":to,"operator":name});
    let token = Token::read(authorization, token::ROTATE, &claims)?;
    ensure!(token.signer == old, "signer changed during review");
    let base = data("transfer-signer-rotations");
    mkdir(&base)?;
    let dir = base.join(format!("generation-{generation}"));
    ensure!(
        !exists(&dir)? && !exists(etc(".transfer-signer.pem.rotating"))?,
        "retain earlier rotation receipt"
    );
    let mut usage = claims.clone();
    usage["schema"] = json!("yofc.agent.transfer-signer-rotation-use.v1");
    token.consume(&base.join("uses"), usage)?;
    mkdir(&dir)?;
    publish(
        dir.join("old-transfer-signer.pem"),
        &old,
        0,
        0,
        0o644,
        false,
    )?;
    create(dir.join("authorization-token"), &*token.raw)?;
    let mut receipt = claims;
    receipt["fromSignerSha256"] = json!(sha(&old));
    receipt["toSignerSha256"] = json!(sha(&new));
    receipt["rotationId"] = json!(token.id()?);
    receipt["tokenExpiresAtUnixMs"] = token.claims["expiresAtUnixMs"].clone();
    publish(SIGNER, &new, 0, 0, 0o644, true)?;
    ensure!(public_key(Path::new(SIGNER))? == new, "signer changed");
    create(dir.join("receipt.json"), encode(&receipt)?)?;
    auth::check(true)?;
    Ok(())
}
pub fn certificate(cert: Vec<u8>, key: Zeroizing<Vec<u8>>, name: &str) -> Result<()> {
    operator(name)?;
    writer::stopped()?;
    let map = auth::check(true)?;
    value(&map, ID)?;
    let material = Credentials {
        ca: private(TRUST)?,
        cert,
        key,
    };
    material.verify()?;
    let old = private(CERT)?;
    let before = fingerprint(&old)?;
    let after = fingerprint(&material.cert)?;
    ensure!(before != after, "unchanged client certificate");
    let base = data("certificate-rotations");
    mkdir(&base)?;
    let n = names(&base)?
        .iter()
        .filter_map(|s| {
            s.parse::<u32>()
                .ok()
                .filter(|v| *v > 0 && v.to_string() == *s)
        })
        .max()
        .unwrap_or(0)
        .checked_add(1)
        .context("rotation count exceeded")?;
    let dir = base.join(n.to_string());
    mkdir(&dir)?;
    let receipt = json!({"schema":"yofc.agent.client-certificate-rotation.v1","gatewayId":map[ID],"bindingGeneration":map[GENERATION],
        "consoleEndpoint":map[END],"oldClientCertificateSha256":before,"newClientCertificateSha256":after,"operator":name,"rotatedAtUnixMs":SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis()});
    create(dir.join("agent.pem"), old)?;
    create(dir.join("agent.key"), &*Zeroizing::new(private(KEY)?))?;
    create(dir.join("receipt.json"), encode(&receipt)?)?;
    create(TRANSFERRING, encode(&receipt)?)?;
    put(CERT, &material.cert)?;
    put(KEY, &*material.key)?;
    remove(TRANSFERRING)?;
    auth::check(true)?;
    Ok(())
}
pub fn bundle(bundle: Bundle, name: &str) -> Result<()> {
    let map = auth::check(false)?;
    let v = &bundle.manifest;
    ensure!(
        v["purpose"] == "rotation"
            && v["gatewayId"] == value(&map, ID)?
            && v["previousCertificateSha256"] == fingerprint(&private(CERT)?)?
            && v["certificateFingerprint"] != v["previousCertificateSha256"],
        "rotation does not match installed certificate"
    );
    certificate(bundle.credentials.cert, bundle.credentials.key, name)
}
pub fn transfer(
    endpoint: &str,
    id: &str,
    material: Credentials,
    generation: u64,
    name: &str,
    authorization: Option<&Path>,
) -> Result<()> {
    let map = current(generation, name)?;
    let next = generation.checked_add(1).context("generation exhausted")?;
    let mut target = identity(endpoint, id, &next.to_string())?;
    material.verify()?;
    let ca = fingerprint(&material.ca)?;
    let cert = fingerprint(&material.cert)?;
    let previous = fingerprint(&private(CERT)?)?;
    for k in [
        LOCAL,
        "AGENT_KURA_NETWORK_INTERFACES",
        "AGENT_KURA_ENROLLMENT_DIR",
        "AGENT_KURA_ENROLLMENT_READER_SOCKET",
    ] {
        if let Some(v) = map.get(k) {
            target.insert(k.into(), v.clone());
        }
    }
    let mut receipt = json!({"schema":"yofc.agent.local-rebind.v1","fromEndpoint":map[END],"fromGatewayId":map[ID],"fromBindingGeneration":generation,
        "toEndpoint":endpoint,"toGatewayId":id,"toBindingGeneration":next,"newClientCertificateSha256":cert,"oldClientCertificateSha256":previous,
        "operator":name,"authorization":"gateway-local-operator"});
    let base = data("transfers");
    let dir = base.join(next.to_string());
    ensure!(!exists(&dir)?, "earlier transfer backup exists");
    if let Some(path) = authorization {
        let token = Token::read(
            path,
            token::TRANSFER,
            &json!({"schema":"yofc.agent.transfer.v1","gatewayId":map[ID],"fromBindingGeneration":generation,"toBindingGeneration":next,
            "newEndpoint":endpoint,"newGatewayId":id,"newClientCertificateSha256":cert,"newClientCaSha256":ca}),
        )?;
        token.active(&map)?;
        ensure!(
            current(generation, name)? == map,
            "gateway changed during revocation check"
        );
        token.consume(&data("transfer-token-uses"),json!({"schema":"yofc.agent.transfer-token-use.v1","fromGatewayId":map[ID],"fromBindingGeneration":generation,
            "toGatewayId":id,"toBindingGeneration":next,"newEndpoint":endpoint,"newClientCertificateSha256":cert,"newClientCaSha256":ca,"operator":name}))?;
        receipt["schema"] = json!("yofc.agent.signed-transfer.v1");
        receipt["authorization"] = json!("original-center-signed-transfer");
        receipt["transferId"] = json!(token.id()?);
        receipt["tokenExpiresAtUnixMs"] = token.claims["expiresAtUnixMs"].clone();
    }
    mkdir(&base)?;
    mkdir(&dir)?;
    for item in ["agent.env", "ca.pem", "agent.pem", "agent.key"] {
        create(dir.join(item), &*Zeroizing::new(private(etc(item))?))?;
    }
    create(dir.join("receipt.json"), encode(&receipt)?)?;
    create(TRANSFERRING, encode(&receipt)?)?;
    put(TRUST, &material.ca)?;
    put(CERT, &material.cert)?;
    put(KEY, &*material.key)?;
    put(SETTINGS, serialize(&target))?;
    remove(TRANSFERRING)?;
    host::ctl(&["daemon-reload"])?;
    auth::check(true)?;
    Ok(())
}
