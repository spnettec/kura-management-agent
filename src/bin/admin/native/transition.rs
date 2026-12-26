// SPDX-License-Identifier: EPL-2.0
//! A package change may rotate code pins. It cannot confer a new right,
//! change a UID, or silently move an authorization to another installation.
use super::*;
pub const PINS: [&str; 3] = ["unitSha256", "binarySha256", "sourceManifestSha256"];
pub const CONTROLS: [&str; 4] = ["preinst", "postinst", "prerm", "postrm"];
pub const COMPANIONS: [&str; 2] = ["kura-core", "kura-networking"];
pub const KEY: &str = "/etc/kura/credentials/kura_encryption_key";
pub const OLD_NET: &str = "eb1079ba9bc662b196ef873cfc860cc1b53ab3b50813c2ee4437352c4cd65b18";
pub const PREV_NET: &str = "06589b8dede5926f63d760ec0a94a51aa6ef6ce6ddffee1c78dfcf978ec30473";
pub const NET: &str = "dd9d53c293cc833747dd454188c47e9b0f10a4eca0eb8ebc23c0025a6532a2bf";
pub const NET_PINS: [&str; 3] = [OLD_NET, PREV_NET, NET];
pub const PUBLIC_FIELDS: [&str; 11] = [
    "schemaVersion",
    "profile",
    "requestId",
    "initializationId",
    "nativeIdentitySha256",
    "controlGid",
    "kuraUid",
    "kuraGid",
    "coreUnitSha256",
    "coreLoaderSha256",
    "javaBridgeMetadataSha256",
];

pub fn only_changes(a: &Json, b: &Json, mutable: &[&str]) -> Result<()> {
    ensure!(
        same_keys(a, b)?
            && object(a)?
                .iter()
                .all(|(k, v)| mutable.contains(&k.as_str()) || &b[k] == v),
        "operation changes original authority"
    );
    Ok(())
}
pub fn pins(desc: &Json) -> Result<Json> {
    let mut v = json!({});
    for name in PINS {
        assert_digest(desc, name)?;
        v[name] = desc[name].clone();
    }
    Ok(v)
}
pub fn root() -> Result<Json> {
    let m = fs::metadata("/")?;
    let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id")?;
    Ok(json!({"device":m.dev(),"inode":m.ino(),"boot":uuid(boot.trim())?}))
}
pub fn root_proof(root: &Json) -> Result<()> {
    keys(root, &["device", "inode", "boot"])?;
    for name in ["device", "inode"] {
        ensure!(
            root[name].as_u64().is_some_and(|v| v > 0),
            "invalid Root identity"
        );
    }
    valid_id(root, "boot")
}
pub fn valid_version(name: &str) -> bool {
    name.as_bytes().first().is_some_and(u8::is_ascii_digit)
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b".+:~-".contains(&c))
}
pub fn package(pin: &Json) -> Result<()> {
    keys(pin, &["sha256", "previousVersion", "version", "controls"])?;
    assert_digest(pin, "sha256")?;
    for k in ["previousVersion", "version"] {
        ensure!(valid_version(field(pin, k)?), "invalid package version");
    }
    ensure!(
        pin["previousVersion"] != pin["version"],
        "a different package version is required"
    );
    keys(&pin["controls"], &CONTROLS)?;
    for k in CONTROLS {
        assert_digest(&pin["controls"], k)?;
    }
    Ok(())
}
pub fn core_proof(core: &Json) -> Result<()> {
    keys(
        core,
        &["root", "version", "home", "unitSha256", "lastStarted"],
    )?;
    root_proof(&core["root"])?;
    assert_digest(core, "unitSha256")?;
    ensure!(
        valid_version(field(core, "version")?)
            && core["lastStarted"].is_u64()
            && regex::Regex::new(r"^/opt/eclipse/kura_[A-Za-z0-9.+~_-]+_linux$")?
                .is_match(field(core, "home")?),
        "unrecognized Core release"
    );
    Ok(())
}
pub fn bridge_data(raw: &[u8], jar: &str) -> Result<Json> {
    let v = decode(raw)?;
    keys(
        &v,
        &[
            "symbolicName",
            "version",
            "path",
            "sha256",
            "coreLoaderProtocol",
            "coreLoaderSha256",
        ],
    )?;
    assert_digest(&v, "coreLoaderSha256")?;
    assert_digest(&v, "sha256")?;
    ensure!(
        v["path"] == host::BRIDGE
            && v["symbolicName"] == "org.eclipse.kura.management.bridge"
            && v["coreLoaderProtocol"] == 1
            && v["sha256"] == jar,
        "unexpected Java bridge binding"
    );
    Ok(json!({"metadataSha256":sha(raw),"jarSha256":jar,"coreLoaderSha256":v["coreLoaderSha256"]}))
}
pub fn bridge() -> Result<Json> {
    bridge_data(
        &host::asset(JAVA, 0o644, 65536)?,
        &sha(host::asset(host::BRIDGE, 0o644, 16 * 1024 * 1024)?),
    )
}
pub fn java(v: &Json, loader: bool) -> Result<(&Json, &Json)> {
    let key = if loader {
        "loaderTransition"
    } else {
        "javaBridgeTransition"
    };
    let t = &v[key];
    if loader {
        keys(t, &["previous", "incoming"])?
    } else {
        keys(t, &["previous", "incoming", "core"])?;
        core_proof(&t["core"])?;
    }
    let (prev, next) = (&t["previous"], &t["incoming"]);
    for side in [prev, next] {
        let fields = ["metadataSha256", "jarSha256", "coreLoaderSha256"];
        keys(side, &fields)?;
        for f in fields {
            assert_digest(side, f)?;
        }
    }
    ensure!(
        (prev["jarSha256"] == next["jarSha256"]) == loader
            && (prev["coreLoaderSha256"] != next["coreLoaderSha256"]) == loader
            && prev["metadataSha256"] != next["metadataSha256"]
            && (!has(v, "bridge") || &v["bridge"] == prev),
        "Core loader and Java adapter may not change together"
    );
    Ok((prev, next))
}
pub fn private_material(public: &Json) -> Result<Vec<u8>> {
    let fields = [
        "schemaVersion",
        "requestId",
        "agentUid",
        "agentGid",
        "readerGid",
        "sourceUid",
        "sourceRoot",
        "upstreamSocket",
        "socket",
        "publisherPairSha256",
        "relayPairSha256",
    ];
    matches_fields(
        public,
        &fields,
        &[&[
            "profile",
            "peerAuthorizationId",
            "nativeIdentitySha256",
            "relayGrantSha256",
            "remoteEnabled",
        ]],
    )?;
    ensure!(
        public["profile"] == "staged-enrollment-reader-v1" && public["remoteEnabled"] == false,
        "invalid material authority"
    );
    valid_id(public, "peerAuthorizationId")?;
    assert_digest(public, "nativeIdentitySha256")?;
    assert_digest(public, "relayGrantSha256")?;
    let mut grant = json!({"operator":"local-root"});
    for f in fields {
        grant[f] = public[f].clone();
    }
    let bytes = encode(&grant)?;
    grant::relay(&bytes)?;
    Ok(bytes)
}
pub fn lineage(report: &Json) -> Result<()> {
    keys(report, &["schemaVersion", "candidates", "renewals"])?;
    ensure!(
        report["schemaVersion"] == 1
            && report["candidates"]
                .as_array()
                .is_some_and(|l| !l.is_empty())
            && report["renewals"].is_object(),
        "invalid enrollment lineage"
    );
    Ok(())
}
pub fn summary(value: &Json, allow_renewed: bool, retain: bool) -> Result<()> {
    let fields = [
        "schemaVersion",
        "requestId",
        "candidateId",
        "identityReceiptSha256",
        "stageSha256",
        "coreContextSha256",
        "bindingGeneration",
    ];
    let generation = value["bindingGeneration"]
        .as_i64()
        .context("missing enrollment generation")?;
    ensure!(
        value["schemaVersion"] == 1
            && generation >= 1
            && (generation == 1 || allow_renewed || retain),
        "invalid retained enrollment summary"
    );
    if retain && generation > 1 {
        matches_fields(value, &fields, &[&["renewalLineage"]])?;
        lineage(&value["renewalLineage"])?;
    } else {
        keys(value, &fields)?;
    }
    id(value)?;
    valid_id(value, "candidateId")?;
    for key in ["identityReceiptSha256", "stageSha256", "coreContextSha256"] {
        assert_digest(value, key)?;
    }
    Ok(())
}
fn companion(v: &Json, previous: &Json, incoming: &Json) -> Result<()> {
    let proof = &v["companionTransition"];
    let required = ["packages", "root", "keySha256"];
    let optional = ["material", "enrollment", "remoteSwitchAuthorizationId"];
    ensure!(
        required.iter().all(|k| has(proof, k))
            && object(proof)?
                .keys()
                .all(|k| required.contains(&k.as_str()) || optional.contains(&k.as_str()))
            && v["identity"] == v["previousIdentity"]
            && !has(v, "materialTransition")
            && previous["schemaVersion"] == 2
            && NET_PINS.contains(&field(previous, "coreNetworkingDropInSha256")?)
            && incoming["coreNetworkingDropInSha256"] == NET
            && (previous["coreNetworkingDropInSha256"] != OLD_NET
                || previous["coreUnitSha256"] != incoming["coreUnitSha256"]),
        "invalid companion transition"
    );
    for item in [previous, incoming] {
        assert_digest(item, "coreUnitSha256")?;
    }
    assert_digest(proof, "keySha256")?;
    root_proof(&proof["root"])?;
    if has(proof, "remoteSwitchAuthorizationId") {
        valid_id(proof, "remoteSwitchAuthorizationId")?;
    }
    if let Some(material) = proof.get("material") {
        keys(
            material,
            &[
                "authorizationResultSha256",
                "publicSha256",
                "relayGrantSha256",
                "requestId",
            ],
        )?;
        id(material)?;
        for k in [
            "authorizationResultSha256",
            "publicSha256",
            "relayGrantSha256",
        ] {
            assert_digest(material, k)?;
        }
    }
    if let Some(enrollment) = proof.get("enrollment") {
        ensure!(
            has(proof, "material") && !has(proof, "remoteSwitchAuthorizationId"),
            "invalid retained companion authority"
        );
        matches_fields(enrollment, &["binding", "journal"], &[&[], &["coreData"]])?;
        if has(enrollment, "coreData") {
            ensure!(
                regex::Regex::new(r"^/opt/eclipse/kura_[A-Za-z0-9.+~_-]+_linux/data$")?
                    .is_match(field(enrollment, "coreData")?),
                "invalid Core data"
            );
        }
        summary(&enrollment["binding"], false, false)?;
        business::report(
            &enrollment["journal"],
            &v["identity"],
            field(v, "initializationId")?,
            v.get("state"),
        )?;
    }
    let packages = &proof["packages"];
    keys(packages, &COMPANIONS)?;
    for name in COMPANIONS {
        package(&packages[name])?;
    }
    ensure!(
        v["packageSha256"] == hash(packages)?,
        "companion package set changed"
    );
    Ok(())
}
fn installed_loader(v: &Json, previous: &Json, incoming: &Json) -> Result<()> {
    let (old, new) = java(v, true)?;
    let proof = &v["installedCoreLoader"];
    keys(proof, &["core", "package", "keySha256", "journalKeySha256"])?;
    assert_digest(proof, "keySha256")?;
    assert_digest(proof, "journalKeySha256")?;
    let core = &proof["core"];
    core_proof(core)?;
    package(&proof["package"])?;
    ensure!(
        core["unitSha256"] == previous["coreUnitSha256"]
            && proof["package"]["previousVersion"] == core["version"],
        "invalid installed Core proof"
    );
    for (peer, bridge) in [(previous, old), (incoming, new)] {
        ensure!(
            peer["coreLoaderSha256"] == bridge["coreLoaderSha256"]
                && peer["javaBridgeMetadataSha256"] == bridge["metadataSha256"],
            "different installed Core or Java binding"
        );
    }
    Ok(())
}
fn authorization(t: &Json) -> Result<&str> {
    keys(
        t,
        &[
            "authorizationId",
            "authorizationResultSha256",
            "previous",
            "incoming",
        ],
    )?;
    assert_digest(t, "authorizationResultSha256")?;
    uuid(field(t, "authorizationId")?)
}
pub fn peer(v: &Json) -> Result<&Json> {
    let t = &v["peerTransition"];
    let op = authorization(t)?;
    let previous = &t["previous"];
    let incoming = &t["incoming"];
    let is_companion = has(v, "companionTransition");
    let installed = has(v, "installedCoreLoader");
    ensure!(
        has(v, "loaderTransition") == installed && !(installed && is_companion),
        "unexpected loader scope"
    );
    if previous["schemaVersion"] == 2 {
        matches_fields(previous, &PUBLIC_FIELDS, &[&["coreNetworkingDropInSha256"]])?;
    } else {
        keys(previous, &PUBLIC_FIELDS)?;
    }
    let mut mutable = if is_companion {
        vec!["coreUnitSha256", "coreNetworkingDropInSha256"]
    } else {
        vec!["nativeIdentitySha256"]
    };
    if installed {
        mutable.extend(["coreLoaderSha256", "javaBridgeMetadataSha256"]);
    }
    if has(v, "javaBridgeTransition") {
        ensure!(
            !installed && !is_companion && !has(v, "materialTransition"),
            "unexpected paired Java bridge scope"
        );
        let (old, new) = java(v, false)?;
        ensure!(
            v["javaBridgeTransition"]["core"]["unitSha256"] == previous["coreUnitSha256"],
            "different stopped Core unit"
        );
        for (peer, bridge) in [(previous, old), (incoming, new)] {
            ensure!(
                peer["coreLoaderSha256"] == bridge["coreLoaderSha256"]
                    && peer["javaBridgeMetadataSha256"] == bridge["metadataSha256"],
                "different paired Java binding"
            );
        }
        mutable.push("javaBridgeMetadataSha256");
    }
    only_changes(previous, incoming, &mutable)?;
    ensure!(
        previous["requestId"] == op
            && previous["initializationId"] == v["initializationId"]
            && previous["nativeIdentitySha256"] == hash(&v["previousIdentity"])?
            && incoming["nativeIdentitySha256"] == hash(&v["identity"])?
            && (is_companion
                || installed
                || previous["nativeIdentitySha256"] != incoming["nativeIdentitySha256"]),
        "changed local Kura authorization"
    );
    if is_companion {
        companion(v, previous, incoming)?;
    }
    if installed {
        installed_loader(v, previous, incoming)?;
    }
    Ok(t)
}
pub fn material(v: &Json) -> Result<&Json> {
    let t = &v["materialTransition"];
    let op = authorization(t)?;
    let peer = peer(v)?;
    let (a, b) = (&t["previous"], &t["incoming"]);
    only_changes(
        a,
        b,
        &[
            "nativeIdentitySha256",
            "publisherPairSha256",
            "relayPairSha256",
            "relayGrantSha256",
        ],
    )?;
    for (public, identity) in [(a, &v["previousIdentity"]), (b, &v["identity"])] {
        ensure!(
            public["requestId"] == op
                && public["peerAuthorizationId"] == peer["authorizationId"]
                && public["nativeIdentitySha256"] == hash(identity)?
                && public["agentUid"] == identity["uid"]
                && public["agentGid"] == identity["gid"]
                && public["readerGid"] == identity["readerGid"]
                && public["sourceUid"] == peer["previous"]["kuraUid"]
                && public["relayGrantSha256"] == sha(private_material(public)?),
            "material transition changed authority"
        );
    }
    ensure!(
        has(v, "installedCoreLoader") || a["nativeIdentitySha256"] != b["nativeIdentitySha256"],
        "expected an actual material release transition"
    );
    Ok(t)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn code_only_changes_cannot_rotate_owners() {
        let a = json!({"uid":3,"binarySha256":sha("one")});
        let mut b = a.clone();
        b["binarySha256"] = json!(sha("two"));
        only_changes(&a, &b, &PINS).unwrap();
        b["uid"] = json!(4);
        assert!(only_changes(&a, &b, &PINS).is_err());
        b["uid"] = json!(3);
        b["remoteEnabled"] = json!(true);
        assert!(only_changes(&a, &b, &PINS).is_err());
    }
    #[test]
    fn paired_bridge_update_binds_both_metadata_pins_without_changing_authority() {
        let init = new_id();
        let op = new_id();
        let old = json!({"uid":10,"binarySha256":sha("one")});
        let new = json!({"uid":10,"binarySha256":sha("two")});
        let bridge = |tag: &str| json!({"metadataSha256":sha(tag),"jarSha256":sha(format!("jar-{tag}")),"coreLoaderSha256":sha("loader")});
        let grant = |tag: &str, desc: &Json| {
            json!({
                "schemaVersion":1,"profile":"local-kura-v1","requestId":op,"initializationId":init,
                "nativeIdentitySha256":hash(desc).unwrap(),"controlGid":11,"kuraUid":12,"kuraGid":13,
                "coreUnitSha256":sha("unit"),"coreLoaderSha256":sha("loader"),"javaBridgeMetadataSha256":sha(tag)
            })
        };
        let v = json!({
            "initializationId":init,"previousIdentity":old,"identity":new,
            "peerTransition":{"authorizationId":op,"authorizationResultSha256":sha("original"),
                "previous":grant("a",&old),"incoming":grant("b",&new)},
            "javaBridgeTransition":{"previous":bridge("a"),"incoming":bridge("b"),
                "core":{"root":{"device":1,"inode":2,"boot":new_id()},"unitSha256":sha("unit"),
                    "lastStarted":123,"home":"/opt/eclipse/kura_6.0.0_linux","version":"6.0.0-1"}}
        });
        peer(&v).unwrap();
        for path in [
            "/peerTransition/previous/javaBridgeMetadataSha256",
            "/peerTransition/incoming/javaBridgeMetadataSha256",
            "/peerTransition/incoming/kuraUid",
            "/javaBridgeTransition/core/unitSha256",
            "/javaBridgeTransition/incoming/coreLoaderSha256",
        ] {
            let mut altered = v.clone();
            *altered.pointer_mut(path).unwrap() = json!(sha("other"));
            assert!(peer(&altered).is_err(), "{path}");
        }
        for key in [
            "materialTransition",
            "companionTransition",
            "installedCoreLoader",
        ] {
            let mut altered = v.clone();
            altered[key] = json!({});
            assert!(peer(&altered).is_err());
        }
    }
    #[test]
    fn loader_update_keeps_original_jar() {
        let a = json!({"metadataSha256":sha("meta"),"jarSha256":sha("jar"),"coreLoaderSha256":sha("loader")});
        let mut b = a.clone();
        b["metadataSha256"] = json!(sha("new"));
        b["coreLoaderSha256"] = json!(sha("new-loader"));
        let mut v = json!({"loaderTransition":{"previous":a,"incoming":b}});
        java(&v, true).unwrap();
        v["loaderTransition"]["incoming"]["jarSha256"] = json!(sha("other"));
        assert!(java(&v, true).is_err());
    }
    #[test]
    fn renewal_requires_reviewed_chain() {
        let mut s = json!({"schemaVersion":1,"requestId":new_id(),"candidateId":new_id(),"identityReceiptSha256":sha("a"),"stageSha256":sha("b"),"coreContextSha256":sha("c"),"bindingGeneration":2});
        assert!(summary(&s, false, false).is_err());
        assert!(summary(&s, false, true).is_err());
        s["renewalLineage"] = json!({"schemaVersion":1,"candidates":["old","new"],"renewals":{}});
        summary(&s, false, true).unwrap();
    }
}
