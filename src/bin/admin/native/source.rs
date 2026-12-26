// SPDX-License-Identifier: EPL-2.0
//! Code-only Agent maintenance. The incoming, reviewed administrator can
//! authenticate a previous installation without evaluating any of its code.
use super::*;
use assets::Scope;
use candidate::Adapter;
use loader::Deb;
use transition as tr;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    Bare,
    Local,
    Material,
    Enrolled,
    Business,
}
impl Kind {
    fn paired(self) -> bool {
        self != Self::Bare
    }
    fn material(self) -> bool {
        matches!(self, Self::Material | Self::Enrolled | Self::Business)
    }
    fn enrolled(self) -> bool {
        matches!(self, Self::Enrolled | Self::Business)
    }
}
pub const PREPARE: [&str; 9] = [
    "prepare-source-update",
    "prepare-local-kura-source-update",
    "prepare-material-kura-source-update",
    "prepare-enrolled-material-kura-source-update",
    "prepare-retained-business-material-kura-source-update",
    "prepare-installed-core-loader-update",
    "prepare-uninstalled-core-loader-update",
    "prepare-unbound-java-bridge-update",
    "prepare-local-kura-java-bridge-update",
];
struct Update<'a> {
    op: &'a str,
    init: &'a str,
    package: Deb<'a>,
    core: Option<Deb<'a>>,
    preserve: Option<&'a str>,
    adapter: Adapter,
    kind: Kind,
    online: bool,
}
impl<'a> Update<'a> {
    fn parse(action: &str, args: &'a [String]) -> Result<Self> {
        let mut names = vec![
            "--request-id",
            "--initialization-id",
            "--package",
            "--sha256",
        ];
        let flags: &[&str] = if PREPARE[..2].contains(&action)
            || action == "prepare-local-kura-java-bridge-update"
        {
            &["--paired-agent"]
        } else {
            &[]
        };
        if action == PREPARE[5] {
            names.extend(["--core-package", "--core-sha256", "--preserve-enrollment"]);
        }
        let a = Args::parse(args, &names, flags)?;
        a.exact(0)?;
        let (adapter, kind) = match action {
            "prepare-source-update" => (Adapter::Same, Kind::Bare),
            "prepare-local-kura-source-update" => (Adapter::Same, Kind::Local),
            "prepare-material-kura-source-update" => (Adapter::Same, Kind::Material),
            "prepare-enrolled-material-kura-source-update" => (Adapter::Same, Kind::Enrolled),
            "prepare-retained-business-material-kura-source-update" => {
                (Adapter::Same, Kind::Business)
            }
            "prepare-installed-core-loader-update" => (
                Adapter::InstalledLoader,
                if a.has("--preserve-enrollment") {
                    Kind::Business
                } else if approval::has_material()? {
                    Kind::Material
                } else {
                    Kind::Local
                },
            ),
            "prepare-uninstalled-core-loader-update" => (Adapter::Loader, Kind::Bare),
            "prepare-unbound-java-bridge-update" => (Adapter::Java, Kind::Bare),
            "prepare-local-kura-java-bridge-update" => (Adapter::Java, Kind::Local),
            _ => bail!("unknown source action"),
        };
        let core = if adapter == Adapter::InstalledLoader {
            Some(Deb {
                path: Path::new(a.need("--core-package")?),
                digest: a.need("--core-sha256")?,
            })
        } else {
            None
        };
        Ok(Self {
            op: uuid(a.need("--request-id")?)?,
            init: uuid(a.need("--initialization-id")?)?,
            package: Deb {
                path: Path::new(a.need("--package")?),
                digest: a.need("--sha256")?,
            },
            core,
            preserve: a.get("--preserve-enrollment").map(uuid).transpose()?,
            adapter,
            kind,
            online: a.has("--paired-agent"),
        })
    }
    fn replay(&self, ticket: &Json) -> Result<Json> {
        ensure!(
            id(ticket)? == self.op
                && ticket["packageSha256"] == self.package.digest
                && ticket["initializationId"] == self.init
                && !has(ticket, "companionTransition")
                && has(ticket, "installedCoreLoader") == self.core.is_some()
                && has(ticket, "peerTransition") == self.kind.paired()
                && has(ticket, "materialTransition") == self.kind.material()
                && has(ticket, "retainedEnrollment") == self.kind.enrolled()
                && has(ticket, "retainedBusiness") == (self.kind == Kind::Business)
                && has(&ticket["state"], "onlinePairSha256") == self.online
                && has(ticket, "javaBridgeTransition") == (self.adapter == Adapter::Java)
                && has(ticket, "loaderTransition")
                    == matches!(self.adapter, Adapter::InstalledLoader | Adapter::Loader),
            "retain original maintenance UUID, scope and package"
        );
        if let Some(core) = self.core {
            tr::peer(ticket)?;
            let proof = &ticket["installedCoreLoader"];
            ensure!(
                proof["package"]["sha256"] == core.digest
                    && proof["core"]["root"] == tr::root()?
                    && ticket["retainedEnrollment"]["requestId"].as_str() == self.preserve,
                "different original installed Core update"
            );
        }
        history::status(self.op)
    }
    fn prepare(self) -> Result<Json> {
        history::namespace(Some(self.init), true)?;
        if let Some(t) = SOURCES
            .pending()?
            .or(SOURCES.maybe(self.op, "intent.json")?)
        {
            return self.replay(&t);
        }
        let previous = approval::check(false)?;
        let bridge = tr::bridge()?;
        let old_hook = hook::previous(&previous, &bridge)?;
        let incoming = candidate::read_candidate(
            self.package.path,
            self.package.digest,
            self.kind == Kind::Business,
        )?;
        candidate::check_adapter(&incoming, &bridge, self.adapter)?;
        let mut identity = previous.clone();
        identity
            .as_object_mut()
            .context("missing Agent identity")?
            .extend(object(&incoming.pins)?.clone());
        ensure!(
            self.core.is_some() || identity != previous,
            "the same native source cohort is not a new update"
        );
        let local = approval::peer(&previous, false)?;
        ensure!(
            local.is_some() == self.kind.paired(),
            "select the original local peer scope"
        );
        ensure!(
            approval::has_material()? == self.kind.material(),
            "select the original material scope"
        );
        let material = approval::material(&previous, local.as_ref())?;
        if let Some(local) = &local {
            host::stopped(CORE)?;
            if self.kind.material() {
                enrollment::stopped(local, self.kind.enrolled())?;
            }
        }
        let mut ticket = json!({"schemaVersion":1,"requestId":self.op,"initializationId":self.init,
     "initializationReceiptSha256":sha(raw(INIT,0o600)?),"previousIdentity":previous,"identity":identity,"previousPair":SOURCES.current()?,
     "packageSha256":self.package.digest,"packageVersion":incoming.version,"bridge":bridge,
     "previousPrermSha256":sha(&old_hook),"prermSha256":sha(&incoming.prerm)});
        if self.kind.enrolled() {
            let report = if self.kind == Kind::Business {
                Some(business::inspect(&incoming.image, &identity, self.init)?)
            } else {
                None
            };
            let (state, summary) = enrollment::snapshot(
                &previous,
                local.as_ref().context("missing grant")?,
                enrollment::Options {
                    request: self.preserve,
                    retain: self.core.is_some(),
                    report: report.as_ref(),
                    ..Default::default()
                },
            )?;
            ticket["state"] = state;
            ticket["retainedEnrollment"] = summary;
            if let Some(report) = report {
                ticket["retainedBusiness"] = json!({"schemaVersion":1,"profile":business::BUSINESS_PROFILE,"packagePath":self.package.path,
            "programSha256":identity["binarySha256"],"report":report});
            }
        } else {
            ticket["state"] = assets::initial(
                &previous,
                Scope {
                    online: self.online,
                    relay: self.kind.material(),
                    ..Default::default()
                },
                &[],
            )?;
        }
        if self.adapter == Adapter::Java {
            ticket["javaBridgeTransition"] = json!({"previous":bridge,"incoming":incoming.bridge,"core":candidate::stopped(field(&bridge,"coreLoaderSha256")?)?});
            tr::java(&ticket, false)?;
        } else if matches!(self.adapter, Adapter::Loader | Adapter::InstalledLoader) {
            ticket["loaderTransition"] = json!({"previous":bridge,"incoming":incoming.bridge});
            tr::java(&ticket, true)?;
        }
        if let Some(deb) = self.core {
            ticket["installedCoreLoader"] = loader::prepare(&ticket, deb)?;
        }
        if let Some(local) = &local {
            publication::bind(&mut ticket, local, material.as_ref(), &incoming.material)?;
        }
        if self.kind == Kind::Business {
            business::bundle(&ticket["retainedBusiness"], &ticket)?;
        }
        let _held = acquire_dpkg()?;
        ensure!(
            approval::check(false)? == previous && !exists(SOURCES.file(self.op, "intent.json")?)?,
            "source or maintenance index changed"
        );
        no_paths(&[MASK, PERMANENT_MASK])?;
        if self.core.is_some() {
            loader::verify(&ticket, false)?;
        } else if self.adapter == Adapter::Loader {
            candidate::absent()?;
        }
        if self.adapter == Adapter::Java {
            candidate::verify_java(&ticket)?;
        }
        archive::verify(self.package.path, self.package.digest, archive::MAX_DEB)?;
        ensure!(
            snapshot(&ticket, false, false)? == ticket["state"]
                && SOURCES.current()?.unwrap_or_default() == ticket["previousPair"]
                && hook::installed("prerm")? == old_hook
                && tr::bridge()? == bridge,
            "source changed before package-manager admission"
        );
        save(PENDING, &ticket)?;
        SOURCES.create(self.op)?;
        immutable(SOURCES.file(self.op, "previous.prerm")?, old_hook, 0o600)?;
        immutable(
            SOURCES.file(self.op, "incoming.prerm")?,
            &incoming.prerm,
            0o600,
        )?;
        SOURCES.write(self.op, "intent.json", &ticket)?;
        install_mask(self.core.is_some())?;
        // The former prerm refused all retained profiles. The approved incoming
        // hook is needed before dpkg starts the first upgrade of such a release.
        replace(PRERM, &incoming.prerm, 0o755)?;
        history::status(self.op)
    }
}
pub fn prepare(action: &str, args: &[String]) -> Result<Json> {
    Update::parse(action, args)?.prepare()
}

// An older controller could publish the intent and runtime mask, then reject
// a larger previous prerm. Never replay preparation or start dpkg here.
fn resumable(t: &Json, init: &str, op: &str, digest: &str) -> Result<()> {
    ensure!(
        t["initializationId"] == init
            && t["requestId"] == op
            && t["packageSha256"] == digest
            && ![
                "companionTransition",
                "installedCoreLoader",
                "loaderTransition",
                "javaBridgeTransition",
                "materialTransition",
                "retainedEnrollment",
                "retainedBusiness"
            ]
            .iter()
            .any(|key| has(t, key)),
        "only the original code-only source intent can be resumed"
    );
    Ok(())
}
pub fn resume_hook(init: &str, op: &str, path: &Path, digest: &str) -> Result<Json> {
    history::namespace(Some(init), true)?;
    let (_locks, pending) = SOURCES.guard(op)?;
    let t = pending.context("missing pending source intent")?;
    resumable(&t, init, op, digest)?;
    verify_mask(false)?;
    host::stopped(UNIT)?;
    if has(&t, "peerTransition") {
        host::stopped(CORE)?;
    }
    let dir = SOURCES.file(op, "intent.json")?;
    host::parents(&dir)?;
    ensure!(
        names(dir.parent().context("missing intent folder")?)?
            == set(&["intent.json", "incoming.prerm", "previous.prerm"]),
        "source admission already started or records changed"
    );
    let incoming = candidate::read_candidate(path, digest, false)?;
    let bridge = review(&t, &incoming.pins)?;
    candidate::check_adapter(&incoming, &bridge, Adapter::Same)?;
    let old = hook::previous(&t["previousIdentity"], &bridge)?;
    ensure!(
        incoming.version == t["packageVersion"]
            && old.len() > MAX_RECORD.max(incoming.prerm.len())
            && t["previousPrermSha256"] == sha(&old)
            && t["prermSha256"] == sha(&incoming.prerm)
            && host::asset(
                SOURCES.file(op, "previous.prerm")?,
                0o600,
                archive::MAX_HOOK
            )? == old
            && host::asset(
                SOURCES.file(op, "incoming.prerm")?,
                0o600,
                archive::MAX_HOOK
            )? == incoming.prerm,
        "original source hooks differ or are already prepared"
    );
    ensure!(
        public(IDENTITY)? == t["previousIdentity"]
            && profile::descriptor()? == t["previousIdentity"]
            && snapshot(&t, false, false)? == t["state"]
            && SOURCES.current()?.unwrap_or_default() == t["previousPair"]
            && tr::bridge()? == bridge
            && hook::installed("prerm")? == old,
        "source changed during pending maintenance"
    );
    archive::verify(path, digest, archive::MAX_DEB)?;
    replace(PRERM, &incoming.prerm, 0o755)?;
    ensure!(
        hook::installed("prerm")? == incoming.prerm,
        "hook publication incomplete"
    );
    Ok(json!({"schemaVersion":1,"requestId":op,"hookReady":true,"dispatched":false}))
}

fn snapshot(ticket: &Json, publishing: bool, loader: bool) -> Result<Json> {
    let desc = profile::descriptor()?;
    let online = has(&ticket["state"], "onlinePairSha256");
    let enrolled = has(ticket, "retainedEnrollment");
    let paired = has(ticket, "peerTransition");
    let material = has(ticket, "materialTransition");
    ensure!(
        !has(ticket, "companionTransition"),
        "unexpected companion transition"
    );
    if material {
        ensure!(paired && !online, "invalid staged material authority");
    } else {
        ensure!(!enrolled, "enrolled gateway lacks a material transition");
    }
    ensure!(
        approval::has_material()? == material,
        "unexpected material authority"
    );
    if !paired {
        no_paths(&[PEER, PEERS.current])?;
    } else {
        let context = publication::local(ticket, &desc, publishing, loader)?;
        if material {
            publication::material(ticket, &desc, &context, publishing)?;
        }
        if enrolled {
            let report = if let Some(expected) = ticket.get("retainedBusiness") {
                let image = candidate::inspector(ticket)?;
                let v = business::inspect(
                    &image,
                    &ticket["identity"],
                    field(ticket, "initializationId")?,
                )?;
                ensure!(
                    expected["report"] == v,
                    "changed retained business inventory"
                );
                Some(v)
            } else {
                None
            };
            let options = enrollment::Options {
                expected: ticket.get("retainedEnrollment"),
                retain: has(ticket, "installedCoreLoader"),
                publishing,
                report: report.as_ref(),
                ..Default::default()
            };
            let (mut current, _) = enrollment::snapshot(&desc, &context, options)?;
            if loader {
                let proof = &ticket["installedCoreLoader"];
                let path = format!("{}/data", field(&proof["core"], "home")?);
                loader::restore_ctime(
                    &proof["core"]["root"],
                    &proof["package"],
                    &path,
                    &ticket["state"][&path],
                    &mut current,
                )?;
            }
            return Ok(current);
        }
    }
    assets::initial(
        &desc,
        Scope {
            online,
            relay: material,
            ..Default::default()
        },
        &[],
    )
}
fn review(ticket: &Json, expected: &Json) -> Result<Json> {
    let op = id(ticket)?;
    ensure!(
        ticket["schemaVersion"] == 1
            && !has(ticket, "companionTransition")
            && tr::pins(&ticket["identity"])? == *expected
            && SOURCES.get(op, "intent.json")? == *ticket,
        "incoming package differs from pending Agent request"
    );
    history::namespace(Some(field(ticket, "initializationId")?), true)?;
    if has(ticket, "installedCoreLoader") {
        loader::verify(ticket, true)
    } else if has(ticket, "loaderTransition") {
        candidate::absent()?;
        Ok(tr::java(ticket, true)?.1.clone())
    } else if has(ticket, "javaBridgeTransition") {
        candidate::verify_java(ticket)
    } else {
        Ok(ticket["bridge"].clone())
    }
}
fn admitted(op: &str, pair: &Json) -> Json {
    json!({"schemaVersion":1,"requestId":op,"incomingPair":pair})
}
pub fn admit(expected: &Json, target: Option<&str>) -> Result<()> {
    let t = load(PENDING)?;
    let op = id(&t)?;
    review(&t, expected)?;
    let joint = has(&t, "installedCoreLoader");
    ensure!(
        target.is_none_or(|v| t["packageVersion"] == v),
        "incoming package version differs"
    );
    verify_mask(joint)?;
    ensure!(
        public(IDENTITY)? == t["previousIdentity"]
            && profile::descriptor()? == t["previousIdentity"]
            && snapshot(&t, false, joint)? == t["state"]
            && SOURCES.current()?.unwrap_or_default() == t["previousPair"]
            && tr::bridge()? == t["bridge"]
            && sha(hook::installed("prerm")?) == t["prermSha256"],
        "original native maintenance input changed"
    );
    SOURCES.write(op, "admitted.json", &admitted(op, expected))
}
pub fn finish(expected: &Json) -> Result<Json> {
    let t = load(PENDING)?;
    let op = id(&t)?;
    let bridge = review(&t, expected)?;
    let desc = profile::descriptor()?;
    ensure!(
        desc == t["identity"]
            && snapshot(&t, true, has(&t, "installedCoreLoader"))? == t["state"]
            && tr::bridge()? == bridge
            && SOURCES.get(op, "admitted.json")? == admitted(op, expected),
        "changed authority or state blocks source publication"
    );
    publication::publish(&t, &desc)
}
pub fn complete(op: &str) -> Result<Json> {
    let (_held, pending) = SOURCES.guard(op)?;
    let Some(t) = pending else {
        return history::status(op);
    };
    if has(&t, "companionTransition") {
        return companion::complete(&t);
    }
    finish(&tr::pins(&t["identity"])?)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn resume_never_switches_authority_package_or_scope() {
        let t = json!({"requestId":"op","initializationId":"init","packageSha256":"digest"});
        assert!(resumable(&t, "init", "op", "digest").is_ok());
        assert!(resumable(&t, "other", "op", "digest").is_err());
        assert!(resumable(&t, "init", "other", "digest").is_err());
        assert!(resumable(&t, "init", "op", "other").is_err());
        for key in [
            "javaBridgeTransition",
            "installedCoreLoader",
            "materialTransition",
            "retainedBusiness",
            "loaderTransition",
            "companionTransition",
            "retainedEnrollment",
        ] {
            let mut changed = t.clone();
            changed[key] = json!({});
            assert!(resumable(&changed, "init", "op", "digest").is_err());
        }
    }
    #[test]
    fn paired_flag_cannot_be_used_for_other_scopes() {
        let args = [
            "--request-id",
            &new_id(),
            "--initialization-id",
            &new_id(),
            "--package",
            "/root/agent.deb",
            "--sha256",
            &sha([]),
            "--paired-agent",
        ]
        .map(str::to_owned);
        for (index, action) in PREPARE.iter().enumerate() {
            let parsed = Update::parse(action, &args);
            if *action == "prepare-local-kura-java-bridge-update" {
                let parsed = parsed.unwrap();
                assert!(
                    parsed.online && parsed.kind == Kind::Local && parsed.adapter == Adapter::Java
                );
                assert!(parsed.core.is_none());
            } else {
                assert_eq!(parsed.is_ok(), index < 2);
            }
        }
    }
    #[test]
    fn maintenance_scope_cannot_skip_retained_business_or_material() {
        assert!(!Kind::Bare.paired());
        assert!(Kind::Business.paired() && Kind::Business.enrolled() && Kind::Business.material());
        assert!(!Kind::Material.enrolled());
        assert!(!Kind::Local.material());
    }
}
