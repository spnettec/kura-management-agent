// SPDX-License-Identifier: EPL-2.0
//! Fixed operations of /usr/sbin/kura-agent-setup. Authenticate the
//! installation before looking up an operation supplied by a caller.
use super::*;
const OP: &str = "--request-id";
const INIT_ARG: &str = "--initialization-id";
fn parse<'a>(args: &'a [String], keys: &[&str]) -> Result<Args<'a>> {
    let a = Args::parse(args, keys, &[])?;
    a.exact(0)?;
    Ok(a)
}
fn request(args: &[String]) -> Result<&str> {
    uuid(parse(args, &[OP])?.need(OP)?)
}
fn original<'a>(args: &'a [String], options: &[&str]) -> Result<(&'a str, &'a str, Args<'a>)> {
    let a = parse(args, &[&[INIT_ARG, OP], options].concat())?;
    Ok((uuid(a.need(INIT_ARG)?)?, uuid(a.need(OP)?)?, a))
}
fn initialize(op: &str) -> Result<Json> {
    let fresh = !exists(INIT)?;
    if fresh {
        profile::provision(op)?;
    } else {
        for unit in [host::OLD_UNIT, UNIT] {
            host::stopped(unit)?;
        }
        for dir in [host::LEGACY, host::OLD_STATE] {
            ensure!(
                !exists(dir)? || (fs::symlink_metadata(dir)?.is_dir() && names(dir)?.is_empty()),
                "legacy data requires explicit migration"
            );
        }
        profile::initialization(Some(op))?;
    }
    approval::check(false)?;
    Ok(
        json!({"schemaVersion":1,"requestId":op,"initialized":true,"created":fresh,"remoteEnabled":false,"unitStarted":false}),
    )
}
fn companion(args: &[String]) -> Result<Json> {
    let (init, op, a) = original(
        args,
        &[
            "--preserve-material-authorization",
            "--preserve-enrollment",
            "--preserve-remote-switch-authorization",
            "--core-package",
            "--core-sha256",
            "--networking-package",
            "--networking-sha256",
        ],
    )?;
    history::namespace(Some(init), true)?;
    companion::Request {
        init,
        op,
        core: loader::Deb {
            path: Path::new(a.need("--core-package")?),
            digest: a.need("--core-sha256")?,
        },
        networking: loader::Deb {
            path: Path::new(a.need("--networking-package")?),
            digest: a.need("--networking-sha256")?,
        },
        enrollment: a.get("--preserve-enrollment"),
        material: a.get("--preserve-material-authorization"),
        switch: a.get("--preserve-remote-switch-authorization"),
    }
    .prepare()
}
fn authority(action: &str, args: &[String]) -> Result<Json> {
    let j = if action.contains("remote-switch") {
        SWITCH
    } else if action.contains("enrollment-reader") {
        MATERIAL
    } else {
        PEERS
    };
    let op = if j == SWITCH {
        let (init, op, _) = original(args, &[])?;
        history::namespace(Some(init), false)?;
        op
    } else {
        request(args)?
    };
    if action.starts_with("complete-") {
        peer::complete(j, op, false)
    } else if action.starts_with("authorize-") {
        peer::authorize(j, op, false)
    } else {
        peer::status(j, op)
    }
}
fn dispatch(action: &str, args: &[String]) -> Result<Json> {
    if source::PREPARE.contains(&action) {
        return source::prepare(action, args);
    }
    match action {
        "initialize" => initialize(request(args)?),
        "status" => review::status(request(args)?),
        "inspect" if args.is_empty() => review::local(),
        "inspect-maintenance" if args.is_empty() => review::maintenance(),
        "provision-nm-writer-root" => {
            let init = uuid(parse(args, &[INIT_ARG])?.need(INIT_ARG)?)?;
            history::namespace(Some(init), false)?;
            let dir = "/var/lib/kura-management-nm-writer";
            host::parents(dir)?;
            mkdir(dir)?;
            Ok(json!({"schemaVersion":1,"initializationId":init,"rootProvisioned":true}))
        }
        "configure-configuration-write" => {
            let a = parse(args, &[INIT_ARG, "--enabled"])?;
            let value = match a.need("--enabled")? {
                "yes" => true,
                "no" => false,
                _ => bail!("expected yes or no"),
            };
            review::writes(uuid(a.need(INIT_ARG)?)?, Some(value))
        }
        "configuration-write-status" => {
            review::writes(uuid(parse(args, &[INIT_ARG])?.need(INIT_ARG)?)?, None)
        }
        "prepare-retained-removal"
        | "prepare-retained-enrolled-removal"
        | "prepare-retained-local-peer-removal"
        | "prepare-retained-postrm-recovery"
        | "prepare-retained-successor" => {
            let (init, op, a) = original(args, &["--package", "--sha256"])?;
            let p = Path::new(a.need("--package")?);
            let digest = a.need("--sha256")?;
            match action {
                "prepare-retained-postrm-recovery" => removal::recover(init, op, p, digest),
                "prepare-retained-successor" => successor::prepare(init, op, p, digest),
                _ => removal::prepare(
                    init,
                    op,
                    p,
                    digest,
                    action == "prepare-retained-enrolled-removal",
                    action == "prepare-retained-local-peer-removal",
                ),
            }
        }
        "retained-removal-status" => {
            let (init, op, _) = original(args, &[])?;
            removal::status(init, op)
        }
        "prepare-kura-companion-update" => companion(args),
        "complete-source-update"
        | "source-update-status"
        | "complete-retained-business-source-update"
        | "retained-business-source-status" => {
            let (init, op, _) = original(args, &[])?;
            history::namespace(Some(init), true)?;
            if action.starts_with("complete-") {
                source::complete(op)
            } else {
                history::status(op)
            }
        }
        "authorize-kura-peer"
        | "complete-kura-peer"
        | "kura-peer-status"
        | "authorize-enrollment-reader"
        | "complete-enrollment-reader"
        | "enrollment-reader-status"
        | "authorize-kura-remote-switch"
        | "complete-kura-remote-switch"
        | "kura-remote-switch-status" => authority(action, args),
        "inspect-native-transport-endpoint" if args.is_empty() => {
            let (_, init) = history::namespace(None, false)?;
            transport::inspect(installation(&init)?)
        }
        "configure-native-transport-endpoint" => {
            let (init, op, a) = original(args, &["--endpoint", "--previous-request-id"])?;
            history::namespace(Some(init), false)?;
            transport::configure(op, a.need("--endpoint")?, a.get("--previous-request-id"))
        }
        "complete-native-transport-endpoint" | "native-transport-endpoint-status" => {
            let (init, op, _) = original(args, &[])?;
            history::namespace(Some(init), false)?;
            if action.starts_with("complete-") {
                transport::complete(op)
            } else {
                transport::status(op)
            }
        }
        "snapshot-inventory"
        | "validate-snapshot"
        | "stage-recovery-input"
        | "recovery-input-status"
        | "recovery-main-start"
        | "recovery-main-stop"
        | "recovery-main-status"
        | "recovery-main-guarded-start"
        | "recovery-main-guarded-status"
        | "recovery-main-health"
        | "recovery-main-guarded-health"
        | "recovery-main-guarded-release"
        | "recovery-main-guarded-release-status" => {
            snapshot::dispatch(&approval::check(false)?, action, args)
        }
        _ => bail!("unsupported native setup action or arguments"),
    }
}
pub fn main(args: &[String]) -> Result<()> {
    let (action, rest) = args
        .split_first()
        .context("native setup operation required")?;
    if matches!(action.as_str(), "-h" | "--help") && rest.is_empty() {
        println!(
            "kura-agent-setup <operation> [options]\n  initialize | status --request-id UUID\n  check | inspect | inspect-maintenance | initialization-id\n  authorize-kura-peer | authorize-enrollment-reader --request-id UUID\n  prepare-source-update --initialization-id UUID --request-id UUID --package FILE --sha256 HASH\n  snapshot-inventory | validate-snapshot | stage-recovery-input\nSee the Agent maintenance guide for the scope of each operation."
        );
        return Ok(());
    }
    let _held = setup_lock()?;
    match action.as_str() {
        "initialization-id" if rest.is_empty() => {
            println!("{}", installation(&retained::initial(None)?)?)
        }
        "check" => {
            let a = Args::parse(rest, &[], &["--publish-snapshot-validation-peer"])?;
            a.exact(0)?;
            let starting = a.has("--publish-snapshot-validation-peer");
            if starting {
                profile::daemon_invocation()?;
            }
            let desc = approval::check(starting)?;
            if starting {
                profile::attest(&desc, approval::peer(&desc, true)?.as_ref())?;
            }
        }
        _ => println!("{}", dispatch(action, rest)?),
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn request_identity_cannot_be_substituted() {
        let id = new_id();
        let init = new_id();
        let args = vec![OP.to_owned(), id.clone(), INIT_ARG.to_owned(), init.clone()];
        let (installation, op, _) = original(&args, &[]).unwrap();
        assert_eq!((installation, op), (init.as_str(), id.as_str()));
        assert!(request(&args).is_err());
        assert!(original(&args[..2], &[]).is_err());
        assert!(original(&[args.clone(), args].concat(), &[]).is_err());
    }
    #[test]
    fn invalid_actions_rejected_before_machine_changes() {
        assert!(dispatch("initialize", &["--request-id".to_owned(), "x".to_owned()]).is_err());
        assert!(dispatch("inspect", &["--repair".to_owned()]).is_err());
        assert!(dispatch("recovery-main-delete", &[]).is_err());
        assert!(dispatch("complete-kura-remote-switch", &[OP.to_owned(), new_id()]).is_err());
    }
}
