// SPDX-License-Identifier: EPL-2.0
//! Operator-compatible entry points of the legacy package.
use super::*;
use credentials::{Bundle, Credentials};
const NAME: &str = "--operator";
const REQUEST: &str = "--request-id";
const TOKEN: &str = "--authorization-token";
const GENERATION_ARG: &str = "--expected-generation";
const PUBLIC_KEY: &str = "--public-key";
fn options<'a>(
    args: &'a [String],
    allowed: &[&str],
    flags: &[&str],
    pos: usize,
) -> Result<Args<'a>> {
    let a = Args::parse(args, allowed, flags)?;
    a.exact(pos)?;
    Ok(a)
}
fn decision(args: &Args<'_>, yes: &str, no: &str) -> Result<bool> {
    ensure!(
        args.has(yes) != args.has(no),
        "explicit boolean decision required"
    );
    Ok(args.has(yes))
}
fn credentials(action: &str, s: &[String]) -> Result<()> {
    let mut keys = vec!["--endpoint", "--gateway", "--ca", "--cert", "--key"];
    let importing = action == "import-identity";
    if importing {
        keys.push("--transfer-signer");
    } else {
        keys.extend([NAME, TOKEN, GENERATION_ARG]);
    }
    let a = options(s, &keys, &[], 0)?;
    let endpoint = a.need("--endpoint")?;
    let id = a.need("--gateway")?;
    let ca = Path::new(a.need("--ca")?);
    let cert = Path::new(a.need("--cert")?);
    let key = Path::new(a.need("--key")?);
    if importing {
        imports::import(
            endpoint,
            id,
            &Credentials::from_files(ca, cert, key)?,
            a.get("--transfer-signer").map(Path::new),
        )
    } else {
        let material = Credentials {
            ca: read(ca, MAX_RECORD)?,
            cert: read(cert, MAX_RECORD)?,
            key: Zeroizing::new(input(key, true, MAX_RECORD)?),
        };
        rotate::transfer(
            endpoint,
            id,
            material,
            bounded_generation(a.need(GENERATION_ARG)?)?,
            a.need(NAME)?,
            a.get(TOKEN).map(Path::new),
        )
    }
}
fn execute(action: &str, args: &[String]) -> Result<Option<Json>> {
    let parse = |allowed: &[&str]| options(args, allowed, &[], 0);
    match action {
        "init-local" if args.is_empty() => {
            auth::init()?;
        }
        "check" | "activate" if args.is_empty() => {
            auth::check(true)?;
        }
        "migrate-binding-generation" if args.is_empty() => auth::generation()?,
        "migrate-remote-control" => {
            let a = options(args, &[NAME], &["--enabled", "--disabled"], 0)?;
            auth::migrate_remote(decision(&a, "--enabled", "--disabled")?, a.need(NAME)?)?;
        }
        "publish-nm-fence" => fence::publish(parse(&["--operation-id"])?.need("--operation-id")?)?,
        "import-identity" | "transfer-identity" => credentials(action, args)?,
        "inspect-local-import" if args.is_empty() => return imports::status().map(Some),
        "inspect-local-bundle-scope" if args.is_empty() => return imports::scope().map(Some),
        "review-local-bundle-maintenance" | "review-local-csr-maintenance" if args.is_empty() => {
            return imports::review(action == "review-local-csr-maintenance").map(Some);
        }
        "review-local-bundle" if args.is_empty() => return Ok(Some(Bundle::retained()?.public())),
        "finish-local-import" => {
            return imports::finish(parse(&["--operation"])?.need("--operation")?).map(Some);
        }
        "import-local-bundle" => {
            let expected = parse(&["--expected-sha256"])?.need("--expected-sha256")?;
            let bundle = Bundle::retained()?;
            imports::bundle(&bundle, Some(expected))?;
            return Ok(Some(bundle.public()));
        }
        "import-bundle" | "rotate-bundle" => {
            let a = options(
                args,
                if action == "import-bundle" {
                    &[]
                } else {
                    &[NAME]
                },
                &[],
                1,
            )?;
            let bundle = Bundle::parse(&Zeroizing::new(read(a.rest[0], MAX_RECORD)?))?;
            if action == "import-bundle" {
                imports::bundle(&bundle, None)?;
            } else {
                rotate::bundle(bundle, a.need(NAME)?)?;
            }
        }
        "create-certificate-request" => {
            let a = options(args, &["--gateway"], &[], 1)?;
            credentials::csr(a.need("--gateway")?, Path::new(a.rest[0]))?;
        }
        "activate-pending-certificate" => {
            let a = parse(&[
                "--endpoint",
                "--ca",
                "--cert",
                "--expected-csr-sha256",
                "--expected-material-sha256",
            ])?;
            imports::activate(
                a.need("--endpoint")?,
                Path::new(a.need("--ca")?),
                Path::new(a.need("--cert")?),
                a.get("--expected-csr-sha256"),
                a.get("--expected-material-sha256"),
            )?;
        }
        "register-transfer-signer" | "rotate-transfer-signer" => {
            let rotating = action == "rotate-transfer-signer";
            let a = parse(if rotating {
                &[PUBLIC_KEY, GENERATION_ARG, NAME, TOKEN]
            } else {
                &[PUBLIC_KEY, GENERATION_ARG, NAME]
            })?;
            let source = Path::new(a.need(PUBLIC_KEY)?);
            let generation = bounded_generation(a.need(GENERATION_ARG)?)?;
            let name = a.need(NAME)?;
            if rotating {
                rotate::signer(source, generation, name, Path::new(a.need(TOKEN)?))?;
            } else {
                rotate::register(source, generation, name)?;
            }
        }
        "rotate-client-certificate" => {
            let a = parse(&["--cert", "--key", NAME])?;
            rotate::certificate(
                read(a.need("--cert")?, MAX_RECORD)?,
                Zeroizing::new(input(Path::new(a.need("--key")?), true, MAX_RECORD)?),
                a.need(NAME)?,
            )?;
        }
        "authorize-kura" => {
            auth::authorize(parse(&["--user"])?.get("--user").unwrap_or("kura-netplan"))?
        }
        "grant-kura-enrollment" => {
            let a = parse(&[REQUEST, NAME])?;
            return auth::grant(a.need(REQUEST)?, a.need(NAME)?).map(Some);
        }
        "local-authorization-status" => {
            return auth::status(parse(&[REQUEST])?.need(REQUEST)?).map(Some);
        }
        "configure-system-control" => {
            let a = options(
                args,
                &["--request", NAME],
                &["--remote-enabled", "--remote-disabled"],
                0,
            )?;
            auth::configure(
                Path::new(a.need("--request")?),
                decision(&a, "--remote-enabled", "--remote-disabled")?,
                a.need(NAME)?,
            )?;
        }
        "grant-network-writer" => {
            let a = parse(&["--interfaces", NAME])?;
            writer::delegate(a.need("--interfaces")?, a.need(NAME)?)?;
        }
        "handover-network-writer" => {
            let a = options(args, &[NAME], &["--discard-config"], 0)?;
            writer::release(a.need(NAME)?, a.has("--discard-config"))?;
        }
        _ => bail!("unsupported legacy setup operation or arguments"),
    }
    Ok(None)
}
pub fn main(args: &[String]) -> Result<()> {
    let (action, rest) = args
        .split_first()
        .context("legacy setup operation required")?;
    if matches!(action.as_str(), "-h" | "--help") && rest.is_empty() {
        println!(
            "kura-agent-setup <operation> [options]\n  init-local | check | activate\n  import-identity | import-bundle | create-certificate-request | activate-pending-certificate\n  rotate-client-certificate | rotate-bundle | transfer-identity\n  authorize-kura | grant-kura-enrollment | configure-system-control\n  grant-network-writer | handover-network-writer"
        );
        return Ok(());
    }
    let activate_reader = {
        let held = lock(SETUP_LOCK, true)?;
        ensure!(held.metadata()?.mode() & 0o077 == 0, "unsafe setup lock");
        if let Some(result) = execute(action, rest)? {
            println!("{result}");
            return Ok(());
        }
        action == "activate" && settings()?.contains_key("AGENT_KURA_ENROLLMENT_READER_SOCKET")
    };
    // ExecStartPre reacquires the lock. Never wait for systemd under it.
    if action == "activate" {
        if activate_reader {
            host::ctl(&["enable", "--now", profile::READ_SOCKET])?;
        }
        host::ctl(&["enable", "--now", SERVICE])?;
    }
    println!("Agent setup completed: {action}");
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ambiguous_or_unknown_maintenance_is_not_dispatched() {
        for args in [
            vec!["--enabled", "--disabled", "--operator", "op"],
            vec!["--operator", "op"],
            vec!["--enabled"],
        ] {
            assert!(
                execute(
                    "migrate-remote-control",
                    &args.into_iter().map(String::from).collect::<Vec<_>>()
                )
                .is_err()
            );
        }
        assert!(execute("transfer-identity", &[]).is_err());
        assert!(execute("authorize-kura", &["--all".into()]).is_err());
        assert!(execute("activate", &["--force".into()]).is_err());
    }
}
