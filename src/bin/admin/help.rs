// SPDX-License-Identifier: EPL-2.0
//! Usage for the four public command profiles, before any lock or input.
use anyhow::{Context, Result};
use std::io::{self, Write};

const NATIVE: &str = "\
check [--publish-snapshot-validation-peer]
inspect
inspect-maintenance
provision-nm-writer-root --initialization-id UUID
snapshot-inventory
validate-snapshot --input INPUT --sha256 SHA256 --mode {plain,aes-gcm} --password-policy {authenticated,legacy,logical-v1}
stage-recovery-input --input INPUT --sha256 SHA256 --mode {plain,aes-gcm} --password-policy {authenticated,legacy,logical-v1} --restore-id RESTORE_ID
recovery-input-status --restore-id RESTORE_ID
recovery-main-start --restore-id RESTORE_ID --sha256 SHA256
recovery-main-stop --restore-id RESTORE_ID --sha256 SHA256
recovery-main-status --restore-id RESTORE_ID
recovery-main-guarded-start --restore-id RESTORE_ID --sha256 SHA256 --snapshot-id SNAPSHOT_ID
recovery-main-guarded-status --restore-id RESTORE_ID
recovery-main-health --restore-id RESTORE_ID --cm-sha256 RECEIPT_SHA256 --component-pid COMPONENT_PID --check-id CHECK_ID [--allow-self-pid ALLOW_SELF_PID]
recovery-main-guarded-health --restore-id RESTORE_ID --normal-sha256 RECEIPT_SHA256 --component-pid COMPONENT_PID --check-id CHECK_ID [--allow-self-pid ALLOW_SELF_PID]
recovery-main-guarded-release --restore-id RESTORE_ID --normal-sha256 RECEIPT_SHA256 --component-pid COMPONENT_PID --check-id CHECK_ID [--allow-self-pid ALLOW_SELF_PID]
recovery-main-guarded-release-status --restore-id RESTORE_ID
initialize --request-id UUID
status --request-id UUID
prepare-retained-removal --request-id UUID --initialization-id UUID --package PACKAGE --sha256 SHA256
prepare-retained-enrolled-removal --request-id UUID --initialization-id UUID --package PACKAGE --sha256 SHA256
prepare-retained-local-peer-removal --request-id UUID --initialization-id UUID --package PACKAGE --sha256 SHA256
prepare-retained-postrm-recovery --request-id UUID --initialization-id UUID --package PACKAGE --sha256 SHA256
prepare-retained-successor --request-id UUID --initialization-id UUID --package PACKAGE --sha256 SHA256
retained-removal-status --request-id UUID --initialization-id UUID
prepare-source-update [--paired-agent] --request-id UUID --package PACKAGE --sha256 SHA256 --initialization-id UUID
prepare-uninstalled-core-loader-update --request-id UUID --package PACKAGE --sha256 SHA256 --initialization-id UUID
prepare-installed-core-loader-update --request-id UUID --package PACKAGE --sha256 SHA256 --core-package CORE_PACKAGE --core-sha256 CORE_SHA256 [--preserve-enrollment UUID] --initialization-id UUID
prepare-local-kura-java-bridge-update [--paired-agent] --request-id UUID --package PACKAGE --sha256 SHA256 --initialization-id UUID
prepare-unbound-java-bridge-update --request-id UUID --package PACKAGE --sha256 SHA256 --initialization-id UUID
prepare-local-kura-source-update [--paired-agent] --request-id UUID --package PACKAGE --sha256 SHA256 --initialization-id UUID
resume-source-hook --request-id UUID --package PACKAGE --sha256 SHA256 --initialization-id UUID
prepare-material-kura-source-update --request-id UUID --package PACKAGE --sha256 SHA256 --initialization-id UUID
prepare-enrolled-material-kura-source-update --request-id UUID --package PACKAGE --sha256 SHA256 --initialization-id UUID
prepare-retained-business-material-kura-source-update --request-id UUID --package PACKAGE --sha256 SHA256 --initialization-id UUID
prepare-kura-companion-update --request-id UUID --initialization-id UUID [--preserve-material-authorization UUID] [--preserve-enrollment UUID] [--preserve-remote-switch-authorization UUID] --core-package CORE_PACKAGE --core-sha256 CORE_SHA256 --networking-package NETWORKING_PACKAGE --networking-sha256 NETWORKING_SHA256
complete-source-update --request-id UUID --initialization-id UUID
source-update-status --request-id UUID --initialization-id UUID
complete-retained-business-source-update --request-id UUID --initialization-id UUID
retained-business-source-status --request-id UUID --initialization-id UUID
authorize-kura-peer --request-id UUID
complete-kura-peer --request-id UUID
kura-peer-status --request-id UUID
authorize-enrollment-reader --request-id UUID
complete-enrollment-reader --request-id UUID
enrollment-reader-status --request-id UUID
authorize-kura-remote-switch --request-id UUID --initialization-id UUID
complete-kura-remote-switch --request-id UUID --initialization-id UUID
kura-remote-switch-status --request-id UUID --initialization-id UUID
inspect-native-transport-endpoint
configure-native-transport-endpoint --request-id UUID --initialization-id UUID --endpoint ENDPOINT [--previous-request-id PREVIOUS_UUID]
complete-native-transport-endpoint --request-id UUID --initialization-id UUID
native-transport-endpoint-status --request-id UUID --initialization-id UUID
configure-configuration-write --initialization-id UUID --enabled {yes,no}
configuration-write-status --initialization-id UUID
initialization-id";

const LEGACY: &str = "\
publish-nm-fence --operation-id OPERATION_ID
import-identity --endpoint ENDPOINT --gateway GATEWAY --ca CA --cert CERT --key KEY [--transfer-signer TRANSFER_SIGNER]
inspect-local-import
inspect-local-bundle-scope
review-local-bundle-maintenance
review-local-csr-maintenance
finish-local-import --operation OPERATION
review-local-bundle
import-local-bundle --expected-sha256 EXPECTED_SHA256
import-bundle bundle
rotate-bundle --operator OPERATOR bundle
create-certificate-request --gateway GATEWAY csr
activate-pending-certificate [--expected-csr-sha256 EXPECTED_CSR_SHA256] [--expected-material-sha256 EXPECTED_MATERIAL_SHA256] --endpoint ENDPOINT --ca CA --cert CERT
migrate-binding-generation
init-local
migrate-remote-control (--enabled | --disabled) --operator OPERATOR
register-transfer-signer --public-key PUBLIC_KEY --expected-generation EXPECTED_GENERATION --operator OPERATOR
rotate-transfer-signer --public-key PUBLIC_KEY --expected-generation EXPECTED_GENERATION --operator OPERATOR --authorization-token AUTHORIZATION_TOKEN
rotate-client-certificate --cert CERT --key KEY --operator OPERATOR
transfer-identity --endpoint ENDPOINT --gateway GATEWAY --ca CA --cert CERT --key KEY --operator OPERATOR --expected-generation EXPECTED_GENERATION [--authorization-token AUTHORIZATION_TOKEN]
authorize-kura [--user {kurad,kura-netplan}]
grant-kura-enrollment --request-id UUID --operator OPERATOR
local-authorization-status --request-id UUID
configure-system-control --request REQUEST --operator OPERATOR (--remote-enabled | --remote-disabled)
grant-network-writer --interfaces INTERFACES --operator OPERATOR
handover-network-writer --operator OPERATOR [--discard-config]
check
activate";

const PAIR: &str = "\
request gateway
bind --endpoint ENDPOINT --ca CA --cert CERT
status
enable";

const GATEWAY: &str = "\
start [--auth-key-stdin | --auth-key=KEY]
status
logout
unregister
notify";

fn usage(profile: &str, args: &[String]) -> Result<Option<String>> {
    let (binary, listing) = match profile {
        "native" => ("kura-agent-setup", NATIVE),
        "legacy" => ("kura-agent-setup", LEGACY),
        "gateway" => ("yofcgw", GATEWAY),
        "pair" => ("kura-agent-pair", PAIR),
        _ => return Ok(None),
    };
    let flag = |s: &str| matches!(s, "--help" | "-h");
    fn verb(s: &str) -> &str {
        s.split_ascii_whitespace().next().unwrap_or_default()
    }
    let mut message = match args {
        [help] if flag(help) => {
            let mut s = format!("Usage: {binary} COMMAND [OPTIONS]\n\n");
            for command in listing.lines() {
                s.push_str("  ");
                s.push_str(verb(command));
                s.push('\n');
            }
            s.push_str(&format!("\nRun {binary} COMMAND --help for arguments."));
            s
        }
        [name, help] if flag(help) => {
            let row = listing
                .lines()
                .find(|line| verb(line) == name)
                .context("unknown command for this profile")?;
            format!("Usage: {binary} {row}")
        }
        _ => return Ok(None),
    };
    if profile == "gateway" && (args.len() == 1 || args[0] == "start") {
        message.push_str("\nUse --auth-key-stdin to keep the key out of the command line.");
    }
    if profile == "native" && message.contains("--component-pid") {
        message.push_str("\nRepeat --component-pid, --check-id or --allow-self-pid to supply more than one value.");
    }
    Ok(Some(message))
}

pub fn show(profile: &str, args: &[String]) -> Result<bool> {
    let Some(text) = usage(profile, args)? else {
        return Ok(false);
    };
    if let Err(e) = writeln!(io::stdout().lock(), "{text}")
        && e.kind() != io::ErrorKind::BrokenPipe
    {
        return Err(e.into());
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn public_commands_have_exact_profile_specific_help() {
        for (profile, source, count) in [
            ("native", NATIVE, 56),
            ("legacy", LEGACY, 28),
            ("pair", PAIR, 4),
            ("gateway", GATEWAY, 5),
        ] {
            let index = usage(profile, &["--help".into()]).unwrap().unwrap();
            let mut names = BTreeSet::new();
            for syntax in source.lines() {
                let name = syntax.split_whitespace().next().unwrap();
                assert!(names.insert(name));
                assert!(index.lines().any(|line| line.trim() == name));
                for flag in ["--help", "-h"] {
                    let text = usage(profile, &[name.into(), flag.into()])
                        .unwrap()
                        .unwrap();
                    assert!(text.lines().next().unwrap().ends_with(syntax));
                }
            }
            assert_eq!(names.len(), count);
        }
        assert!(usage("legacy", &["initialize".into(), "-h".into()]).is_err());
        assert!(usage("native", &["init-local".into(), "-h".into()]).is_err());
    }

    #[test]
    fn help_cannot_reinterpret_worker_commands_or_an_argument() {
        for profile in ["stage-relay", "packages", "auto-bridge", "fence-reader"] {
            assert!(usage(profile, &["-h".into()]).unwrap().is_none());
        }
        for args in [
            vec!["start".into(), "--auth-key-stdin".into()],
            vec!["start".into(), "--auth-key".into(), "-h".into()],
            vec!["start".into(), "--auth-key=--help".into()],
            vec!["logout".into()],
        ] {
            assert!(usage("gateway", &args).unwrap().is_none());
        }
    }
}
