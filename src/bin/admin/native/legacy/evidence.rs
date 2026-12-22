// SPDX-License-Identifier: EPL-2.0
//! Reconstruct terminal decisions from original records. An apparently
//! terminal state alone does not permit replacing or purging the writer.
use super::*;
pub fn protected_dir(path: &Path) -> Result<()> {
    let m = fs::symlink_metadata(path)?;
    ensure!(
        m.is_dir() && m.uid() == 0 && m.mode() & 0o077 == 0,
        "unsafe evidence directory"
    );
    Ok(())
}
pub fn bytes(path: &Path, strict: bool) -> Result<Vec<u8>> {
    host::parents(path)?;
    if strict {
        protected_dir(path.parent().context("missing evidence directory")?)?;
    }
    read_stable(path, MAX_RECORD, |m| {
        ensure!(
            m.is_file()
                && m.uid() == 0
                && m.nlink() == 1
                && m.mode() & 0o7077 == 0
                && (!strict || m.mode() & 0o777 == 0o600),
            "unsafe maintenance evidence"
        );
        Ok(())
    })
}
fn verified(path: &Path, hash: &Json, strict: bool) -> Result<Json> {
    let raw = bytes(path, strict)?;
    ensure!(*hash == sha(&raw), "archived decision changed");
    decode(raw)
}
fn named<'a>(v: &'a Json, prefix: &str) -> Result<&'a str> {
    let name = field(v, "id")?;
    uuid(
        name.strip_prefix(prefix)
            .context("invalid transaction prefix")?,
    )?;
    Ok(name)
}
fn subset(value: &Json, expected: Json) -> Result<()> {
    ensure!(
        object(&expected)?
            .iter()
            .all(|(k, v)| value.get(k) == Some(v)),
        "changed transaction receipt"
    );
    Ok(())
}
fn missing(root: &Path, strict: bool) -> Result<()> {
    for name in ["receipts", "commands", "history"] {
        let dir = root.join(name);
        if exists(&dir)? {
            if strict {
                protected_dir(&dir)?;
            }
            ensure!(
                fs::symlink_metadata(&dir)?.is_dir() && names(dir)?.is_empty(),
                "missing transaction with retained records"
            );
        }
    }
    Ok(())
}
fn commands(root: &Path, v: &Json, kind: &str) -> Result<Json> {
    let (field_name, allowed, limit) = match kind {
        "system" => ("commandDecisions", &[24, 25, 26, 27, 28][..], 2),
        "recovery" => ("command_decisions", &[21, 29][..], 2),
        "boot" => ("commandDecisions", &[16, 17, 18, 19][..], 64),
        _ => bail!("unknown transaction"),
    };
    let mut result = json!({});
    if !has(v, field_name) && kind != "system" {
        return Ok(result);
    }
    let records = object(&v[field_name])?;
    ensure!(records.len() <= limit, "invalid command count");
    for (op, hash) in records {
        let path = root.join("commands").join(format!("{}.json", uuid(op)?));
        let decision = verified(&path, hash, kind != "boot")?;
        let binding = &decision["binding"];
        keys(binding, &["commandId", "operation", "requestSha256"])?;
        assert_digest(binding, "requestSha256")?;
        ensure!(
            decision["schema"] == 1
                && binding["commandId"] == *op
                && allowed.contains(&binding["operation"].as_u64().context("invalid operation")?),
            "invalid command binding"
        );
        match kind {
            "system" => {
                keys(&decision, &["schema", "binding", "planId", "result"])?;
                ensure!(
                    decision["planId"] == v["id"]
                        && (!matches!(binding["operation"].as_u64(), Some(25 | 27))
                            || *binding == v["issuedCommand"]),
                    "invalid system command"
                );
            }
            "boot" => ensure!(
                decision["transactionId"] == v["id"],
                "invalid ordinary boot command"
            ),
            _ => keys(
                &decision,
                &["schema", "binding", "recoveryId", "handoffId", "result"],
            )?,
        }
        result[op] = decision;
    }
    Ok(result)
}
fn issued(v: &Json, decisions: &Json, operation: u64) -> Result<()> {
    let a = &v["issuedCommand"];
    if !a.is_null() {
        ensure!(
            a["operation"] == operation && decisions[field(a, "commandId")?]["binding"] == *a,
            "unbound issued command"
        );
    }
    Ok(())
}
fn system_fields(v: &Json) -> Result<bool> {
    keys(
        v,
        &[
            "schema",
            "id",
            "token",
            "state",
            "action",
            "configSha256",
            "definitionSha256",
            "unit",
            "before",
            "beforeBootId",
            "expiresAt",
            "profile",
            "snapshots",
            "probe",
            "issuedCommand",
            "issued",
            "issuedAt",
            "requestAccepted",
            "scheduledUnit",
            "after",
            "afterBootId",
            "observation",
            "outcome",
            "receiptSha256",
            "error",
            "commandDecisions",
        ],
    )?;
    named(v, "system-")?;
    valid_id(v, "token")?;
    valid_id(v, "beforeBootId")?;
    assert_digest(v, "configSha256")?;
    assert_digest(v, "definitionSha256")?;
    ensure!(
        v["schema"] == 1 && matches!(field(v, "state")?, "CANCELLED" | "COMPLETED"),
        "unresolved system operation"
    );
    match field(v, "action")? {
        "restart" => Ok(true),
        "reboot" => Ok(false),
        _ => bail!("invalid system action"),
    }
}
fn system_outcome(v: &Json, proof: &Json, restart: bool) -> Result<()> {
    valid_id(v, "afterBootId")?;
    ensure!(
        *proof == v["outcome"]
            && matches!(proof["state"].as_u64(), Some(4 | 5))
            && v["issued"] == true
            && v["requestAccepted"] == true
            && v["issuedAt"].is_i64()
            && v["observation"].is_object(),
        "invalid system completion"
    );
    let outcome = &proof["value"];
    subset(
        outcome,
        json!({"id":v["id"],"state":"COMPLETED","action":if restart{"service.restart"}else{"system.reboot"},
        "unit":v["unit"],"before":v["before"],"beforeBootId":v["beforeBootId"],"after":v["after"],"afterBootId":v["afterBootId"],
        "issued":true,"requestAccepted":true,"application":v["observation"],"kuraRecoveryVerified":false,"normalBootVerified":false}),
    )?;
    ensure!(
        (v["afterBootId"] == v["beforeBootId"]) == restart
            && outcome["hostRebootVerified"] == !restart
            && (!restart || outcome["processRestartVerified"] == true),
        "system transition not proven"
    );
    Ok(())
}
pub fn control(root: &Path) -> Result<()> {
    let journal = root.join("transaction.json");
    if !exists(&journal)? {
        return missing(root, true);
    }
    let v = decode(bytes(&journal, true)?)?;
    let restart = system_fields(&v)?;
    let id = field(&v, "id")?;
    let original = |suffix: &str, hash: &str| {
        verified(
            &root.join("receipts").join(format!("{id}.{suffix}.json")),
            &v[hash],
            true,
        )
    };
    let config = original("config", "configSha256")?;
    ensure!(
        config["schema"] == 1
            && config["unit"] == v["unit"]
            && config["unitDefinitionSha256"] == v["definitionSha256"],
        "archived system grant changed"
    );
    let decisions = commands(root, &v, "system")?;
    issued(&v, &decisions, if restart { 25 } else { 27 })?;
    if v["state"] == "CANCELLED" {
        ensure!(
            v["issued"] == false
                && v["requestAccepted"] == false
                && [
                    "issuedCommand",
                    "issuedAt",
                    "receiptSha256",
                    "after",
                    "afterBootId",
                    "observation",
                    "scheduledUnit"
                ]
                .iter()
                .all(|k| v[*k].is_null()),
            "cancelled plan contains issued intent"
        );
        return Ok(());
    }
    let proof = original("completed", "receiptSha256")?;
    if !v["issuedCommand"].is_null() {
        ensure!(
            decisions[field(&v["issuedCommand"], "commandId")?]["result"] == proof,
            "issued result changed"
        );
    }
    system_outcome(&v, &proof, restart)
}
fn boot_record(root: &Path, path: &Path) -> Result<Json> {
    let v = decode(bytes(path, false)?)?;
    let required = [
        "schema",
        "id",
        "token",
        "state",
        "expiresAt",
        "request",
        "target",
        "retired",
        "actionIntents",
        "receiptSha256",
        "previousConfirmedSha256",
    ];
    keys(
        &assets::without(&v, &["commandDecisions", "issuedCommand"])?,
        &required,
    )?;
    let name = named(&v, "boot-")?;
    valid_id(&v, "token")?;
    ensure!(
        v["schema"] == 1 && matches!(field(&v, "state")?, "CANCELLED" | "BOOT_POLICY_COMMITTED"),
        "unresolved ordinary boot"
    );
    issued(&v, &commands(root, &v, "boot")?, 17)?;
    if v["state"] == "CANCELLED" {
        ensure!(
            v["actionIntents"] == json!([]) && v["receiptSha256"].is_null(),
            "cancelled boot policy contains intent"
        );
    } else {
        let proof = verified(
            &root.join("receipts").join(format!("{name}.json")),
            &v["receiptSha256"],
            false,
        )?;
        ensure!(
            proof["issuedCommand"] == v["issuedCommand"],
            "boot command changed"
        );
        subset(
            &proof,
            json!({"id":name,"request":v["request"],"targetBefore":v["target"],"retiredBefore":v["retired"],"actionIntents":v["actionIntents"],
            "status":"BOOT_POLICY_COMMITTED","bootVerified":false,"kuraRecoveryVerified":false}),
        )?;
    }
    Ok(v)
}
pub fn boot(root: &Path) -> Result<()> {
    let journal = root.join("transaction.json");
    let confirmed = root.join("confirmed.json");
    if !exists(&journal)? {
        ensure!(!exists(&confirmed)?, "missing boot journal");
        return missing(root, false);
    }
    let current = boot_record(root, &journal)?;
    if exists(&confirmed)? {
        let original = boot_record(root, &confirmed)?;
        ensure!(
            original["state"] == "BOOT_POLICY_COMMITTED"
                && (current["state"] != "BOOT_POLICY_COMMITTED"
                    || assets::without(&current, &["commandDecisions"])?
                        == assets::without(&original, &["commandDecisions"])?),
            "confirmed boot policy changed"
        );
    } else {
        ensure!(
            current["state"] == "CANCELLED",
            "missing confirmed boot policy"
        );
    }
    Ok(())
}
pub fn cancelled(root: &Path, v: &Json) -> Result<()> {
    let p = &v["ordinary"];
    let op = named(p, "handoff-")?;
    named(v, "rec-")?;
    ensure!(
        p["cancelled"] == true
            && p["issued"] == false
            && p["verified"] == false
            && p["issued_command"].is_null()
            && p["observation"].is_null(),
        "unproven recovery cancellation"
    );
    let original = |suffix: &str, name: &str| {
        verified(
            &root
                .join("receipts")
                .join(format!("{op}.ordinary-{suffix}.json")),
            &p[name],
            true,
        )
    };
    let source = original("source", "source_sha256")?;
    let strip = |v: &Json| assets::without(v, &["state", "error", "ordinary"]);
    ensure!(
        source["state"] == "COMPLETED_APPROVED_CHECKS"
            && source["ordinary"].is_null()
            && strip(&source)? == strip(v)?,
        "original recovery changed"
    );
    let grant = original("grant", "grant_sha256")?;
    ensure!(
        grant["schema"] == 1 && grant["unit"] == p["unit"] && grant["profileId"] == p["profile_id"],
        "recovery grant differs"
    );
    let mut hashes = vec![field(p, "grant_sha256")?];
    for file in grant["profileFiles"]
        .as_array()
        .context("missing profile files")?
    {
        assert_digest(file, "sha256")?;
        hashes.push(field(file, "sha256")?);
    }
    ensure!(
        p["profile_digest"] == sha(hashes.join("\n")),
        "profile digest changed"
    );
    let outcome = json!({"id":op,"unit":p["unit"],"profileId":p["profile_id"],"state":"ORDINARY_CANCELLED","cancelled":true,
        "issued":false,"ordinaryUnitHandedOff":false,"scope":"administrator-selected-checks","kuraRecoveryVerified":false,"normalBootVerified":false});
    let binding = &p["cancel_command"];
    let decisions = commands(root, p, "recovery")?;
    if !binding.is_null() {
        ensure!(
            binding["operation"] == 29
                && decisions[field(binding, "commandId")?]["binding"] == *binding,
            "missing cancellation decision"
        );
    }
    for d in object(&decisions)?.values() {
        let a = &d["binding"];
        ensure!(
            d["recoveryId"] == v["id"] && d["handoffId"] == op,
            "unbound cancellation"
        );
        if a["operation"] == 21 {
            let expected = json!({"transactionId":op,"confirmToken":p["confirm_token"],"state":"ORDINARY_PREPARED","scope":"administrator-selected-checks",
                "kuraRecoveryVerified":false,"normalBootVerified":false,"profileId":p["profile_id"],"unit":p["unit"],"profileDigest":p["profile_digest"],
                "grantSha256":p["grant_sha256"],"sourceJournalSha256":p["source_sha256"],"snapshotSha256":p["highest_sha256"],"expiresAtUnixMs":p["expires_at"],
                "previousPid":p["old_normal_pid"],"componentPids":grant["componentPids"],"checkIds":grant["checkIds"]});
            ensure!(d["result"] == expected, "original handoff decision changed");
        } else {
            ensure!(
                a == binding && d["result"] == outcome,
                "cancellation decision changed"
            );
        }
    }
    ensure!(
        original("cancel", "receipt_sha256")?
            == json!({"schema":"yofc.agent.ordinary-cancel.v1","result":outcome,"sourceJournalSha256":p["source_sha256"],
        "grantSha256":p["grant_sha256"],"profileDigest":p["profile_digest"],"cancellationCommand":binding}),
        "cancellation proof changed"
    );
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn no_orphaned_control_or_boot_receipts() {
        let dir = tempfile::tempdir().unwrap();
        control(dir.path()).unwrap();
        boot(dir.path()).unwrap();
        fs::create_dir(dir.path().join("receipts")).unwrap();
        fs::write(dir.path().join("receipts/lost.json"), b"{}").unwrap();
        assert!(control(dir.path()).is_err());
        assert!(boot(dir.path()).is_err());
    }
    #[test]
    fn issued_command_must_belong_to_request() {
        let id = new_id();
        let a = json!({"commandId":id,"operation":25});
        let v = json!({"issuedCommand":a});
        let d = json!({(id):{"binding":a}});
        issued(&v, &d, 25).unwrap();
        assert!(issued(&v, &d, 27).is_err());
        assert!(issued(&v, &json!({}), 25).is_err());
    }
}
