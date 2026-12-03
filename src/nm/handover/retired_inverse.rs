//! Once-only inverse for a retired native owner. The approval binds the
//! physical review; each boot has its own immutable issuance and outcome.
use super::*;
use crate::system_change::Guard;
use initialization::producer::Snapshot;
use native::epoch::Epoch;

mod handback;

const RECORD_LIMIT: u64 = 32 * 1024;

pub(crate) fn require_retired_native(root: &Path) -> Result<()> {
    let store = Store::new(root);
    let (journal, plan) = store
        .load()?
        .context("NOT_FOUND: original retired native owner")?;
    store.retirement_original(&journal, &plan)?;
    Ok(())
}

fn record(path: &Path) -> Result<Option<Value>> {
    match fs::symlink_metadata(path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        res => {
            res?;
        }
    }
    let original = BoundFile::open(path, RECORD_LIMIT)?;
    let value = serde_json::from_slice(&original.bytes)?;
    original.verify_binding()?;
    Ok(Some(value))
}

fn publish(path: &Path, value: &Value) -> Result<()> {
    let bytes = serde_json::to_vec(value)?;
    ensure!(
        bytes.len() <= RECORD_LIMIT as usize,
        "RESOURCE_EXHAUSTED: retired inverse evidence"
    );
    durable::publish_new(path, &bytes, FileMetadata::private())
        .context("OUTCOME_UNKNOWN: inspect the original retired inverse record")
}

fn phase_path(root: &Path, epoch: &Epoch, phase: &str) -> PathBuf {
    root.join("firewall")
        .join(format!("retired-inverse-{}-{phase}.json", epoch.boot_id()))
}

fn receipt(root: &Path, epoch: &Epoch, issued: &Value) -> Result<Option<Value>> {
    let Some(done) = record(&phase_path(root, epoch, "receipt"))? else {
        return Ok(None);
    };
    ensure!(
        done["issuedSha256"] == digest(issued)?
            && done["physicalEpoch"] == json!(epoch)
            && done["operationId"] == issued["operationId"]
            && done["state"] == "RETIRED_INVERSE_APPLIED"
            && done["readback"]["generation"].as_u64()
                == issued["expectedGeneration"]
                    .as_u64()
                    .and_then(|n| u32::try_from(n).ok())
                    .map(native::next_generation)
                    .map(u64::from)
            && done["readback"]["kernelSha256"]
                .as_str()
                .is_some_and(|v| hex(v, 64)),
        "CONFLICT: retired inverse receipt binding"
    );
    Ok(Some(done))
}

impl Store {
    fn approval_path(&self) -> PathBuf {
        self.root.join("retired-inverse-approval.json")
    }

    fn approval(&self, retirement: &Value) -> Result<Option<Value>> {
        let Some(approved) = record(&self.approval_path())? else {
            return Ok(None);
        };
        let review = &approved["review"];
        ensure!(
            approved["schemaVersion"] == 1
                && approved["reviewSha256"] == digest(review)?
                && review["retirementSha256"] == retirement["retirementSha256"]
                && review["operationId"] == retirement["operationId"]
                && review["state"] == "RETIRED_INVERSE_REVIEWED"
                && review["wireSha256"].as_str().is_some_and(|v| hex(v, 64)),
            "CONFLICT: retired inverse approval binding"
        );
        let epoch: Epoch = serde_json::from_value(review["physicalEpoch"].clone())?;
        epoch.validate()?;
        Ok(Some(approved))
    }

    pub(super) fn inverse_original(&self, root: &Path, retirement: &Value) -> Result<Value> {
        let Some(approval) = self.approval(retirement)? else {
            return Ok(json!({"state":"NO_APPROVAL","operationId":retirement["operationId"]}));
        };
        let review = &approval["review"];
        let epoch: Epoch = serde_json::from_value(review["physicalEpoch"].clone())?;
        let issued = record(&phase_path(root, &epoch, "issued"))?;
        if let Some(issued) = issued {
            require_issued(&issued, &approval, &epoch)?;
            if let Some(done) = receipt(root, &epoch, &issued)? {
                return Ok(done);
            }
            return Ok(
                json!({"state":"OUTCOME_UNKNOWN","operationId":review["operationId"],
                "reviewSha256":approval["reviewSha256"],"physicalEpoch":epoch}),
            );
        }
        ensure!(
            record(&phase_path(root, &epoch, "receipt"))?.is_none(),
            "CONFLICT: inverse issuance missing"
        );
        Ok(
            json!({"state":"RETIRED_INVERSE_PREPARED","operationId":review["operationId"],
            "reviewSha256":approval["reviewSha256"],"physicalEpoch":epoch,"kernelEffect":false}),
        )
    }

    pub(super) fn prepare_inverse(
        &self,
        retirement: &Value,
        review: Value,
        expected: &str,
    ) -> Result<Value> {
        ensure!(
            digest(&review)? == expected,
            "CONFLICT: retired inverse review digest changed"
        );
        let value = json!({"schemaVersion":1,"reviewSha256":expected,"review":review});
        ensure!(
            self.approval(retirement)?.is_none(),
            "CONFLICT: original inverse already authorized"
        );
        let staged = self
            .root
            .join(format!("retired-inverse-{expected}.prepared.json"));
        if let Some(old) = record(&staged)? {
            ensure!(old == value, "CONFLICT: prepared inverse binding changed");
        } else {
            publish(&staged, &value)?;
        }
        Ok(
            json!({"state":"RETIRED_INVERSE_PREPARED","operationId":retirement["operationId"],
            "reviewSha256":expected,"physicalEpoch":value["review"]["physicalEpoch"],"kernelEffect":false}),
        )
    }

    pub(super) fn apply_inverse(
        &self,
        root: &Path,
        guard: &Guard,
        retirement: &Value,
        transfer: &native::Transfer,
        coordinator: &crate::nm::coordinator::Coordinator,
        expected: &str,
    ) -> Result<Value> {
        let staged = record(
            &self
                .root
                .join(format!("retired-inverse-{expected}.prepared.json")),
        )?
        .context("NOT_FOUND: prepare this exact reviewed inverse before applying")?;
        ensure!(
            staged["reviewSha256"] == expected
                && digest(&staged["review"])? == expected
                && staged["review"]["retirementSha256"] == retirement["retirementSha256"]
                && staged["review"]["operationId"] == json!(transfer.operation_id),
            "CONFLICT: prepared inverse binding"
        );
        let epoch: Epoch = serde_json::from_value(staged["review"]["physicalEpoch"].clone())?;
        epoch.require(&Epoch::capture()?)?;
        if let Some(approved) = self.approval(retirement)? {
            ensure!(
                approved == staged,
                "CONFLICT: different inverse already authorized"
            );
        } else {
            let reviewed = review(coordinator, transfer, retirement)?;
            ensure!(
                reviewed == staged["review"],
                "CONFLICT: retired inverse review expired"
            );
            guard.require_original_exclusive(root)?;
            publish(&self.approval_path(), &staged)?;
        }
        let cohort = staged["review"]["cohortDigest"]
            .as_str()
            .context("CONFLICT: retired cohort")?;
        execute(
            root,
            guard,
            &staged,
            transfer,
            || coordinator.retired_kernel(transfer, cohort),
            true,
        )
    }
}

fn require_issued(issued: &Value, approval: &Value, epoch: &Epoch) -> Result<()> {
    ensure!(
        issued["physicalEpoch"] == json!(epoch)
            && issued["reviewSha256"] == approval["reviewSha256"]
            && issued["operationId"] == approval["review"]["operationId"]
            && issued["wireSha256"].as_str().is_some_and(|s| hex(s, 64))
            && issued["batchSha256"].as_str().is_some_and(|s| hex(s, 64)),
        "CONFLICT: retired inverse issuance binding"
    );
    if issued["physicalEpoch"] == approval["review"]["physicalEpoch"] {
        for key in ["expectedGeneration", "wireSha256", "batchSha256"] {
            ensure!(
                issued[key] == approval["review"][key],
                "CONFLICT: original retired inverse issuance differs"
            );
        }
    }
    Ok(())
}

/// The caller holds the original exclusive system-change lock. Only newly
/// published issuance can dispatch. Every subsequent call adjudicates by readback.
fn execute(
    root: &Path,
    guard: &Guard,
    approval: &Value,
    transfer: &native::Transfer,
    observe: impl Fn() -> Result<Value>,
    allow_issue: bool,
) -> Result<Value> {
    let actual_root = fs::symlink_metadata(root)?;
    ensure!(
        approval["review"]["writerRoot"]
            == json!({"device":actual_root.dev(),"inode":actual_root.ino()}),
        "CONFLICT: retired inverse belongs to another writer Root"
    );
    let snapshot = Snapshot::take(root)?;
    let epoch = Epoch::capture()?;
    snapshot.require_native_epoch(&epoch)?;
    let batch = snapshot.retired_rule_batch(transfer)?;
    let wire = native::raw::writer::encode(&batch)?.0;
    let issued = json!({"schemaVersion":1,"operationId":transfer.operation_id,"physicalEpoch":epoch,
        "expectedGeneration":batch["expectedGeneration"],"batchSha256":digest(&batch)?,
        "wireSha256":durable::hash(&wire),"reviewSha256":approval["reviewSha256"]});
    require_issued(&issued, approval, &epoch)?;
    let path = phase_path(root, &epoch, "issued");
    if let Some(original) = record(&path)? {
        ensure!(
            original == issued,
            "CONFLICT: retired inverse issuance differs from original lineage"
        );
    } else {
        ensure!(
            allow_issue && record(&phase_path(root, &epoch, "receipt"))?.is_none(),
            "OUTCOME_UNKNOWN: retired inverse requires its original issuance"
        );
        snapshot.require_native(&observe()?)?;
        guard.require_original_exclusive(root)?;
        snapshot.require_current(root)?;
        epoch.require(&Epoch::capture()?)?;
        publish(&path, &issued)?;
        native::raw::writer::dispatch(&batch, Instant::now() + Duration::from_secs(12)).context(
            "OUTCOME_UNKNOWN: query the original retired inverse; dispatch cannot be repeated",
        )?;
    }
    let proof = snapshot.retired_readback(transfer, &observe()?)?;
    epoch.require(&Epoch::capture()?)?;
    guard.require_original_exclusive(root)?;
    snapshot.require_current(root)?;
    let result = json!({"schemaVersion":1,"state":"RETIRED_INVERSE_APPLIED","operationId":transfer.operation_id,
        "physicalEpoch":epoch,"reviewSha256":approval["reviewSha256"],"issuedSha256":digest(&issued)?,"readback":proof});
    if let Some(original) = receipt(root, &epoch, &issued)? {
        ensure!(
            original == result,
            "CONFLICT: retired inverse physical result changed"
        );
    } else {
        publish(&phase_path(root, &epoch, "receipt"), &result)?;
    }
    Ok(result)
}

pub(super) fn review(
    coordinator: &crate::nm::coordinator::Coordinator,
    transfer: &native::Transfer,
    retirement: &Value,
) -> Result<Value> {
    let mut value = coordinator.review_retired_inverse(transfer)?;
    value["retirementSha256"] = retirement["retirementSha256"].clone();
    value["state"] = json!("RETIRED_INVERSE_REVIEWED");
    Ok(value)
}

/// Before normal boot restoration, handle an already issued inverse strictly by
/// readback. After a fresh confirmed base restore, apply the original completed
/// retirement decision using this boot's own rebound source and physical handles.
pub(crate) fn boot(
    root: &Path,
    guard: &Guard,
    after_base: bool,
    observe: impl Fn() -> Result<Value>,
) -> Result<Option<Value>> {
    let store = Store::new(root);
    if record(&store.approval_path())?.is_none() {
        return Ok(None);
    }
    let (journal, plan) = store
        .load()?
        .context("CONFLICT: original inverse owner missing")?;
    ensure!(store.release_execution(journal.operation_id)?.is_none(),
        "FORBIDDEN: original handback release prevents Agent firewall boot replay");
    let retired = store.retirement_original(&journal, &plan)?;
    let approval = store
        .approval(&retired)?
        .context("CONFLICT: original inverse approval disappeared")?;
    let transfer = plan
        .baseline
        .native_transfer
        .as_ref()
        .context("CONFLICT: original inverse transfer missing")?;
    let epoch = Epoch::capture()?;
    let original: Epoch = serde_json::from_value(approval["review"]["physicalEpoch"].clone())?;
    let issued = record(&phase_path(root, &epoch, "issued"))?.is_some();
    if original == epoch {
        // The original operation belongs to the installed root coordinator. A
        // duplicate boot job may verify its receipt but may never first issue it.
        if !issued {
            return Ok(None);
        }
        ensure!(
            store.inverse_original(root, &retired)?["state"] == "RETIRED_INVERSE_APPLIED",
            "OUTCOME_UNKNOWN: adjudicate the original issued inverse under the stopped coordinator"
        );
    } else {
        let result = store.inverse_original(root, &retired)?;
        if result["state"] != "RETIRED_INVERSE_APPLIED" {
            ensure!(
                !issued,
                "CONFLICT: cold inverse issuance without an original completion"
            );
            // Preserve the last confirmed firewall across boot even if a prior
            // inverse lost its reply. The incomplete authorization stays fenced.
            return Ok(None);
        }
        if !issued && !after_base {
            return Ok(None);
        }
    }
    execute(
        root,
        guard,
        &approval,
        transfer,
        observe,
        after_base && original != epoch,
    )
    .map(Some)
}
