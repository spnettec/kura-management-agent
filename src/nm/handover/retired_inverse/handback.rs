//! Authenticate both physical inverse receipts and the committed network edit on
//! the same Root before a stopped Core consumes a handback candidate.
use super::*;
use crate::nm::{coordinator::Coordinator, transaction};

impl Store {
    pub(in crate::nm::handover) fn handback_inverse(
        &self, root: &Path, retirement: &Value,
    ) -> Result<(Value, Value, Epoch, Value)> {
        let original = self.inverse_original(root, retirement)?;
        ensure!(original["state"] == "RETIRED_INVERSE_APPLIED",
            "OUTCOME_UNKNOWN: original inverse has no completed receipt");
        let approval = self.approval(retirement)?.context("CONFLICT: inverse approval missing")?;
        let epoch = Epoch::capture()?;
        let issued = record(&phase_path(root, &epoch, "issued"))?
            .context("OUTCOME_UNKNOWN: current inverse was not issued")?;
        require_issued(&issued, &approval, &epoch)?;
        let current = receipt(root, &epoch, &issued)?
            .context("OUTCOME_UNKNOWN: current inverse has no completed receipt")?;
        let metadata = fs::symlink_metadata(root)?;
        let root_id = json!({"device":metadata.dev(),"inode":metadata.ino()});
        ensure!(approval["review"]["writerRoot"] == root_id
                && current["operationId"] == original["operationId"]
                && current["reviewSha256"] == original["reviewSha256"],
            "CONFLICT: retired handback Root or approval changed");

        Ok((original, current, epoch, root_id))
    }

    pub(in crate::nm::handover) fn handback_source(
        &self, root: &Path, retirement: &Value, transfer: &native::Transfer,
        coordinator: &Coordinator, matrix: uuid::Uuid,
    ) -> Result<Value> {
        let (original, current, epoch, root_id) = self.handback_inverse(root, retirement)?;
        let dir = root.join("nm/history");
        let read = |suffix: &str| BoundFile::open(&dir.join(format!("{matrix}.{suffix}.json")), LIMIT);
        let (journal, intent, terminal, profile) =
            (read("journal")?, read("intent")?, read("receipt")?, read("profile.intent")?);
        let j: transaction::Journal = serde_json::from_slice(&journal.bytes)?;
        transaction::validate_intent(&j, &intent.bytes)?;
        transaction::validate_receipt(&j, &terminal.bytes)?;
        ensure!(j.operation_id == matrix && j.state == transaction::State::Committed && j.confirmed_decision,
            "CONFLICT: original committed matrix required");
        let mut records = j.action_intents.iter().filter(|v| v.action == "profile");
        let signature = durable::hash(&profile.bytes);
        ensure!(records.next().is_some_and(|record| record.sha256 == signature) && records.next().is_none(),
            "CONFLICT: archived profile action differs");
        let action: Value = serde_json::from_slice(&profile.bytes)?;
        ensure!(action["schemaVersion"] == 1 && action["operationId"] == json!(matrix)
            && action["action"] == "profile", "CONFLICT: archived profile intent binding");
        let mut proof = coordinator.retired_handback_network(transfer, &epoch, &current["readback"], &j, &action)?;
        for file in [&journal, &intent, &terminal, &profile] {
            file.verify_binding()?;
        }
        epoch.require(&Epoch::capture()?)?;
        proof["originalInverseSha256"] = json!(digest(&original)?);
        proof["currentInverseSha256"] = json!(digest(&current)?);
        proof["retirementSha256"] = retirement["retirementSha256"].clone();
        proof["profileIntentSha256"] = json!(signature);
        proof["matrixReceiptSha256"] = json!(durable::hash(&terminal.bytes));
        proof["writerRoot"] = root_id;
        proof["sourceProofSha256"] = json!(digest(&proof)?);
        Ok(proof)
    }
}
