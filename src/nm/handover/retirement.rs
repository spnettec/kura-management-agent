//! A create-only retirement decision for the original native owner. It
//! fences the retired participants without replacing their historical records.
use super::*;
use native::epoch::Epoch;

const RECORD_LIMIT: u64 = 16_384;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct StoppedSource {
    schema_version: u8,
    state: String,
    operation_id: uuid::Uuid,
    revision: u64,
    source_digest: String,
    cohort_digest: String,
    runtime_sha256: String,
    physical_epoch: Epoch,
    kernel_effect: bool,
    owner_grant: bool,
}

impl StoppedSource {
    fn validate(&self, id: uuid::Uuid) -> Result<()> {
        self.physical_epoch.validate()?;
        ensure!(self.schema_version == 1 && self.state == "STOPPED_SOURCE_VERIFIED"
            && self.operation_id == id && self.revision > 0
            && hex(&self.source_digest, 64) && hex(&self.cohort_digest, 64)
            && hex(&self.runtime_sha256, 64) && !self.kernel_effect && !self.owner_grant,
            "CONFLICT: retirement requires the original stopped source proof");
        Ok(())
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Retirement {
    schema_version: u8,
    operation_id: uuid::Uuid,
    plan_sha256: String,
    owner_receipt_sha256: String,
    owner_lease_sha256: String,
    startup_receipt_sha256: String,
    stopped_source: StoppedSource,
}

impl Store {
    fn retirement_path(&self) -> PathBuf {
        self.root.join("retirement.json")
    }

    pub(super) fn require_unretired(&self) -> Result<()> {
        match fs::symlink_metadata(self.retirement_path()) {
            Ok(_) => anyhow::bail!("FORBIDDEN: native ownership retired; query the original retirement"),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error.into()),
        }
    }

    fn retirement_record(&self, journal: &Journal, plan: &Plan, source: StoppedSource) -> Result<Retirement> {
        source.validate(journal.operation_id)?;
        ensure!(journal.state == State::Committed && plan.schema_version == 5,
            "FORBIDDEN: retirement requires the original committed native owner");
        let receipt = self.receipt(journal)?;
        let lease = self.lease(journal, plan, &receipt)?;
        lease.owner_proof.context("FORBIDDEN: original paired owner proof required")?.require_complete()?;
        Ok(Retirement {
            schema_version: 1,
            operation_id: journal.operation_id,
            plan_sha256: journal.plan_sha256.clone(),
            owner_receipt_sha256: journal.receipt_sha256.clone().context("CONFLICT: original owner receipt")?,
            owner_lease_sha256: receipt.lease_sha256.context("CONFLICT: original owner lease")?,
            startup_receipt_sha256: lease.startup_receipt_sha256.context("CONFLICT: original startup receipt")?,
            stopped_source: source,
        })
    }

    pub(super) fn retire_native(&self, journal: &Journal, plan: &Plan, source: Value) -> Result<Value> {
        self.require_unretired()?;
        let record = self.retirement_record(journal, plan, serde_json::from_value(source)?)?;
        record.stopped_source.physical_epoch.require(&Epoch::capture()?)?;
        durable::publish_new(&self.retirement_path(), &serde_json::to_vec(&record)?, FileMetadata::private())
            .context("OUTCOME_UNKNOWN: query the original retirement")?;
        self.retirement_original(journal, plan).context("OUTCOME_UNKNOWN: query the original retirement")
    }

    pub(super) fn retirement_original(&self, journal: &Journal, plan: &Plan) -> Result<Value> {
        let path = self.retirement_path();
        match fs::symlink_metadata(&path) {
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Err(error).context("NOT_FOUND: original retirement receipt");
            }
            Err(error) => return Err(error.into()),
        }
        let file = BoundFile::open(&path, RECORD_LIMIT)?;
        let record: Retirement = serde_json::from_slice(&file.bytes)?;
        let expected = self.retirement_record(journal, plan, record.stopped_source)?;
        ensure!(file.bytes == serde_json::to_vec(&expected)?, "CONFLICT: original retirement binding");
        file.verify_binding()?;
        Ok(json!({
            "schemaVersion": 1,
            "state": "RETIRED",
            "operationId": expected.operation_id,
            "retirementSha256": durable::hash(&file.bytes),
            "stoppedSource": expected.stopped_source,
            "kernelEffect": false,
            "unitActionsIssued": false
        }))
    }
}
