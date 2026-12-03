use super::*;
use crate::{nm::ownership::AutomaticNatBoot, system_change::Guard};
use native::epoch::Epoch;
use std::time::Instant;

const UNIT: &str = "kura.service";

fn stopped() -> Result<()> {
    let systemctl = Path::new("/usr/bin/systemctl");
    crate::system_control::inspect_stopped_unit(systemctl, UNIT)?;
    let job = crate::process::run_isolated(
        systemctl, &["show", UNIT, "--all", "--property=Job"], Duration::from_secs(5),
    )?;
    ensure!(job.status.success() && job.stdout == b"Job=\n", "CONFLICT: original Core unit has a job");
    ensure!(absent(Path::new("/var/lib/kura-recovery-launch/selection.json"))?,
        "CONFLICT: Core has a conflicting recovery Main selection");
    Ok(())
}

pub(super) fn absent(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(true),
        result => { result?; Ok(false) }
    }
}

fn observe() -> Result<Value> {
    native::raw::observe(|| {
        let output = crate::process::run_isolated(
            Path::new("/usr/sbin/nft"), &["-j", "-a", "-p", "list", "ruleset"], Duration::from_secs(8),
        )?;
        ensure!(output.status.success(), "UNAVAILABLE: original native release kernel observation");
        Ok(serde_json::from_slice(&output.stdout)?)
    }, Instant::now() + Duration::from_secs(12))
}

fn read_record(path: &Path) -> Result<Option<Value>> {
    if absent(path)? {
        return Ok(None);
    }
    let original = BoundFile::open(path, MAX_RECEIPT)?;
    let value = serde_json::from_slice(&original.bytes)?;
    original.verify_binding()?;
    Ok(Some(value))
}

fn publish(path: &Path, record: &Value) -> Result<()> {
    let bytes = serde_json::to_vec(record)?;
    ensure!(bytes.len() as u64 <= MAX_RECEIPT, "RESOURCE_EXHAUSTED: original release execution record");
    durable::publish_new(path, &bytes, FileMetadata::private())
        .context("OUTCOME_UNKNOWN: query the original handback release")
}

pub(in crate::nm::handover) struct Execution {
    operation: uuid::Uuid,
    plan: Value,
    record: Value,
}

impl Execution {
    fn open(store: &Store, plan: Value, record: Value) -> Result<Self> {
        let review = &plan["review"];
        let root = store.root.parent().context("original release writer Root")?;
        let metadata = fs::symlink_metadata(root)?;
        let operation = serde_json::from_value(review["operationId"].clone())?;
        let epoch: Epoch = serde_json::from_value(review["physicalEpoch"].clone())?;
        epoch.validate()?;
        let kernel = &record["kernel"];
        let before = kernel["beforeGeneration"].as_u64().and_then(|n| u32::try_from(n).ok())
            .filter(|n| *n > 0).context("CONFLICT: original release kernel generation")?;
        let batch = &kernel["batch"];
        let after = if batch.is_null() { before } else {
            ensure!(*batch == json!({"expectedGeneration":before,"nftables":[{"delete":{"table":{
                "family":"inet","name":crate::nm::coordinator::NAT_TABLE
            }}}]}), "CONFLICT: original release kernel batch scope");
            native::next_generation(before)
        };
        ensure!(review["systemRoot"] == identity(&fs::symlink_metadata("/")?)
            && review["writerRoot"] == json!({"device":metadata.dev(),"inode":metadata.ino()})
            && record["schemaVersion"] == 1 && record["state"] == "NM_HANDBACK_RELEASE_INTENT"
            && record["operationId"] == json!(operation) && record["planSha256"] == digest(&plan)?
            && kernel["afterGeneration"] == after
            && ["beforeSha256", "afterSha256"].iter().all(|key| kernel[key].as_str().is_some_and(|s| hex(s, 64)))
            && (kernel["beforeSha256"] == kernel["afterSha256"]) == batch.is_null(),
            "CONFLICT: handback release execution belongs to another original");
        Ok(Self { operation, plan, record })
    }

    pub(in crate::nm::handover) fn files(&self) -> Result<startup::ReleaseFiles> {
        startup::ReleaseFiles::from_review(&self.plan["review"], self.operation)
    }

    fn kernel_issue(&self) -> Result<Value> {
        Ok(json!({"schemaVersion":1,"operationId":self.operation,
            "state":"NM_HANDBACK_RELEASE_NAT_ISSUED","intentSha256":digest(&self.record)?}))
    }

    fn verify_issue(&self, store: &Store) -> Result<bool> {
        let issue = read_record(&store.artifact(self.operation, "handback-release-nat-issued"))?;
        let has_batch = !self.record["kernel"]["batch"].is_null();
        if let Some(issue) = issue {
            ensure!(has_batch && issue == self.kernel_issue()?, "CONFLICT: original release kernel issuance");
            return Ok(true);
        }
        Ok(false)
    }

    fn receipt(&self, arguments: Value) -> Result<Value> {
        let kernel = &self.record["kernel"];
        Ok(json!({"schemaVersion":1,"state":"NM_HANDBACK_RELEASED","operationId":self.operation,
            "matrixOperationId":self.plan["review"]["matrixOperationId"],"restoreId":self.plan["review"]["restoreId"],
            "intentSha256":digest(&self.record)?,"reviewSha256":self.plan["reviewSha256"],
            "kernelSha256":kernel["afterSha256"],"kernelGeneration":kernel["afterGeneration"],
            "ordinaryArguments":arguments,"agentOwnerGrant":false,
            "kernelEffect":!kernel["batch"].is_null(),"unitActionsIssued":false}))
    }

    pub(in crate::nm::handover) fn completed(&self, store: &Store) -> Result<Option<Value>> {
        let Some(receipt) = read_record(&store.artifact(self.operation, "handback-release-receipt"))? else {
            return Ok(None);
        };
        ensure!(self.verify_issue(store)? != self.record["kernel"]["batch"].is_null()
            && receipt == self.receipt(self.files()?.reconcile(self.operation, false)?)?,
            "CONFLICT: original release completion proof changed");
        Ok(Some(receipt))
    }

    fn continue_original(&self, store: &Store, guard: &Guard, root: &Path) -> Result<Value> {
        let epoch: Epoch = serde_json::from_value(self.plan["review"]["physicalEpoch"].clone())?;
        epoch.require(&Epoch::capture()?)?;
        stopped()?;
        guard.require_original_exclusive(root)?;
        let kernel = &self.record["kernel"];
        let current = native::lineage::release_kernel_digest(&observe()?)?;
        if self.verify_issue(store)? {
            ensure!(kernel["afterSha256"] == current,
                "OUTCOME_UNKNOWN: issued release requires exact successor generation and readback");
        } else {
            ensure!(kernel["beforeSha256"] == current, "CONFLICT: release kernel changed before issuance");
            if !kernel["batch"].is_null() {
                stopped()?;
                guard.require_original_exclusive(root)?;
                epoch.require(&Epoch::capture()?)?;
                publish(&store.artifact(self.operation, "handback-release-nat-issued"), &self.kernel_issue()?)?;
                // The durable dispatch witness prevents any resend, even if the
                // netlink send or ACK is interrupted. Observe the original instead.
                let dispatched = native::raw::writer::dispatch(&kernel["batch"], Instant::now() + Duration::from_secs(10));
                let after = native::lineage::release_kernel_digest(&observe()?)?;
                ensure!(kernel["afterSha256"] == after,
                    "OUTCOME_UNKNOWN: original NAT effect has no exact readback ({dispatched:?})");
            }
        }
        epoch.require(&Epoch::capture()?)?;
        stopped()?;
        guard.require_original_exclusive(root)?;
        let arguments = self.files()?.reconcile(self.operation, true)?;
        ensure!(kernel["afterSha256"] == native::lineage::release_kernel_digest(&observe()?)?,
            "OUTCOME_UNKNOWN: kernel changed before the release receipt");
        epoch.require(&Epoch::capture()?)?;
        stopped()?;
        guard.require_original_exclusive(root)?;
        let done = self.receipt(arguments)?;
        publish(&store.artifact(self.operation, "handback-release-receipt"), &done)?;
        self.completed(store)?.context("OUTCOME_UNKNOWN: original release completion is missing")
    }
}

impl Store {
    pub(in crate::nm::handover) fn release_execution(&self, operation: uuid::Uuid) -> Result<Option<Execution>> {
        let Some(record) = read_record(&self.artifact(operation, "handback-release-intent"))? else {
            ensure!(absent(&self.artifact(operation, "handback-release-receipt"))?
                && absent(&self.artifact(operation, "handback-release-nat-issued"))?,
                "OUTCOME_UNKNOWN: original release execution intent missing");
            return Ok(None);
        };
        let plan = self.read_release_plan(operation)?;
        Execution::open(self, plan, record).map(Some)
    }

    pub(in crate::nm::handover) fn apply_release(
        &self, guard: &Guard, journal: &Journal, plan: Value, expected: &str,
        original_source: impl FnOnce() -> Result<(Value, Value)>,
    ) -> Result<Value> {
        let operation = journal.operation_id;
        let root = self.root.parent().context("original release writer Root")?;
        ensure!(plan["reviewSha256"] == expected, "CONFLICT: original handback release approval digest differs");
        let execution = if let Some(execution) = self.release_execution(operation)? {
            ensure!(execution.plan == plan, "CONFLICT: handback release plan changed");
            if let Some(receipt) = execution.completed(self)? {
                return Ok(receipt);
            }
            execution
        } else {
            stopped()?;
            let (review, inverse) = original_source()?;
            ensure!(plan["review"] == review, "CONFLICT: original release review changed");
            let lease = self.receipt(journal)?.lease_sha256.context("CONFLICT: original retired lease missing")?;
            let authority = AutomaticNatBoot::capture(root, &lease)?;
            let commands = if let Some(authority) = authority {
                ensure!(review["matrixOperationId"] == json!(authority.operation_id()),
                    "CONFLICT: automatic NAT belongs to another original matrix");
                authority.commands()?
            } else { Vec::new() };
            ensure!(review["startupFiles"]["unit"] == UNIT, "CONFLICT: release requires the fixed installed Core unit");
            let kernel = native::lineage::release_kernel(&observe()?, &inverse, &commands)?;
            let record = json!({"schemaVersion":1,"state":"NM_HANDBACK_RELEASE_INTENT","operationId":operation,
                "planSha256":digest(&plan)?,"kernel":kernel});
            let epoch: Epoch = serde_json::from_value(review["physicalEpoch"].clone())?;
            let execution = Execution::open(self, plan, record)?;
            epoch.require(&Epoch::capture()?)?;
            stopped()?;
            guard.require_original_exclusive(root)?;
            publish(&self.artifact(operation, "handback-release-intent"), &execution.record)?;
            execution
        };
        execution.continue_original(self, guard, root).context("OUTCOME_UNKNOWN: adjudicate original handback release")
    }
}
