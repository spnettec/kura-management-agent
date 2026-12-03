//! Explicit stopped confirmed authority. A failed running/Core sample never
//! calls this path; selection and EX recheck use the actual original unit state.
use super::*;

impl Coordinator {
    #[cfg(target_os = "linux")]
    pub(in crate::nm) fn retired_kernel(&self, transfer: &handover::native::Transfer, cohort: &str) -> Result<Value> {
        let deadline = Instant::now() + Duration::from_secs(35);
        self.require_retirement_children_settled(deadline)?;
        let snapshot = Snapshot::take(&self.root)?;
        let (context, kernel) = self.imported_stopped_context(&snapshot, deadline, |_, live| Ok(live.clone()))?;
        ensure!(context.active.baseline.native_transfer.as_ref() == Some(transfer) && context.cohort == cohort,
            "CONFLICT: original stopped transfer or network cohort changed");
        self.require_retirement_children_settled(deadline)?;
        snapshot.require_current(&self.root)?;
        Ok(kernel)
    }

    #[cfg(target_os = "linux")]
    pub(in crate::nm) fn review_retired_inverse(&self, transfer: &handover::native::Transfer) -> Result<Value> {
        let deadline = Instant::now() + Duration::from_secs(35);
        self.require_retirement_children_settled(deadline)?;
        let snapshot = Snapshot::take(&self.root)?;
        let (context, mut result) = self.imported_stopped_context(&snapshot, deadline, |_, kernel| {
            snapshot.retired_inverse_review(transfer, kernel)
        })?;
        ensure!(context.active.binding.operation() == transfer.operation_id
            && context.active.baseline.native_transfer.as_ref() == Some(transfer),
            "CONFLICT: inverse transfer belongs to another original owner");
        let proof = Verified { context };
        self.recheck_imported_authority(&snapshot, &proof, deadline)?;
        self.require_retirement_children_settled(deadline)?;
        let RuntimeAuthority::Stopped { challenge, .. } = &proof.context.authority else {
            anyhow::bail!("FORBIDDEN: retired inverse requires the stopped original owner");
        };
        let root_metadata = std::fs::symlink_metadata(&self.root)?;
        use std::os::unix::fs::MetadataExt;
        result["writerRoot"] = json!({"device":root_metadata.dev(),"inode":root_metadata.ino()});
        result["physicalEpoch"] = serde_json::to_value(challenge.epoch())?;
        result["cohortDigest"] = json!(proof.cohort());
        Ok(result)
    }

    #[cfg(target_os = "linux")]
    pub(in crate::nm) fn review_stopped_retirement(&self, operation: uuid::Uuid) -> Result<Value> {
        let deadline = Instant::now() + Duration::from_secs(35);
        self.require_retirement_children_settled(deadline)?;
        let proof = self.review_stopped_source(operation)?;
        self.require_retirement_children_settled(deadline)?;
        Ok(proof)
    }

    #[cfg(target_os = "linux")]
    pub(in crate::nm) fn require_retirement_children_settled(&self, deadline: Instant) -> Result<()> {
        ensure!(self.journal()?.is_none(), "CONFLICT: archive the original NM transaction before retirement");
        ensure!(self.checkpoints(deadline)?.is_empty(), "CONFLICT: settle NetworkManager checkpoints before retirement");
        Ok(())
    }

    #[cfg(target_os = "linux")]
    pub(in crate::nm) fn stopped_nat(&self, parent: uuid::Uuid, operation: uuid::Uuid,
        approval: Option<(&Guard, &str, &Value)>,
    ) -> Result<Value> {
        let deadline = Instant::now() + Duration::from_secs(35);
        self.require_retirement_children_settled(deadline)?;
        let snapshot = Snapshot::take(&self.root)?;
        let (original, _) = self.handover.active_owner()?
            .context("FORBIDDEN: original stopped NM writer lease required")?;
        let owner = original.binding.lease_hash();
        let authority = ownership::AutomaticNatBoot::initial_archive(&self.root, owner, operation)?;
        let (context, plan) = self.imported_stopped_context(&snapshot, deadline, |epoch, kernel| {
            snapshot.stopped_nat_plan(operation, epoch, kernel, &authority)
        })?;
        ensure!(context.active.binding.operation() == parent && context.active.binding.lease_hash() == owner,
            "CONFLICT: automatic NAT belongs to another stopped owner");
        self.recheck_stopped_context(&snapshot, &context, deadline, |epoch, kernel| {
            plan.require_epoch(epoch)?;
            plan.require_native(kernel)
        })?;
        ensure!(authority == ownership::AutomaticNatBoot::initial_archive(&self.root, owner, operation)?,
            "CONFLICT: archived automatic NAT changed during observation");
        self.require_retirement_children_settled(deadline)?;
        snapshot.require_current(&self.root)?;
        let review = json!({"schemaVersion":1,"state":"STOPPED_NAT_SOURCE_REVIEWED","operationId":parent,
            "nmOperationId":operation,"nmReceiptSha256":authority.receipt_sha256(),"sourceDigest":snapshot.source(),
            "revision":snapshot.revision(),"cohortDigest":context.cohort,"nativePlan":plan.parameters()?,
            "kernelEffect":false,"ownerGrant":false});
        let Some((guard, original_token, expected)) = approval else { return Ok(review); };
        ensure!(review == *expected, "CONFLICT: approved stopped automatic NAT review changed");
        guard.require_original_exclusive(&self.root)?;
        let proof = Observed { context, plan };
        producer::observation::prepare_stopped_nat(&self.root, &snapshot, parent, original_token, &review, &proof)
    }

    /// The fixed local Root entry point holds the original shared guard across
    /// authentication and this entire read. No live JVM or mutation is needed.
    #[cfg(target_os = "linux")]
    pub(in crate::nm) fn review_stopped_source(&self, operation: uuid::Uuid) -> Result<Value> {
        let deadline = Instant::now() + Duration::from_secs(30);
        let snapshot = Snapshot::take(&self.root)?;
        let (context, ()) = self.imported_stopped_context(&snapshot, deadline, |_, native| {
            snapshot.require_native(native)
        })?;
        ensure!(
            context.active.binding.operation() == operation,
            "CONFLICT: stopped source belongs to another original ownership plan"
        );
        let proof = Verified { context };
        self.recheck_imported_authority(&snapshot, &proof, deadline)?;
        let RuntimeAuthority::Stopped { challenge, .. } = &proof.context.authority else {
            anyhow::bail!("FORBIDDEN: stopped source requires separate stopped authority");
        };
        Ok(json!({
            "schemaVersion": 1,
            "state": "STOPPED_SOURCE_VERIFIED",
            "operationId": operation,
            "revision": snapshot.revision(),
            "sourceDigest": snapshot.source(),
            "cohortDigest": proof.cohort(),
            "runtimeSha256": proof.runtime_hash(),
            "physicalEpoch": challenge.epoch(),
            "kernelEffect": false,
            "ownerGrant": false
        }))
    }

    pub(super) fn imported_stopped_context<T>(
        &self,
        snapshot: &Snapshot,
        deadline: Instant,
        validate_native: impl FnOnce(&handover::native::epoch::Epoch, &Value) -> Result<T>,
    ) -> Result<(CurrentContext, T)> {
        let (active, original_owner) = self
            .handover
            .active_owner()?
            .context("FORBIDDEN: stopped proposal requires complete active original owner")?;
        snapshot.require_original(&active.binding)?;
        original_owner.require_complete()?;
        let (original, challenge) = self
            .handover
            .stopped_runtime_challenge(&self.startup_systemctl)?;
        let cohort = self.imported_network_cohort(&active, deadline)?;
        let epoch = handover::native::epoch::Epoch::capture()?;
        snapshot.require_native_epoch(&epoch)?;
        challenge.epoch().require(&epoch)?;
        let checked = validate_native(&epoch, &self.original_native_source(deadline)?)?;
        epoch.require(&handover::native::epoch::Epoch::capture()?)?;
        self.handover
            .stopped_runtime_finish(&original, &challenge, &self.startup_systemctl)?;
        let (again, owner) = self
            .handover
            .active_owner()?
            .context("FORBIDDEN: original stopped ownership no longer active")?;
        ensure!(
            again == active && owner == original_owner && Instant::now() < deadline,
            "CONFLICT: original stopped owner changed or observation expired"
        );
        let runtime_hash = challenge.runtime_digest()?;
        let context = CurrentContext {
            source_stamp: snapshot.stamp().into(),
            active,
            original_owner,
            cohort,
            deadline,
            authority: RuntimeAuthority::Stopped {
                original: Box::new(original),
                challenge: Box::new(challenge),
            },
            runtime_hash,
        };
        context.require(snapshot)?;
        Ok((context, checked))
    }

    pub(super) fn recheck_stopped_context(
        &self,
        snapshot: &Snapshot,
        proof: &CurrentContext,
        deadline: Instant,
        validate_native: impl FnOnce(&handover::native::epoch::Epoch, &Value) -> Result<()>,
    ) -> Result<()> {
        proof.require(snapshot)?;
        let RuntimeAuthority::Stopped {
            original,
            challenge,
        } = &proof.authority
        else {
            anyhow::bail!("FORBIDDEN: separate stopped confirmed capability required");
        };
        ensure!(
            proof.runtime_hash == challenge.runtime_digest()?,
            "CONFLICT: stopped runtime audit binding changed"
        );
        self.handover
            .stopped_runtime_finish(original, challenge, &self.startup_systemctl)?;
        ensure!(
            self.imported_network_cohort(&proof.active, deadline)? == proof.cohort,
            "CONFLICT: stopped original network cohort changed during review"
        );
        let epoch = handover::native::epoch::Epoch::capture()?;
        snapshot.require_native_epoch(&epoch)?;
        challenge.epoch().require(&epoch)?;
        validate_native(&epoch, &self.original_native_source(deadline)?)?;
        epoch.require(&handover::native::epoch::Epoch::capture()?)?;
        self.handover
            .stopped_runtime_finish(original, challenge, &self.startup_systemctl)?;
        proof.require(snapshot)
    }
}

#[cfg(target_os = "linux")]
impl Coordinator {
    pub(in crate::nm) fn retired_handback_network(
        &self, transfer: &handover::native::Transfer, expected_epoch: &handover::native::epoch::Epoch,
        inverse: &Value, journal: &transaction::Journal, action: &Value,
    ) -> Result<Value> {
        let deadline = Instant::now() + Duration::from_secs(45);
        let snapshot = Snapshot::take(&self.root)?;
        self.require_retirement_children_settled(deadline)?;
        let check_inverse = |epoch: &handover::native::epoch::Epoch, kernel: &Value| {
            expected_epoch.require(epoch)?;
            ensure!(snapshot.retired_readback(transfer, kernel)? == *inverse,
                "CONFLICT: observed firewall differs from the completed inverse");
            Ok(())
        };
        let (context, ()) = self.imported_stopped_context(&snapshot, deadline, check_inverse)?;
        ensure!(context.active.baseline.native_transfer.as_ref() == Some(transfer)
            && journal.delegation_binding.as_ref() == Some(&context.active.binding),
            "CONFLICT: archived matrix belongs to another native owner");
        let (source, devices) = self.source.capture(deadline)?;
        context.active.baseline.validate_current(&self.source.config.interfaces, &devices)?;
        let input = self.input(journal)?;
        let edited = edited_surface(&input.changes)?;
        let rows = action["profiles"].as_array().context("CONFLICT: missing archived profile edits")?;
        let mut seen = std::collections::BTreeSet::new();
        for row in rows {
            let name = row["interface"].as_str().context("CONFLICT: missing archived interface")?;
            let expected = edited.get(name).context("CONFLICT: undeclared archived interface")?;
            ensure!(seen.insert(name) && canonical_edit_surface(expected)? == canonical_edit_surface(&row["edited"])?,
                "CONFLICT: archived edits differ from the original matrix");
            let profile = devices.iter().find(|d| d.interface == name)
                .and_then(|d| d.active_profile.as_ref()).context("CONFLICT: original active profile absent")?;
            ensure!(Some(profile.uuid.as_str()) == row["uuid"].as_str() && !profile.unsaved,
                "CONFLICT: archived profile differs from the current persistent profile");
            for (live, key) in [(&profile.settings, "settings"), (&profile.applied, "applied")] {
                let wanted = row.get(key).filter(|v| v.is_object()).context("CONFLICT: missing archived settings")?;
                verify_edited_fields(live, wanted, &row["edited"])?;
            }
        }
        ensure!(!seen.is_empty() && Some(seen.len()) == edited.as_object().map(|v| v.len()),
            "CONFLICT: incomplete archived network edits");
        self.recheck_stopped_context(&snapshot, &context, deadline, check_inverse)?;
        ensure!(self.source.snapshot(deadline)?["sourceDigest"] == source["sourceDigest"],
            "CONFLICT: active NM profiles changed during handback observation");
        self.require_retirement_children_settled(deadline)?;
        snapshot.require_current(&self.root)?;
        Ok(json!({"schemaVersion":1,"state":"RETIRED_HANDBACK_SOURCE_VERIFIED",
            "operationId":transfer.operation_id,"matrixOperationId":journal.operation_id,
            "physicalEpoch":expected_epoch,"networkSourceDigest":source["sourceDigest"],
            "cohortDigest":context.cohort,"runtimeSha256":context.runtime_hash,"ownerGrant":false}))
    }
}
