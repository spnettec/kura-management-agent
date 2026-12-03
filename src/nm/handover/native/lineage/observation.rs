//! Effect-free physical observations. These plans never impersonate Transfer ACKs.
use super::*;

#[derive(Clone, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(in crate::nm) struct ObservationPlan {
    schema_version: u8,
    operation_id: uuid::Uuid,
    initialization_receipt_sha256: String,
    source_receipt_sha256: String,
    revision: u64,
    physical_epoch: epoch::Epoch,
    observed: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    automatic_nat: Option<crate::nm::ownership::AutomaticNatBoot>,
}

fn object_table(kind: &str, value: &Value) -> Result<(String, String)> {
    let family = value["family"]
        .as_str()
        .context("UNSUPPORTED: native object has no family provenance")?;
    let table = value[if kind == "table" { "name" } else { "table" }]
        .as_str()
        .context("UNSUPPORTED: native object has no table provenance")?;
    ensure!(
        !family.is_empty() && !table.is_empty(),
        "CONFLICT: empty native object identity"
    );
    Ok((family.into(), table.into()))
}

pub(super) fn require_automatic_nat(
    observed: &Snapshot, remainder: &Snapshot, commands: &[Value],
) -> Result<()> {
    let [table_command, chain_command, rule_commands @ ..] = commands else {
        anyhow::bail!("CONFLICT: automatic NAT policy has no table and chain");
    };
    let declarations = observed.objects.iter().filter(|entry| crate::nm::ownership::is_automatic_nat_object(entry));
    let actual: BTreeMap<_, _> = declarations.map(|entry| {
        let (kind, body) = entry.as_object().unwrap().iter().next().unwrap();
        (kind.as_str(), without_handle(body))
    }).collect();
    ensure!(actual.len() == 2 && observed.objects.len() == remainder.objects.len() + 2
        && actual.get("table") == Some(&table_command["create"]["table"])
        && actual.get("chain") == Some(&chain_command["add"]["chain"]),
        "CONFLICT: automatic NAT declarations differ from the confirmed policy");
    let key = Chain { family: "inet".into(), table: crate::nm::coordinator::NAT_TABLE.into(), name: "postrouting".into() };
    let rows = observed.rules.get(&key).context("CONFLICT: automatic NAT rules missing")?;
    ensure!(!rule_commands.is_empty() && rows.len() == rule_commands.len()
        && observed.rules.len() == remainder.rules.len() + 1,
        "CONFLICT: automatic NAT rule count or chain differs from the confirmed policy");
    for (row, command) in rows.iter().zip(rule_commands) {
        let wanted = &command["add"]["rule"];
        let raw = observed.payloads.get(&(key.clone(), handle(row)?))
            .context("CONFLICT: automatic NAT raw rule missing")?;
        ensure!(without_handle(row) == *wanted && raw::matcher::replacement_matches(raw, wanted)?,
            "CONFLICT: automatic NAT rule or raw expression differs from the confirmed policy");
    }
    Ok(())
}

impl CurrentSource {
    /// Recognize a single, independently authorized creation of automatic NAT.
    /// Full outside-table identity and the immediate kernel generation are required.
    pub(super) fn require_initial_nat(&self, observed: &Snapshot, commands: &[Value]) -> Result<()> {
        let table = crate::nm::coordinator::NAT_TABLE;
        let generation = self.snapshot.generation.context("CONFLICT: original native generation missing")?;
        ensure!(self.snapshot.table_absent(table) && observed.generation == Some(next_generation(generation)),
            "CONFLICT: automatic NAT must be the immediately succeeding native generation");

        let mut remainder = observed.clone();
        super::boot::remove_automatic_nat(&mut remainder);
        remainder.generation = Some(generation);
        ensure!(remainder.digest()? == self.snapshot.digest()?,
            "CONFLICT: native source changed outside the confirmed automatic NAT table");

        require_automatic_nat(observed, &remainder, commands)
    }

    pub(in crate::nm) fn observe_initial_automatic_nat(
        &self, operation_id: uuid::Uuid, physical_epoch: &epoch::Epoch, live: &Value,
        authority: &crate::nm::ownership::AutomaticNatBoot,
    ) -> Result<ObservationPlan> {
        self.require_initial_nat(&Snapshot::read(&canonical_source(live)?)?, &authority.commands()?)?;
        let mut plan = self.observe_source(operation_id, physical_epoch, live)?;
        plan.automatic_nat = Some(authority.clone());
        Ok(plan)
    }

    fn protected_objects(&self, snapshot: &Snapshot) -> Result<Vec<Value>> {
        let mut chains: BTreeSet<Chain> = self.selected.keys().cloned().collect();
        for family in ["ip", "ip6"] {
            for name in ["INPUT", "FORWARD", "OUTPUT"] {
                chains.insert(Chain {
                    family: family.into(),
                    table: "filter".into(),
                    name: name.into(),
                });
            }
        }
        let tables: BTreeSet<_> = chains
            .iter()
            .map(|key| (key.family.clone(), key.table.clone()))
            .collect();
        let mut protected = Vec::new();
        let mut receipts = BTreeSet::new();
        for entry in &snapshot.objects {
            let (kind, value) = entry.as_object().unwrap().iter().next().unwrap();
            let table = object_table(kind, value)?;
            let receipt = table.0 == "inet" && self.receipt_tables.contains(&table.1);
            let owned = receipt
                || kind == "table" && tables.contains(&table)
                || kind == "chain"
                    && chains.contains(&Chain {
                        family: table.0.clone(),
                        table: table.1.clone(),
                        name: value["name"]
                            .as_str()
                            .context("CONFLICT: native chain name")?
                            .into(),
                    });
            if owned {
                ensure!(
                    value["handle"].as_u64().is_some_and(|id| id > 0),
                    "UNSUPPORTED: protected declaration has no original kernel handle"
                );
                if receipt && kind == "table" {
                    receipts.insert(table.1);
                }
                protected.push(entry.clone());
            }
        }
        ensure!(
            receipts == self.receipt_tables,
            "CONFLICT: known native receipt table is missing"
        );
        // Receipt tables belong to original acknowledged operations in their entirety.
        for (key, rows) in &snapshot.rules {
            if key.family == "inet" && self.receipt_tables.contains(&key.table) {
                for row in rows {
                    let id = handle(row)?;
                    protected.push(json!({"receiptRule":row,
                        "rawSha256":snapshot.fingerprints.get(&(key.clone(),id)),
                        "rawPayload":snapshot.payloads.get(&(key.clone(),id))}));
                }
            }
        }
        protected.sort_by_key(Value::to_string);
        Ok(protected)
    }

    fn require_owned_native(&self, observed: &Snapshot) -> Result<()> {
        ensure!(
            self.snapshot.generation.is_some() && observed.generation.is_some(),
            "UNSUPPORTED: source observation requires complete generation evidence"
        );
        ensure!(
            self.snapshot.payloads.len() == self.snapshot.fingerprints.len()
                && observed.payloads.len() == observed.fingerprints.len(),
            "UNSUPPORTED: source observation requires complete raw parameter payloads"
        );
        ensure!(
            self.protected_objects(&self.snapshot)? == self.protected_objects(observed)?,
            "CONFLICT: protected native declaration or original receipt changed"
        );
        for (key, handles) in &self.selected {
            let actual = observed.rules.get(key).cloned().unwrap_or_default();
            let expected: BTreeSet<_> = handles.iter().copied().collect();
            let ordered = actual
                .iter()
                .map(handle)
                .collect::<Result<Vec<_>>>()?
                .into_iter()
                .filter(|id| expected.contains(id))
                .collect::<Vec<_>>();
            ensure!(
                &ordered == handles,
                "CONFLICT: owned native handles disappeared or changed order"
            );
            for id in handles {
                let identity = (key.clone(), *id);
                let before = self.snapshot.rules[key]
                    .iter()
                    .find(|row| row["handle"].as_u64() == Some(*id))
                    .context("CONFLICT: original owned rule missing")?;
                let after = actual
                    .iter()
                    .find(|row| row["handle"].as_u64() == Some(*id))
                    .context("CONFLICT: observed owned rule missing")?;
                ensure!(
                    before == after
                        && self.snapshot.fingerprints.get(&identity)
                            == observed.fingerprints.get(&identity)
                        && raw::same_semantics(
                            &self.snapshot.payloads[&identity],
                            &observed.payloads[&identity]
                        )?,
                    "CONFLICT: owned native rule metadata or complete raw semantics changed"
                );
            }
        }
        let mut checked = self.clone();
        checked.snapshot = observed.clone();
        checked.require_model()
    }

    /// Pure evidence construction,not a live owner grant or a native dispatch.
    pub(in crate::nm) fn observe_source(
        &self,
        operation_id: uuid::Uuid,
        physical_epoch: &epoch::Epoch,
        observed: &Value,
    ) -> Result<ObservationPlan> {
        self.require_epoch(physical_epoch)?;
        ensure!(
            !operation_id.is_nil()
                && self
                    .snapshot
                    .table_absent(&format!("yofc_fwt_{}", operation_id.simple()))
                && self
                    .snapshot
                    .table_absent(&format!("yofc_fwi_{}", operation_id.simple())),
            "CONFLICT: observation cannot reuse a native operation identity"
        );
        let observed = canonical_source(observed)?;
        let snapshot = Snapshot::read(&observed)?;
        self.require_owned_native(&snapshot)?;
        ensure!(
            snapshot.digest()? != self.snapshot.digest()?,
            "CONFLICT: physical source is unchanged;no observation event required"
        );
        Ok(ObservationPlan {
            schema_version: 1,
            operation_id,
            initialization_receipt_sha256: self.anchor.clone(),
            source_receipt_sha256: self.receipt.clone(),
            revision: self.revision,
            physical_epoch: physical_epoch.clone(),
            observed,
            automatic_nat: None,
        })
    }

    pub(in crate::nm) fn decode_observation(&self, bytes: &[u8]) -> Result<ObservationPlan> {
        let claimed: Value =
            serde_json::from_slice(bytes).context("CONFLICT: source observation encoding")?;
        let id = serde_json::from_value(claimed["operationId"].clone())?;
        let physical_epoch = serde_json::from_value(claimed["physicalEpoch"].clone())?;
        let actual = match claimed.get("automaticNat") {
            Some(value) => self.observe_initial_automatic_nat(id, &physical_epoch, &claimed["observed"],
                &serde_json::from_value(value.clone())?)?,
            None => self.observe_source(id, &physical_epoch, &claimed["observed"])?,
        };
        ensure!(
            claimed == serde_json::to_value(&actual)?,
            "CONFLICT: source observation differs from its original parent"
        );
        Ok(actual)
    }
}

impl ObservationPlan {
    pub(in crate::nm) fn require_archive(&self, root: &Path, lease: &str, stopped_nat: bool) -> Result<()> {
        match &self.automatic_nat {
            Some(authority) if stopped_nat => authority.require_initial_archive(root, lease, self.operation_id),
            None if !stopped_nat => Ok(()),
            _ => anyhow::bail!("CONFLICT: automatic NAT observation authority and journal differ"),
        }
    }

    pub(in crate::nm) fn operation(&self) -> uuid::Uuid {
        self.operation_id
    }
    pub(in crate::nm) fn require_native(&self, native: &Value) -> Result<()> {
        ensure!(
            Snapshot::read(&canonical_source(native)?)?.digest()?
                == Snapshot::read(&self.observed)?.digest()?,
            "CONFLICT: observed full native source changed before publication"
        );
        Ok(())
    }
    pub(in crate::nm) fn require_epoch(&self, physical_epoch: &epoch::Epoch) -> Result<()> {
        self.physical_epoch.require(physical_epoch)
    }
    pub(in crate::nm) fn settled_source(&self, parent: &CurrentSource) -> Result<CurrentSource> {
        let actual = match &self.automatic_nat {
            Some(authority) => parent.observe_initial_automatic_nat(
                self.operation_id, &self.physical_epoch, &self.observed, authority)?,
            None => parent.observe_source(self.operation_id, &self.physical_epoch, &self.observed)?,
        };
        ensure!(
            self == &actual,
            "CONFLICT: source observation parent changed"
        );
        let mut current = parent.clone();
        current.snapshot = Snapshot::read(&self.observed)?;
        current.receipt = digest(
            &json!({"schemaVersion":1,"domain":"nft.imported.current-source.observation.v1",
            "observation":self,"nativeSourceSha256":current.snapshot.digest()?,
            "knownReceiptTables":current.receipt_tables}),
        )?;
        Ok(current)
    }
    pub(in crate::nm) fn parameters(&self) -> Result<Value> {
        Ok(
            json!({"schemaVersion":1,"reviewKind":"nft.imported.source-observation.v1",
            "operationId":self.operation_id,"initializationReceiptSha256":self.initialization_receipt_sha256,
            "sourceReceiptSha256":self.source_receipt_sha256,"revision":self.revision,
            "observedNativeSha256":Snapshot::read(&self.observed)?.digest()?,"physicalEpoch":self.physical_epoch,
            "logicalRevisionChanged":false,"kernelEffect":false,"dispatched":false,"ownerGrant":false}),
        )
    }
}
