//! Reconstruct the original selected rules in their slots between surviving
//! foreign rules. All command handles come from the current physical lineage.
use super::*;

fn payload<'a>(source: &'a Snapshot, key: &Chain, row: &Value) -> Result<&'a str> {
    source
        .payloads
        .get(&(key.clone(), handle(row)?))
        .map(String::as_str)
        .context("CONFLICT: retired inverse requires complete raw rule evidence")
}

fn restore_run(
    commands: &mut Vec<Value>,
    key: &Chain,
    original: &Snapshot,
    wanted: &[Value],
    owned: &[Value],
    next_foreign: Option<u64>,
) -> Result<()> {
    for (i, row) in wanted.iter().enumerate() {
        let mut value = without_handle(row);
        value["originalRawRule"] = json!(payload(original, key, row)?);
        let action = if let Some(current) = owned.get(i) {
            value["handle"] = json!(handle(current)?);
            "replace"
        } else if let Some(anchor) = next_foreign {
            value["handle"] = json!(anchor);
            "insert"
        } else {
            "add"
        };
        commands.push(json!({action: {"rule": value}}));
    }
    for row in owned.iter().skip(wanted.len()) {
        commands.push(
            json!({"delete":{"rule":{"family":key.family,"table":key.table,
            "chain":key.name,"handle":handle(row)?}}}),
        );
    }
    Ok(())
}

fn restore_chain(
    commands: &mut Vec<Value>,
    key: &Chain,
    original: &Snapshot,
    original_ids: &[u64],
    current: &Snapshot,
    selected: &[u64],
) -> Result<()> {
    let mut old = original
        .rules
        .get(key)
        .map(Vec::as_slice)
        .unwrap_or_default();
    let mut now = current
        .rules
        .get(key)
        .map(Vec::as_slice)
        .unwrap_or_default();
    loop {
        let i = old
            .iter()
            .position(|r| !original_ids.contains(&r["handle"].as_u64().unwrap()))
            .unwrap_or(old.len());
        let j = now
            .iter()
            .position(|r| !selected.contains(&r["handle"].as_u64().unwrap()))
            .unwrap_or(now.len());
        let anchor = match (old.get(i), now.get(j)) {
            (None, None) => None,
            (Some(a), Some(b)) => {
                ensure!(
                    without_handle(a) == without_handle(b)
                        && raw::same_semantics(
                            payload(original, key, a)?,
                            payload(current, key, b)?
                        )?,
                    "CONFLICT: retired inverse foreign rule order or raw expression changed"
                );
                Some(handle(b)?)
            }
            _ => anyhow::bail!("CONFLICT: retired inverse foreign rule count changed"),
        };
        restore_run(commands, key, original, &old[..i], &now[..j], anchor)?;
        if anchor.is_none() {
            return Ok(());
        }
        old = &old[i + 1..];
        now = &now[j + 1..];
    }
}

impl CurrentSource {
    pub(in crate::nm) fn retired_rule_batch(&self, transfer: &Transfer) -> Result<Value> {
        transfer.validate()?;
        self.require_model()?;
        let original = Snapshot::read(&transfer.original)?;
        let mut commands = Vec::new();
        let groups: BTreeMap<_, _> = transfer
            .rules
            .iter()
            .map(|g| (&g.chain, g.original.as_slice()))
            .collect();
        let keys: BTreeSet<_> = groups.keys().copied().chain(self.selected.keys()).collect();
        for key in keys {
            ensure!(mutable_chain(key), "FORBIDDEN: retired inverse chain scope");
            let old_ids = groups.get(key).copied().unwrap_or_default();
            let now_ids = self
                .selected
                .get(key)
                .map(Vec::as_slice)
                .unwrap_or_default();
            restore_chain(
                &mut commands,
                key,
                &original,
                old_ids,
                &self.snapshot,
                now_ids,
            )?;
        }
        for family in ["ip", "ip6"] {
            for name in ["INPUT", "OUTPUT", "FORWARD"] {
                let key = Chain {
                    family: family.into(),
                    table: "filter".into(),
                    name: name.into(),
                };
                let old = without_handle(original.find_chain(&key)?);
                let mut now = without_handle(self.snapshot.find_chain(&key)?);
                if now["policy"] != old["policy"] {
                    ensure!(
                        matches!(old["policy"].as_str(), Some("accept" | "drop")),
                        "CONFLICT: retired inverse original base policy"
                    );
                    now["policy"] = old["policy"].clone();
                    commands.push(json!({"add":{"chain":old}}));
                }
                ensure!(
                    now == old,
                    "CONFLICT: retired inverse base chain declaration changed"
                );
            }
        }
        let generation = self
            .snapshot
            .generation
            .context("CONFLICT: current native generation missing")?;
        Ok(json!({"expectedGeneration":generation,"nftables":commands}))
    }

    /// Prove the result independently of the commands that produced it. Original
    /// selected slots follow the transfer; all other slots keep their current
    /// physical identities, including rules added in separate NAT tables.
    pub(in crate::nm) fn retired_inverse_readback(
        &self,
        transfer: &Transfer,
        observed: &Value,
    ) -> Result<Value> {
        transfer.validate()?;
        self.require_model()?;
        let prior = &self.snapshot;
        let original = Snapshot::read(&transfer.original)?;
        let after = Snapshot::read(&canonical_source(observed)?)?;
        let generation = prior
            .generation
            .context("CONFLICT: inverse source generation missing")?;
        ensure!(
            after.generation == Some(next_generation(generation)),
            "OUTCOME_UNKNOWN: retired inverse requires the immediately succeeding generation"
        );

        let mut declarations = prior.objects.clone();
        for chain in declarations
            .iter_mut()
            .filter_map(|row| row.get_mut("chain"))
        {
            if matches!(chain["family"].as_str(), Some("ip" | "ip6"))
                && chain["table"] == "filter"
                && matches!(chain["name"].as_str(), Some("INPUT" | "OUTPUT" | "FORWARD"))
            {
                let key = Chain {
                    family: chain["family"].as_str().unwrap().into(),
                    table: "filter".into(),
                    name: chain["name"].as_str().unwrap().into(),
                };
                chain["policy"] = original.find_chain(&key)?["policy"].clone();
            }
        }
        declarations.sort_by_key(Value::to_string);
        ensure!(
            after.objects == declarations,
            "OUTCOME_UNKNOWN: retired inverse declarations changed"
        );
        let groups: BTreeMap<_, _> = transfer
            .rules
            .iter()
            .map(|g| (&g.chain, g.original.as_slice()))
            .collect();
        let keys: BTreeSet<_> = groups
            .keys()
            .copied()
            .chain(self.selected.keys())
            .chain(prior.rules.keys())
            .chain(after.rules.keys())
            .collect();
        let mut restored = 0usize;
        let mut retained = 0usize;
        for key in keys {
            let before = prior.rules.get(key).map(Vec::as_slice).unwrap_or_default();
            let actual = after.rules.get(key).map(Vec::as_slice).unwrap_or_default();
            let selected = self
                .selected
                .get(key)
                .map(Vec::as_slice)
                .unwrap_or_default();
            let mut foreign = before
                .iter()
                .filter(|row| !selected.contains(&row["handle"].as_u64().unwrap()));
            let touched = groups.contains_key(key) || self.selected.contains_key(key);
            let layout = if touched {
                original
                    .rules
                    .get(key)
                    .map(Vec::as_slice)
                    .unwrap_or_default()
            } else {
                before
            };
            let ids = groups.get(key).copied().unwrap_or_default();
            ensure!(
                actual.len() == layout.len(),
                "OUTCOME_UNKNOWN: retired inverse rule count changed"
            );
            for (expected, real) in layout.iter().zip(actual) {
                if ids.contains(&handle(expected)?) {
                    ensure!(
                        without_handle(expected) == without_handle(real)
                            && raw::same_semantics(
                                payload(&original, key, expected)?,
                                payload(&after, key, real)?
                            )?,
                        "OUTCOME_UNKNOWN: original selected rule or raw parameters differ"
                    );
                    restored += 1;
                } else {
                    let keep = foreign
                        .next()
                        .context("OUTCOME_UNKNOWN: retired inverse foreign slot missing")?;
                    ensure!(
                        keep == real && payload(prior, key, keep)? == payload(&after, key, real)?,
                        "OUTCOME_UNKNOWN: foreign rule handle, order or raw parameters changed"
                    );
                    retained += 1;
                }
            }
            ensure!(
                foreign.next().is_none(),
                "OUTCOME_UNKNOWN: retired inverse foreign rule disappeared"
            );
        }
        Ok(
            json!({"kernelSha256":after.digest()?,"generation":after.generation,
            "restoredOriginalRules":restored,"retainedRules":retained}),
        )
    }

    pub(in crate::nm) fn retired_inverse_review(
        &self,
        transfer: &Transfer,
        kernel: &Value,
    ) -> Result<Value> {
        self.require_native(kernel)?;
        let batch = self.retired_rule_batch(transfer)?;
        let (wire, _) = raw::writer::encode(&batch)?;
        Ok(
            json!({"operationId":transfer.operation_id,"revision":self.revision,
            "sourceReceiptSha256":self.receipt,"expectedGeneration":batch["expectedGeneration"],
            "ruleAndPolicyCommands":batch["nftables"].as_array().unwrap().len(),
            "batchSha256":digest(&batch)?,"wireSha256":durable::hash(&wire),"wireBytes":wire.len(),
            "kernelEffect":false,"writeEnabled":false}),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retired_inverse_targets_only_current_owned_handles_and_restores_original_raw_rules() {
        let (transfer, kernel, policy, prefixes) = super::super::tests::boot_source(true, false);
        let current = CurrentSource::from_acknowledged(
            &"a".repeat(64),
            1,
            policy,
            prefixes,
            &transfer,
            &kernel,
            false,
        )
        .unwrap();
        let original = Snapshot::read(&transfer.original).unwrap();
        let batch = current.retired_rule_batch(&transfer).unwrap();
        let review = current.retired_inverse_review(&transfer, &kernel).unwrap();
        assert_eq!(review["expectedGeneration"], kernel["kernelGeneration"]);
        assert_eq!(review["batchSha256"], digest(&batch).unwrap());
        assert_eq!(review["kernelEffect"], false);
        let mut restored = BTreeMap::<Chain, Vec<String>>::new();
        for command in batch["nftables"].as_array().unwrap() {
            let rule = &command["replace"]["rule"];
            let key = chain(rule).unwrap();
            assert!(current.selected[&key].contains(&handle(rule).unwrap()));
            restored
                .entry(key)
                .or_default()
                .push(rule["originalRawRule"].as_str().unwrap().into());
        }
        for group in &transfer.rules {
            let expected: Vec<_> = group
                .original
                .iter()
                .map(|id| original.payloads[&(group.chain.clone(), *id)].clone())
                .collect();
            assert_eq!(restored.remove(&group.chain).unwrap_or_default(), expected);
        }
        assert!(restored.is_empty());
        let mut drift = kernel.clone();
        drift["kernelGeneration"] = json!(next_generation(current.snapshot.generation.unwrap()));
        assert!(current.retired_inverse_review(&transfer, &drift).is_err());
    }

    #[test]
    fn inverse_readback_requires_next_generation_original_policy_and_all_foreign_slots() {
        let (transfer, kernel, policy, prefixes) = super::super::tests::boot_source(true, true);
        let source = CurrentSource::from_acknowledged(
            &"a".repeat(64),
            1,
            policy,
            prefixes,
            &transfer,
            &kernel,
            false,
        )
        .unwrap();
        let mut after = transfer.original.clone();
        after["nftables"].as_array_mut().unwrap().push(transfer.receipt(false).unwrap());
        after["kernelGeneration"] = json!(next_generation(source.snapshot.generation.unwrap()));
        let proof = source.retired_inverse_readback(&transfer, &after).unwrap();
        assert!(proof["retainedRules"].as_u64().unwrap() > 0);
        assert_eq!(
            proof["restoredOriginalRules"],
            json!(
                transfer
                    .rules
                    .iter()
                    .map(|g| g.original.len())
                    .sum::<usize>()
            )
        );
        assert!(source.retired_inverse_readback(&transfer, &kernel).is_err());
        let mut changed = after.clone();
        let chain = changed["nftables"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|row| row["chain"]["policy"] == "drop")
            .unwrap();
        chain["chain"]["policy"] = json!("accept");
        assert!(
            source
                .retired_inverse_readback(&transfer, &changed)
                .is_err()
        );
        let rows = after["nftables"].as_array_mut().unwrap();
        let i = rows.iter().position(|row| row["rule"].is_object()).unwrap();
        rows[i]["rule"]["comment"] = json!("different");
        assert!(source.retired_inverse_readback(&transfer, &after).is_err());
    }

    #[test]
    fn retired_inverse_remaps_foreign_anchor_and_checks_opaque_parameters_before_insertion() {
        let original = serde_json::from_str::<Value>(include_str!(
            "../../../fixtures/rich-raw-corpus-v35.json"
        ))
        .unwrap();
        let old = Snapshot::read(&original["source"]).unwrap();
        let key = Chain {
            family: "ip".into(),
            table: "filter".into(),
            name: "input-kura".into(),
        };
        let rows = &old.rules[&key];
        assert!(rows.len() > 2);
        let anchor = handle(&rows[2]).unwrap();
        let ids = rows.iter().map(handle).collect::<Result<Vec<_>>>().unwrap();
        let owned = ids
            .iter()
            .copied()
            .filter(|id| *id != anchor)
            .collect::<Vec<_>>();
        let mut live = old.clone();
        let mut foreign = rows[2].clone();
        foreign["handle"] = json!(88001);
        live.rules.insert(key.clone(), vec![foreign]);
        let bytes =
            super::super::tests::replace_handle(&old.payloads[&(key.clone(), anchor)], 88001);
        live.payloads.insert((key.clone(), 88001), bytes);
        let mut commands = Vec::new();
        restore_chain(&mut commands, &key, &old, &owned, &live, &[]).unwrap();
        assert_eq!(commands.len(), owned.len());
        assert!(
            commands[..2]
                .iter()
                .all(|cmd| cmd["insert"]["rule"]["handle"] == 88001)
        );
        assert!(
            commands[2..]
                .iter()
                .all(|cmd| cmd["add"]["rule"].is_object())
        );
        live.payloads.insert(
            (key.clone(), 88001),
            old.payloads[&(key.clone(), ids[0])].clone(),
        );
        assert!(restore_chain(&mut Vec::new(), &key, &old, &owned, &live, &[]).is_err());
    }
}

#[cfg(all(test, target_os = "linux"))]
#[path = "retired_kernel_test.rs"]
mod kernel;
