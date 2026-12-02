//! Pair the original Networking publication with each unmanaged physical row.
//! The compatibility compiler belongs to that publisher; the Agent overlay
//! still uses its separate typed compiler and the live baseline readback.
use super::*;
use kura_firewall_policy::{compile_publication_layout, netlink, parse_rendered, witness};
use std::time::Instant;

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct PublishedBaseline {
    schema_version: u8,
    root_scope: String,
    model_sha256: BTreeMap<String, String>,
    models: BTreeMap<String, String>,
}

pub(crate) struct IndependentBaseline {
    pub generation: u32,
    pub publisher_sha256: String,
    pub wire_sha256: String,
    wire: Vec<u8>,
    end: u32,
}

impl IndependentBaseline {
    pub(crate) fn dispatch(self, deadline: Instant) -> Result<()> {
        raw::wire::dispatch(
            &self.wire,
            kura_firewall_policy::publication::FIRST_SEQUENCE,
            self.end,
            deadline,
        )
    }
}

impl BootImage {
    pub(crate) fn requires_baseline(&self) -> bool {
        self.image.shared
    }

    pub(crate) fn verify_independent_baseline(&self, observed: &Value) -> Result<String> {
        let observed = Snapshot::read(observed)?;
        self.image.shared_batch(&self.source.snapshot, &observed)?;
        observed.digest()
    }

    pub(crate) fn verify_independent_readback(
        &self,
        observed: &Value,
        generation: u32,
    ) -> Result<String> {
        let canonical = canonical_source(observed)?;
        validate_boot_readback(&canonical, generation)?;
        self.verify_independent_baseline(&canonical)
    }

    pub(crate) fn is_source_epoch(&self, boot: uuid::Uuid, device: u64, inode: u64) -> bool {
        self.source
            .epoch
            .as_ref()
            .is_some_and(|epoch| epoch.identifies(boot, device, inode))
    }

    pub(crate) fn is_empty_namespace(observed: &Value) -> Result<bool> {
        let observed = Snapshot::read(observed)?;
        Ok(observed.objects.is_empty() && observed.rules.is_empty())
    }

    pub(crate) fn prepare_independent_baseline(
        &self,
        published: &PublishedBaseline,
        observed: &Value,
    ) -> Result<IndependentBaseline> {
        ensure!(
            self.image.shared && self.image.foreign_rule_count > 0,
            "UNSUPPORTED: no shared Networking boot rules"
        );
        let observed = Snapshot::read(observed)?;
        ensure!(
            observed.objects.is_empty() && observed.rules.is_empty(),
            "FORBIDDEN: Networking shared publication requires an empty network namespace"
        );
        let generation = observed
            .generation
            .context("CONFLICT: original baseline generation missing")?;
        ensure!(
            published.schema_version == 1
                && hex(&published.root_scope, 64)
                && published.models.len() == 2
                && published.model_sha256.len() == 2,
            "CONFLICT: incomplete original Networking boot models"
        );

        let mut commands = Vec::new();
        let mut declarations = Vec::new();
        let mut foreign_count = 0;
        let mut foreign_commands = Vec::new();
        for (key, family, number) in [("ipv4", "ip", 2), ("ipv6", "ip6", 10)] {
            let contents = published
                .models
                .get(key)
                .context("CONFLICT: original Networking family missing")?;
            ensure!(
                published.model_sha256.get(key) == Some(&durable::hash(contents.as_bytes())),
                "CONFLICT: original Networking renderer hash differs"
            );
            let parsed = parse_rendered(contents)?;
            for table in compile_publication_layout(family, &parsed)? {
                let object = json!({"table":{"family":family,"name":table.name}});
                declarations.push(object.clone());
                commands.push(json!({"create":object}));
                for chain in table.chains {
                    let key = Chain {
                        family: family.into(),
                        table: table.name.into(),
                        name: chain.name.into(),
                    };
                    let object = json!({"chain":declaration(&key, chain.policy)?});
                    declarations.push(object.clone());
                    commands.push(json!({"add":object}));
                    if table.name != "mangle" {
                        continue;
                    }
                    let mut foreign = self
                        .source
                        .snapshot
                        .rules
                        .get(&key)
                        .into_iter()
                        .flatten()
                        .filter(|row| {
                            !handle(row).is_ok_and(|id| {
                                self.image
                                    .managed
                                    .get(&key)
                                    .is_some_and(|rows| rows.contains_key(&id))
                            })
                        });
                    for terms in chain
                        .rules
                        .into_iter()
                        .filter(|terms| terms.last().is_some_and(|term| term.get("drop").is_some()))
                    {
                        let original = foreign
                            .next()
                            .context("CONFLICT: unexpected Networking DROP rule")?;
                        ensure!(
                            original.get("comment").is_none(),
                            "CONFLICT: Networking baseline rule userdata"
                        );
                        let id = handle(original)?;
                        let raw = self
                            .source
                            .snapshot
                            .payloads
                            .get(&(key.clone(), id))
                            .context("CONFLICT: original Networking rule lacks raw evidence")?;
                        let expressions = json!(with_counters(terms, counter_count(original)?)?);
                        let encoded = netlink::model_rule_attributes(&expressions, number)?;
                        let fields = netlink::checked_attributes(&encoded, &[4, 5])?;
                        ensure!(
                            witness::matches_expression_list(
                                &raw::decode(raw)?,
                                number,
                                netlink::required_attribute(&fields, 4)?
                            )?,
                            "CONFLICT: original Networking rule differs from the physical witness"
                        );
                        foreign_commands
                            .push(json!({"add":{"rule":{"family":family,"table":table.name,
                            "chain":chain.name,"expr":expressions}}}));
                        foreign_count += 1;
                    }
                    ensure!(
                        foreign.next().is_none(),
                        "CONFLICT: Networking model omits an original baseline rule"
                    );
                }
            }
        }
        declarations.sort_by_key(Value::to_string);
        ensure!(
            declarations == self.image.declarations
                && foreign_count == self.image.foreign_rule_count,
            "CONFLICT: Networking publication does not account for the entire original shared baseline"
        );
        commands.extend(foreign_commands);
        let (wire, end) = raw::writer::encode_independent_baseline(&json!({
            "expectedGeneration":generation,"nftables":commands
        }))?;
        Ok(IndependentBaseline {
            generation,
            publisher_sha256: digest(&json!({
                "rootScope":published.root_scope,"modelSha256":published.model_sha256
            }))?,
            wire_sha256: durable::hash(&wire),
            wire,
            end,
        })
    }
}
