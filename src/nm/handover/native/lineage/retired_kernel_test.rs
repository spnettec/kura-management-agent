//! Exercise a reviewed same-cardinality inverse on a copy of a retired gateway's
//! cold firewall. The created namespace has its own handles and generation.
use super::*;
use std::{
    os::unix::fs::MetadataExt,
    time::{Duration, Instant},
};

fn observe() -> Result<Snapshot> {
    let data = raw::observe(
        || {
            let output = crate::process::run(
                Path::new("/usr/sbin/nft"),
                &["-j", "-p", "list", "ruleset"],
                None,
                Duration::from_secs(10),
            )?;
            ensure!(output.status.success(), "fixture nft read failed");
            Ok(serde_json::from_slice(&output.stdout)?)
        },
        Instant::now() + Duration::from_secs(10),
    )?;
    Snapshot::read(&data)
}

fn record(root: &Path, name: &str, value: &Value) -> Result<()> {
    durable::publish_new(
        &root.join(name),
        &serde_json::to_vec(value)?,
        FileMetadata::private(),
    )
}

fn send(root: &Path, label: &str, batch: &Value) -> Result<()> {
    record(
        root,
        &format!("{label}-intent.json"),
        &json!({"generation":batch["expectedGeneration"],
        "batchSha256":digest(batch)?,"wireSha256":durable::hash(&raw::writer::encode(batch)?.0)}),
    )?;
    let reply = raw::writer::dispatch(batch, Instant::now() + Duration::from_secs(15));
    record(
        root,
        &format!("{label}-dispatch.json"),
        &json!({"ack":reply.is_ok(),"error":reply.as_ref().err().map(ToString::to_string)}),
    )?;
    reply
}

#[test]
#[ignore = "requires a new isolated Linux network namespace with a private captured source and reviewed batch"]
fn retired_inverse_kernel_readback() -> Result<()> {
    let root = PathBuf::from(std::env::var("YOFC_RETIRED_INVERSE_FIXTURE")?);
    let ns = fs::metadata("/proc/self/ns/net")?.ino();
    ensure!(
        ns != fs::metadata("/proc/1/ns/net")?.ino(),
        "host namespace cannot run retired inverse fixture"
    );
    let read =
        |name: &str| -> Result<Value> { Ok(serde_json::from_slice(&fs::read(root.join(name))?)?) };
    let input = read("source.json")?;
    let review = read("review.json")?;
    let mut batch = read("batch.json")?;
    ensure!(
        input["handover"] == review["operationId"]
            && input["bootId"] == review["physicalEpoch"]["bootId"]
            && input["retirementSha256"] == review["retirementSha256"]
            && review["batchSha256"] == digest(&batch)?
            && review["wireSha256"] == durable::hash(&raw::writer::encode(&batch)?.0),
        "original installed review differs from supplied batch"
    );
    let cold = Snapshot::read(&input["currentKernel"])?;
    let transfer: Transfer = serde_json::from_value(input["transfer"].clone())?;
    transfer.validate()?;
    let old = Snapshot::read(&transfer.original)?;
    let empty = observe()?;
    ensure!(
        empty.objects.is_empty() && empty.rules.is_empty(),
        "fixture requires an empty namespace"
    );
    // Read the settled gateway input only. Both publishers below send to this fresh netns.
    let writer_root = Path::new("/var/lib/kura-management-nm-writer");
    let (_, image) = crate::nm::handover::initialization::imported_boot_source(writer_root)?;
    let published = serde_json::from_value(read("networking-model.json")?)?;
    let baseline =
        image.prepare_independent_baseline(&published, &factory::canonical_source(&empty))?;
    record(
        &root,
        "invoked.json",
        &json!({"scope":"new namespace only","netInode":ns}),
    )?;
    let generation = baseline.generation;
    record(
        &root,
        "baseline-intent.json",
        &json!({"generation":generation,"wireSha256":baseline.wire_sha256}),
    )?;
    baseline.dispatch(Instant::now() + Duration::from_secs(15))?;
    let shared = factory::canonical_source(&observe()?);
    let shared_sha = image.verify_independent_readback(&shared, generation)?;
    record(
        &root,
        "baseline-confirmed.json",
        &json!({"baselineSha256":shared_sha}),
    )?;
    let overlay = image.prepare(&shared)?;
    let overlay_generation = overlay.generation;
    let overlay_shared = overlay.shared.clone();
    record(
        &root,
        "overlay-intent.json",
        &json!({"generation":overlay_generation,"shared":overlay_shared}),
    )?;
    overlay.dispatch(Instant::now() + Duration::from_secs(15))?;
    let prior = observe()?;
    image.readback(
        &factory::canonical_source(&prior),
        overlay_generation,
        overlay_shared.as_ref(),
    )?;
    record(
        &root,
        "overlay-confirmed.json",
        &json!({"kernelSha256":prior.digest()?}),
    )?;
    let mut mapping = BTreeMap::new();
    ensure!(
        cold.rules.keys().eq(prior.rules.keys()),
        "cold copy rule chains differ"
    );
    for (key, expected) in &cold.rules {
        let actual = &prior.rules[key];
        ensure!(expected.len() == actual.len(), "cold copy rule count");
        for (a, b) in expected.iter().zip(actual) {
            ensure!(
                without_handle(a) == without_handle(b)
                    && raw::same_semantics(payload(&cold, key, a)?, payload(&prior, key, b)?)?,
                "cold copy rule changed before inverse"
            );
            mapping.insert((key.clone(), handle(a)?), handle(b)?);
        }
    }
    let mut selected = BTreeSet::new();
    for command in batch["nftables"]
        .as_array_mut()
        .context("fixture reviewed rules")?
    {
        let rule = &mut command["replace"]["rule"];
        let key = chain(rule)?;
        let id = *mapping
            .get(&(key.clone(), handle(rule)?))
            .context("reviewed handle missing")?;
        ensure!(selected.insert((key, id)), "duplicate inverse selection");
        rule["handle"] = json!(id);
    }
    ensure!(!selected.is_empty(), "empty inverse fixture");
    batch["expectedGeneration"] = json!(prior.generation);
    send(&root, "inverse", &batch)?;
    let after = observe()?;
    ensure!(
        after.generation == prior.generation.map(next_generation)
            && after.objects == prior.objects
            && after.rules.keys().eq(prior.rules.keys()),
        "inverse generation or declarations differ"
    );
    let mut restored = 0;
    let mut retained = 0;
    for (key, before) in &prior.rules {
        let rows = &after.rules[key];
        ensure!(rows.len() == before.len(), "inverse rule count");
        for (i, (was, row)) in before.iter().zip(rows).enumerate() {
            if selected.contains(&(key.clone(), handle(was)?)) {
                let original = &old.rules.get(key).context("missing legacy chain")?[i];
                ensure!(
                    without_handle(original) == without_handle(row)
                        && raw::same_semantics(
                            payload(&old, key, original)?,
                            payload(&after, key, row)?
                        )?,
                    "selected inverse raw readback differs"
                );
                restored += 1;
            } else {
                ensure!(
                    was == row && payload(&prior, key, was)? == payload(&after, key, row)?,
                    "unselected rule or raw payload changed"
                );
                retained += 1;
            }
        }
    }
    ensure!(
        restored == selected.len(),
        "incomplete inverse verification"
    );
    let result = json!({"reviewedBatchSha256":review["batchSha256"],"namespaceInode":ns,
        "beforeGeneration":prior.generation,"afterGeneration":after.generation,
        "restoredOriginalRawRules":restored,"unchangedOtherRules":retained,"kernelAcknowledged":true});
    record(&root, "result.json", &result)?;
    println!("{result}");
    Ok(())
}
