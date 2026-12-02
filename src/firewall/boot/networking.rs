//! Once-only Networking baseline publication before the independent Agent overlay.
use super::*;
use crate::nm::handover::initialization::{BootImage, PublishedBaseline, imported_boot_source};
use std::time::{Duration, Instant};

const SOURCE: &str = "/opt/eclipse/kura/libexec/addons/networking/kura_firewall_boot.py";

#[derive(Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Intent {
    schema_version: u8,
    boot_id: Uuid,
    scope: Scope,
    publisher_sha256: String,
    wire_sha256: String,
    generation: u32,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Receipt {
    intent: Intent,
    intent_sha256: String,
    baseline_sha256: String,
}

fn state(root: &Path) -> PathBuf {
    root.join("firewall/networking-baseline")
}

impl Intent {
    fn validate(&self, root: &Path) -> Result<()> {
        let metadata = fs::symlink_metadata(root)?;
        ensure!(
            self.schema_version == 1
                && !self.boot_id.is_nil()
                && self.generation > 0
                && (metadata.dev(), metadata.ino())
                    == (self.scope.root_device, self.scope.root_inode)
                && self.scope.net_inode > 0
                && self.scope.revision > 0
                && [
                    &self.scope.owner_lease_sha256,
                    &self.scope.confirmed_sha256,
                    &self.publisher_sha256,
                    &self.wire_sha256
                ]
                .into_iter()
                .all(|value| valid_digest(value)),
            "CONFLICT: original Networking baseline intent"
        );
        Ok(())
    }

    fn require_current(&self, root: &Path, guard: &Guard) -> Result<()> {
        self.validate(root)?;
        guard.require_original_exclusive(root)?;
        ensure!(
            imported::kernel_identity()?
                == (self.boot_id, self.scope.net_device, self.scope.net_inode),
            "CONFLICT: original Networking baseline physical scope changed"
        );
        Ok(())
    }
}

fn loaded(root: &Path, id: Uuid) -> Result<Option<Receipt>> {
    let Some((receipt, _)) = optional::<Receipt>(&receipt_path(&state(root), id))? else {
        return Ok(None);
    };
    receipt.intent.validate(root)?;
    ensure!(
        receipt.intent.boot_id == id
            && valid_digest(&receipt.baseline_sha256)
            && receipt.intent_sha256 == durable::hash(&serde_json::to_vec(&receipt.intent)?),
        "CONFLICT: original Networking baseline receipt binding"
    );
    Ok(Some(receipt))
}

fn pending_record(root: &Path) -> Result<Option<(Intent, Option<Receipt>)>> {
    let path = state(root);
    match fs::symlink_metadata(&path) {
        Ok(_) => {
            directory(path.parent().context("Networking firewall parent")?, true)?;
            directory(&path, true)?;
        }
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    }
    let Some((intent, raw)) = optional::<Intent>(&path.join(PENDING))? else {
        return Ok(None);
    };
    intent.validate(root)?;
    let receipt = loaded(root, intent.boot_id)?;
    ensure!(
        receipt.as_ref().is_none_or(
            |receipt| receipt.intent == intent && receipt.intent_sha256 == durable::hash(&raw)
        ),
        "CONFLICT: pending Networking baseline differs from its original receipt"
    );
    Ok(Some((intent, receipt)))
}

pub(super) fn admit(root: &Path) -> Result<()> {
    ensure!(
        pending_record(root)?.is_none_or(|(_, receipt)| receipt.is_some()),
        "OUTCOME_UNKNOWN: preserve original Networking baseline intent"
    );
    Ok(())
}

pub(super) fn original(root: &Path) -> Result<Value> {
    if let Some((intent, receipt)) = pending_record(root)? {
        return Ok(
            json!({"state":if receipt.is_some() {"PUBLISHED"} else {"OUTCOME_UNKNOWN"},
            "bootId":intent.boot_id,"wireSha256":intent.wire_sha256}),
        );
    }
    if let Some(receipt) = loaded(root, current_boot_id()?)? {
        return Ok(json!({"state":"PUBLISHED","bootId":receipt.intent.boot_id,
            "baselineSha256":receipt.baseline_sha256,"wireSha256":receipt.intent.wire_sha256}));
    }
    Ok(json!({"state":"NO_RECORD"}))
}

fn source() -> Result<PublishedBaseline> {
    let path = fs::canonicalize(SOURCE)?;
    ensure!(
        path.starts_with("/opt/eclipse")
            && path.ends_with("libexec/addons/networking/kura_firewall_boot.py"),
        "FORBIDDEN: installed Networking publisher path"
    );
    for parent in path.ancestors().skip(1) {
        directory(parent, false)?;
    }
    let metadata = fs::symlink_metadata(&path)?;
    ensure!(
        metadata.is_file()
            && metadata.nlink() == 1
            && metadata.uid() == 0
            && metadata.mode() & 0o7022 == 0,
        "FORBIDDEN: unsafe installed Networking publisher"
    );
    let output = crate::process::run_isolated(
        Path::new("/usr/bin/python3"),
        &[
            "-I",
            "-B",
            path.to_str()
                .context("Networking publisher path encoding")?,
            "shared-model",
        ],
        Duration::from_secs(40),
    )?;
    ensure!(
        output.status.success(),
        "CONFLICT: original Networking publication unavailable ({})",
        String::from_utf8_lossy(&output.stderr).trim()
    );
    let current = fs::symlink_metadata(&path)?;
    ensure!(
        fs::canonicalize(SOURCE)? == path
            && (
                current.dev(),
                current.ino(),
                current.ctime(),
                current.ctime_nsec()
            ) == (
                metadata.dev(),
                metadata.ino(),
                metadata.ctime(),
                metadata.ctime_nsec()
            ),
        "CONFLICT: installed Networking publisher changed"
    );
    Ok(serde_json::from_slice(&output.stdout)?)
}

pub(super) fn publish_baseline(root: &Path, guard: &Guard) -> Result<Value> {
    let (owner, image) = imported_boot_source(root)?;
    let (boot, net_device, net_inode) = imported::kernel_identity()?;
    if !image.requires_baseline() || image.is_source_epoch(boot, net_device, net_inode) {
        return Ok(json!({"state":"NO_PUBLICATION_REQUIRED"}));
    }
    let firewall = Firewall::with_state(root.into(), root.join("firewall"), None);
    let observe = || {
        BootImage::observe(
            || {
                Ok(serde_json::from_str(
                    &firewall.run_nft(&["-j", "-p", "list", "ruleset"], None)?,
                )?)
            },
            Instant::now() + Duration::from_secs(12),
        )
    };
    let live = observe()?;
    if let Some(receipt) = loaded(root, boot)? {
        receipt.intent.require_current(root, guard)?;
        ensure!(
            owner == receipt.intent.scope.owner_lease_sha256
                && image.source_sha256() == receipt.intent.scope.confirmed_sha256
                && image.verify_independent_baseline(&live)? == receipt.baseline_sha256,
            "CONFLICT: completed Networking baseline changed; no re-dispatch"
        );
        if pending_record(root)?.is_some_and(|(intent, _)| intent.boot_id == boot) {
            durable::remove(&state(root).join(PENDING))?;
        }
        return Ok(json!({"state":"ALREADY_PUBLISHED","bootId":boot}));
    }
    if !BootImage::is_empty_namespace(&live)? {
        image.verify_independent_baseline(&live)?;
        return Ok(json!({"state":"EXTERNAL_BASELINE_PRESENT","bootId":boot}));
    }

    super::super::require_forwarding(image.forwarding_families()?)?;
    let staged = image.prepare_independent_baseline(&source()?, &live)?;
    let metadata = fs::symlink_metadata(root)?;
    let intent = Intent {
        schema_version: 1,
        boot_id: boot,
        generation: staged.generation,
        publisher_sha256: staged.publisher_sha256.clone(),
        wire_sha256: staged.wire_sha256.clone(),
        scope: Scope {
            root_device: metadata.dev(),
            root_inode: metadata.ino(),
            net_device,
            net_inode,
            owner_lease_sha256: owner,
            confirmed_sha256: image.source_sha256().into(),
            revision: image.revision(),
        },
    };
    intent.require_current(root, guard)?;
    let path = state(root);
    durable::directory(&path)?;
    let pending = path.join(PENDING);
    if pending_record(root)?.is_some() {
        durable::remove(&pending)?;
    }
    let intent_sha256 = durable::hash(&publish(&pending, &intent)?);
    intent.require_current(root, guard)?;
    staged
        .dispatch(Instant::now() + Duration::from_secs(10))
        .context("OUTCOME_UNKNOWN: original Networking baseline dispatch")?;
    let readback =
        observe().context("OUTCOME_UNKNOWN: original Networking baseline observation")?;
    let baseline_sha256 = image
        .verify_independent_readback(&readback, intent.generation)
        .context("OUTCOME_UNKNOWN: original Networking baseline readback")?;
    intent.require_current(root, guard)?;
    let receipt = Receipt {
        intent,
        intent_sha256,
        baseline_sha256,
    };
    publish(&receipt_path(&path, boot), &receipt)?;
    durable::remove(&pending)?;
    Ok(json!({"state":"PUBLISHED","bootId":boot,"baselineSha256":receipt.baseline_sha256}))
}
