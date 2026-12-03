//! Preserve the completed writer generation before opening the active state slots.
//! The exclusive root lock and durable head fence the transition across interruption.
use super::*;
use crate::system_change::Guard;

const HISTORY: &str = "nm-owner-history";
const SLOTS: &[&str] = &[
    "firewall",
    "nm-template",
    "nm/nat-confirmed.json",
    "nm-ownership",
];

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Identity {
    device: u64,
    inode: u64,
}

impl Identity {
    fn at(path: &Path) -> Result<Self> {
        let meta = fs::symlink_metadata(path)?;
        ensure!(
            meta.is_dir() && meta.uid() == 0 && meta.mode() & 0o022 == 0,
            "FORBIDDEN: protected ownership history directory required"
        );
        Ok(Self {
            device: meta.dev(),
            inode: meta.ino(),
        })
    }
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Entry {
    path: PathBuf,
    device: u64,
    inode: u64,
    mode: u32,
    gid: u32,
    sha256: Option<String>,
}

fn inventory(path: &Path, base: &Path, entries: &mut Vec<Entry>, depth: usize) -> Result<()> {
    ensure!(
        entries.len() < 4096 && depth < 16,
        "RESOURCE_EXHAUSTED: ownership history inventory"
    );
    let meta = fs::symlink_metadata(path)?;
    ensure!(
        meta.uid() == 0 && (meta.is_file() || meta.is_dir()) && meta.mode() & 0o077 == 0,
        "FORBIDDEN: unsafe ownership history member"
    );
    let sha256 = if meta.is_dir() {
        None
    } else {
        let file = BoundFile::open_owned(path, 8 * LIMIT, FileMetadata::from_fs(&meta))?;
        ensure!(
            file.observed.ino() == meta.ino() && file.observed.dev() == meta.dev(),
            "CONFLICT: ownership history member changed while reading"
        );
        Some(durable::hash(&file.bytes))
    };
    entries.push(Entry {
        path: path.strip_prefix(base)?.into(),
        device: meta.dev(),
        inode: meta.ino(),
        mode: meta.mode(),
        gid: meta.gid(),
        sha256,
    });
    if meta.is_dir() {
        for child in fs::read_dir(path)? {
            inventory(&child?.path(), base, entries, depth + 1)?;
        }
        ensure!(
            Identity::at(path)?
                == (Identity {
                    device: meta.dev(),
                    inode: meta.ino()
                }),
            "CONFLICT: ownership history directory changed during inventory"
        );
    }
    Ok(())
}

fn present(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        result => {
            result?;
            Ok(true)
        }
    }
}

fn optional<T: serde::de::DeserializeOwned>(path: &Path) -> Result<Option<T>> {
    if !present(path)? {
        return Ok(None);
    }
    let layout = FileMetadata::from_fs(&fs::symlink_metadata(path)?);
    ensure!(
        layout.uid == 0 && layout.mode == 0o600,
        "FORBIDDEN: private ownership history record required"
    );
    let record = BoundFile::open_owned(path, LIMIT, layout)?;
    let value = serde_json::from_slice(&record.bytes)?;
    record.verify_binding()?;
    Ok(Some(value))
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Head {
    operation_id: uuid::Uuid,
    intent_sha256: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Intent {
    schema_version: u8,
    operation_id: uuid::Uuid,
    system_root: Identity,
    writer_root: Identity,
    archive: Identity,
    confirmation_sha256: String,
    release_sha256: String,
    profile_sha256: String,
    slots: Vec<Vec<Entry>>,
}

struct Generation {
    directory: PathBuf,
    intent: Intent,
    sha256: String,
}

impl Generation {
    fn open(root: &Path, operation: uuid::Uuid) -> Result<Option<Self>> {
        let history = root.join(HISTORY);
        if !present(&history)? {
            return Ok(None);
        }
        Identity::at(&history)?;
        let directory = history.join(operation.to_string());
        if !present(&directory)? {
            return Ok(None);
        }
        let archive = Identity::at(&directory)?;
        let Some(intent): Option<Intent> = optional(&directory.join("intent.json"))? else {
            return Ok(None);
        };
        ensure!(
            intent.schema_version == 1
                && !operation.is_nil()
                && intent.operation_id == operation
                && intent.system_root == Identity::at(Path::new("/"))?
                && intent.writer_root == Identity::at(root)?
                && intent.archive == archive
                && intent.slots.len() == SLOTS.len()
                && [
                    &intent.confirmation_sha256,
                    &intent.release_sha256,
                    &intent.profile_sha256
                ]
                .iter()
                .all(|sha| hex(sha, 64)),
            "CONFLICT: ownership history intent does not belong to this Root"
        );
        let sha256 = digest(&serde_json::to_value(&intent)?)?;
        Ok(Some(Self {
            directory,
            intent,
            sha256,
        }))
    }

    fn completion(&self) -> Value {
        json!({"schemaVersion":1,"state":"NM_OWNER_ARCHIVED","operationId":self.intent.operation_id,
            "intentSha256":self.sha256,"releaseReceiptSha256":self.intent.release_sha256})
    }

    fn complete(&self) -> Result<bool> {
        let Some(receipt): Option<Value> = optional(&self.directory.join("complete.json"))? else {
            return Ok(false);
        };
        ensure!(
            receipt == self.completion(),
            "CONFLICT: ownership archive completion changed"
        );
        Ok(true)
    }

    fn require_slot(&self, index: usize, parent: &Path) -> Result<()> {
        let mut actual = Vec::new();
        let slot = parent.join(SLOTS[index]);
        if present(&slot)? {
            inventory(&slot, parent, &mut actual, 0)?;
            actual.sort_by(|a, b| a.path.cmp(&b.path));
        }
        ensure!(
            actual == self.intent.slots[index],
            "CONFLICT: original ownership history slot changed ({})",
            SLOTS[index]
        );
        Ok(())
    }

    fn verify_archive(&self) -> Result<()> {
        for index in 0..SLOTS.len() {
            self.require_slot(index, &self.directory)?;
        }
        Ok(())
    }

    fn release(&self) -> Result<Value> {
        let path = self.directory.join("nm-ownership").join(format!(
            "{}.handback-release-receipt.json",
            self.intent.operation_id
        ));
        let release: Value = optional(&path)?
            .context("OUTCOME_UNKNOWN: archived original release receipt missing")?;
        ensure!(
            digest(&release)? == self.intent.release_sha256
                && release["operationId"] == json!(self.intent.operation_id),
            "CONFLICT: archived original release receipt changed"
        );
        Ok(release)
    }
}

fn head(root: &Path) -> Result<Option<Generation>> {
    let history = root.join(HISTORY);
    if !present(&history)? {
        return Ok(None);
    }
    Identity::at(&history)?;
    let Some(head): Option<Head> = optional(&history.join("head.json"))? else {
        return Ok(None);
    };
    let generation = Generation::open(root, head.operation_id)?
        .context("OUTCOME_UNKNOWN: original ownership history head is incomplete")?;
    ensure!(
        generation.sha256 == head.intent_sha256,
        "CONFLICT: original ownership history head changed"
    );
    Ok(Some(generation))
}

pub(crate) fn released_firewall_slot(root: &Path) -> Result<bool> {
    head(root)?.map_or(Ok(false), |generation| generation.complete())
}

pub(crate) fn require_settled(root: &Path) -> Result<()> {
    if let Some(current) = head(root)? {
        ensure!(
            current.complete()?,
            "OUTCOME_UNKNOWN: continue original ownership archive before other writers"
        );
    }
    Ok(())
}

pub(in crate::nm) fn require_fresh_id(root: &Path, id: uuid::Uuid) -> Result<()> {
    ensure!(
        !present(&root.join(HISTORY).join(id.to_string()))?,
        "CONFLICT: archived ownership ID cannot authorize a new generation"
    );
    Ok(())
}

pub(in crate::nm) fn original(root: &Path, id: uuid::Uuid) -> Result<Option<Value>> {
    let Some(generation) = Generation::open(root, id)? else {
        return Ok(None);
    };
    ensure!(
        generation.complete()?,
        "OUTCOME_UNKNOWN: original ownership archive is incomplete"
    );
    generation.verify_archive()?;
    Ok(Some(generation.completion()))
}

pub(super) fn original_release(
    root: &Path,
    id: uuid::Uuid,
    token: &str,
    matrix: uuid::Uuid,
    restore: &str,
) -> Result<Option<Value>> {
    let Some(generation) = Generation::open(root, id)? else {
        return Ok(None);
    };
    ensure!(
        generation.complete()?
            && generation.intent.confirmation_sha256 == durable::hash(token.as_bytes()),
        "FORBIDDEN: completed original archive and confirmation token required"
    );
    generation.verify_archive()?;
    let release = generation.release()?;
    ensure!(
        release["matrixOperationId"] == json!(matrix) && release["restoreId"] == restore,
        "CONFLICT: archived release belongs to a different matrix or recovery"
    );
    Ok(Some(release))
}

pub(super) fn ordinary_profile(root: &Path, verify_live_slots: bool) -> Result<Option<String>> {
    let Some(generation) = head(root)? else {
        return Ok(None);
    };
    ensure!(
        generation.complete()?,
        "OUTCOME_UNKNOWN: original ownership archive is incomplete"
    );
    let operation = generation.intent.operation_id;
    let plan: Value = optional(
        &generation
            .directory
            .join("nm-ownership")
            .join(format!("{operation}.handback-release-plan.json")),
    )?
    .context("OUTCOME_UNKNOWN: archived release plan is missing")?;
    let release = generation.release()?;
    ensure!(
        digest(&plan["review"])? == release["reviewSha256"]
            && plan["review"]["startupFiles"]["sourceProfileSha256"]
                == generation.intent.profile_sha256,
        "CONFLICT: original ordinary profile binding changed"
    );
    if verify_live_slots {
        let files = startup::ReleaseFiles::from_review(&plan["review"], operation)?;
        ensure!(
            files.reconcile(operation, false)? == release["ordinaryArguments"],
            "CONFLICT: original ordinary argument receipt changed"
        );
    }
    Ok(Some(generation.intent.profile_sha256))
}

fn rename_slot(source: &Path, target: &Path) -> Result<()> {
    let from = std::ffi::CString::new(source.as_os_str().as_bytes())?;
    let to = std::ffi::CString::new(target.as_os_str().as_bytes())?;
    let result = unsafe {
        libc::renameat2(
            libc::AT_FDCWD,
            from.as_ptr(),
            libc::AT_FDCWD,
            to.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    if result != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(())
}

impl Generation {
    fn reconcile_slot(&self, root: &Path, index: usize) -> Result<()> {
        let source = root.join(SLOTS[index]);
        let target = self.directory.join(SLOTS[index]);
        if present(&target)? {
            ensure!(
                !present(&source)?,
                "CONFLICT: original ownership slot also exists at its active path"
            );
        } else {
            self.require_slot(index, root)?;
            if present(&source)? {
                rename_slot(&source, &target)
                    .context("OUTCOME_UNKNOWN: original ownership slot retention")?;
            }
        }
        durable::sync_directory(source.parent().context("ownership source parent")?)?;
        durable::sync_directory(target.parent().context("ownership history parent")?)?;
        self.require_slot(index, &self.directory)
    }
}

pub(super) fn archive(
    root: &Path,
    operation: uuid::Uuid,
    token: &str,
    expected_release: &str,
    guard: &Guard,
    check_new: impl FnOnce() -> Result<()>,
) -> Result<Value> {
    guard.require_original_exclusive(root)?;
    let store = Store::new(root);
    let current = head(root)?;
    if let Some(current) = &current {
        ensure!(
            current.intent.operation_id == operation || current.complete()?,
            "OUTCOME_UNKNOWN: another original ownership archive is incomplete"
        );
    }
    let generation = if let Some(existing) = Generation::open(root, operation)? {
        ensure!(
            existing.intent.confirmation_sha256 == durable::hash(token.as_bytes())
                && existing.intent.release_sha256 == expected_release,
            "FORBIDDEN: exact original archive approval required"
        );
        if existing.complete()? {
            existing.verify_archive()?;
            return Ok(existing.completion());
        }
        if current
            .as_ref()
            .is_none_or(|head| head.intent.operation_id != operation)
        {
            let release = store
                .completed_handback_for_review()?
                .context("OUTCOME_UNKNOWN: original release changed before opening its archive")?;
            ensure!(
                digest(&release)? == expected_release,
                "CONFLICT: original release changed"
            );
            for index in 0..SLOTS.len() {
                existing.require_slot(index, root)?;
            }
        }
        existing
    } else {
        let (journal, plan) = store
            .load()?
            .context("NOT_FOUND: completed original owner missing")?;
        ensure!(
            operation == journal.operation_id,
            "FORBIDDEN: the current original owner is required"
        );
        Store::authorize(&journal, token, &plan, "local-uid:0")?;
        let release = store
            .completed_handback_for_review()?
            .context("OUTCOME_UNKNOWN: original release is incomplete")?;
        ensure!(
            digest(&release)? == expected_release,
            "CONFLICT: exact original release digest required"
        );
        check_new()?;
        let profile =
            store.read_release_plan(operation)?["review"]["startupFiles"]["sourceProfileSha256"]
                .as_str()
                .filter(|sha| hex(sha, 64))
                .context("CONFLICT: original ordinary profile digest")?
                .to_owned();
        let history = root.join(HISTORY);
        durable::directory(&history)?;
        let directory = history.join(operation.to_string());
        durable::directory(&directory)?;
        durable::directory(&directory.join("nm"))?;
        let mut slots = Vec::new();
        for (index, slot) in SLOTS.iter().enumerate() {
            let mut entries = Vec::new();
            let path = root.join(slot);
            if index != 2 || present(&path)? {
                inventory(&path, root, &mut entries, 0)?;
            }
            entries.sort_by(|a, b| a.path.cmp(&b.path));
            slots.push(entries);
        }
        let intent = Intent {
            schema_version: 1,
            operation_id: operation,
            system_root: Identity::at(Path::new("/"))?,
            writer_root: Identity::at(root)?,
            archive: Identity::at(&directory)?,
            confirmation_sha256: durable::hash(token.as_bytes()),
            release_sha256: expected_release.into(),
            profile_sha256: profile,
            slots,
        };
        let bytes = serde_json::to_vec(&intent)?;
        ensure!(
            bytes.len() as u64 <= LIMIT,
            "RESOURCE_EXHAUSTED: ownership history intent"
        );
        durable::publish_new(
            &directory.join("intent.json"),
            &bytes,
            FileMetadata::private(),
        )?;
        Generation::open(root, operation)?
            .context("OUTCOME_UNKNOWN: original ownership archive intent missing")?
    };
    if current
        .as_ref()
        .is_none_or(|head| head.intent.operation_id != operation)
    {
        durable::write(
            &root.join(HISTORY).join("head.json"),
            &serde_json::to_vec(&Head {
                operation_id: operation,
                intent_sha256: generation.sha256.clone(),
            })?,
            FileMetadata::private(),
        )
        .context("OUTCOME_UNKNOWN: original ownership archive head")?;
    }
    for index in 0..SLOTS.len() {
        guard.require_original_exclusive(root)?;
        generation.reconcile_slot(root, index)?;
    }
    let complete = generation.completion();
    durable::publish_new(
        &generation.directory.join("complete.json"),
        &serde_json::to_vec(&complete)?,
        FileMetadata::private(),
    )
    .context("OUTCOME_UNKNOWN: query original ownership archive")?;
    Ok(complete)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn archived_ownership_slot_recovers_an_original_rename_and_refuses_a_new_live_slot() {
        if unsafe { libc::geteuid() } != 0 {
            return;
        }
        let root = std::env::temp_dir().join(format!("ownership-archive-{}", uuid::Uuid::new_v4()));
        let source = root.join("firewall");
        let archive = root.join(HISTORY).join("fixture");
        durable::directory(&source).unwrap();
        durable::directory(&archive).unwrap();
        durable::publish_new(
            &source.join("confirmed.json"),
            b"original bytes",
            FileMetadata::private(),
        )
        .unwrap();
        let mut entries = Vec::new();
        inventory(&source, &root, &mut entries, 0).unwrap();
        entries.sort_by(|a, b| a.path.cmp(&b.path));
        let generation = Generation {
            directory: archive.clone(),
            intent: Intent {
                schema_version: 1,
                operation_id: uuid::Uuid::new_v4(),
                system_root: Identity::at(Path::new("/")).unwrap(),
                writer_root: Identity::at(&root).unwrap(),
                archive: Identity::at(&archive).unwrap(),
                confirmation_sha256: "1".repeat(64),
                release_sha256: "2".repeat(64),
                profile_sha256: "3".repeat(64),
                slots: vec![entries],
            },
            sha256: "4".repeat(64),
        };
        rename_slot(&source, &archive.join("firewall")).unwrap();
        generation.reconcile_slot(&root, 0).unwrap();
        durable::directory(&source).unwrap();
        assert!(generation.reconcile_slot(&root, 0).is_err());
        assert_eq!(
            fs::read(archive.join("firewall/confirmed.json")).unwrap(),
            b"original bytes"
        );
        fs::remove_dir_all(root).unwrap();
    }
}
