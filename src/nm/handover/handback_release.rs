//! Authorize the exact post-publication handback of an original retired owner.
//! Preparation retains evidence only. A separate release must consume this plan.
use super::*;

mod execution;

const PUBLICATIONS: &str = "/var/lib/kura-key-service/nm-handbacks";
const SNAPSHOTS: &str = "/opt/eclipse/kura/user/snapshots";
const MAX_RECEIPT: u64 = 65_536;
const MAX_SNAPSHOT: u64 = 32 << 20;

pub(super) fn restore_id(value: &str) -> Result<&str> {
    template::operation(value.strip_prefix("rec-").context("INVALID_ARGUMENT: original Core recovery ID")?)?;
    Ok(value)
}

fn identity(metadata: &fs::Metadata) -> Value {
    json!({"device":metadata.dev().to_string(),"inode":metadata.ino().to_string()})
}

fn snapshot_number(name: &str) -> Result<u64> {
    let value = name.strip_prefix("snapshot_").and_then(|name| name.strip_suffix(".xml"))
        .context("CONFLICT: unexpected ordinary snapshot name")?;
    let number = value.parse::<u64>()?;
    ensure!(number.to_string() == value && number <= i64::MAX as u64,
        "CONFLICT: noncanonical ordinary snapshot number");
    Ok(number)
}

fn core_layout() -> Result<FileMetadata> {
    let mut account = std::mem::MaybeUninit::<libc::passwd>::uninit();
    let mut buffer = vec![0u8; 16_384];
    let mut found = std::ptr::null_mut();
    let rc = unsafe { libc::getpwnam_r(c"kurad".as_ptr(), account.as_mut_ptr(), buffer.as_mut_ptr().cast(), buffer.len(), &mut found) };
    ensure!(rc == 0 && !found.is_null(), "CONFLICT: installed Core service account missing");
    let account = unsafe { account.assume_init() };
    ensure!(account.pw_uid > 0 && account.pw_gid > 0, "FORBIDDEN: Core service account must be unprivileged");
    Ok(FileMetadata { uid: account.pw_uid, gid: account.pw_gid, mode: 0o600 })
}

fn snapshots(directory: &Path, published: &Value, layout: FileMetadata) -> Result<()> {
    let parent = fs::symlink_metadata(directory)?;
    ensure!(parent.is_dir() && parent.uid() == layout.uid && parent.gid() == layout.gid
        && parent.mode() & 0o022 == 0 && identity(&parent) == published["directory"],
        "CONFLICT: original ordinary snapshot directory changed");
    let id = published["snapshotId"].as_str().context("CONFLICT: published snapshot ID missing")?;
    let name = format!("snapshot_{id}.xml");
    let number = snapshot_number(&name)?;
    let mut catalog = Vec::new();
    let mut pinned = Vec::new();
    let mut found = false;
    for (index, item) in fs::read_dir(directory)?.enumerate() {
        ensure!(index < 1024, "RESOURCE_EXHAUSTED: ordinary snapshot catalog");
        let item = item?;
        let entry = item.file_name().into_string().map_err(|_| anyhow::anyhow!("CONFLICT: snapshot filename encoding"))?;
        ensure!(!entry.starts_with(".nm-handback-"), "CONFLICT: pending handback snapshot is still present");
        if !entry.starts_with("snapshot_") || !entry.ends_with(".xml") {
            continue;
        }
        let observed = snapshot_number(&entry)?;
        let mut file = BoundFile::open_owned(&item.path(), MAX_SNAPSHOT, layout)?;
        let evidence = json!({"name":entry,"file":identity(&file.observed),"size":file.bytes.len(),
            "sha256":durable::hash(&file.bytes)});
        if entry == name {
            ensure!(evidence["file"] == published["file"] && evidence["sha256"] == published["publishedSha256"]
                && evidence["size"] == published["publishedSize"], "CONFLICT: published ordinary snapshot changed");
            found = true;
        } else {
            ensure!(observed < number, "CONFLICT: handback snapshot is no longer the newest");
            catalog.push((observed, evidence));
        }
        file.bytes = Vec::new();
        pinned.push(file);
    }
    catalog.sort_by_key(|(number, _)| *number);
    let catalog: Vec<_> = catalog.into_iter().map(|(_, value)| value).collect();
    let review = &published["review"];
    ensure!(found && catalog.last() == Some(&review["base"]) && digest(&json!(catalog))? == review["catalogSha256"],
        "CONFLICT: original ordinary snapshot catalog changed");
    for file in &pinned {
        file.verify_binding()?;
    }
    let after = fs::symlink_metadata(directory)?;
    ensure!(identity(&after) == identity(&parent) && after.ctime() == parent.ctime()
        && after.ctime_nsec() == parent.ctime_nsec() && after.mtime() == parent.mtime()
        && after.mtime_nsec() == parent.mtime_nsec(),
        "CONFLICT: ordinary snapshot directory changed during read");
    Ok(())
}

struct Publication {
    receipt: Value,
    records: [BoundFile; 3],
}

impl Publication {
    fn read(folder: &Path, parent: uuid::Uuid, matrix: uuid::Uuid, restore: &str, source: &Value) -> Result<Self> {
        let layout = FileMetadata { uid: 0, gid: 0, mode: 0o600 };
        let records = ["intent.json", "ready.json", "receipt.json"].map(|name| BoundFile::open_owned(&folder.join(name), MAX_RECEIPT, layout));
        let [intent, ready, receipt] = records;
        let records = [intent?, ready?, receipt?];
        let [planned, staged, complete] = &records;
        let intent: Value = serde_json::from_slice(&planned.bytes)?;
        let ready: Value = serde_json::from_slice(&staged.bytes)?;
        let receipt: Value = serde_json::from_slice(&complete.bytes)?;
        let system_root = identity(&fs::symlink_metadata("/")?);
        let review = &intent["review"];
        ensure!(intent["schema"] == 1 && intent["state"] == "NM_HANDBACK_INTENT"
            && intent["operationId"] == json!(parent) && intent["matrixId"] == json!(matrix)
            && intent["restoreId"] == restore && intent["systemRoot"] == system_root
            && review["schema"] == 1 && review["operationId"] == json!(parent) && review["matrixId"] == json!(matrix)
            && review["restoreId"] == restore && review["systemRoot"] == system_root
            && review["directory"] == intent["directory"] && review["network"] == *source
            && source["state"] == "RETIRED_HANDBACK_SOURCE_VERIFIED" && source["ownerGrant"] == false
            && intent["approvalSha256"] == digest(review)?, "CONFLICT: Core publication is outside the current original handback");
        let mut expected = intent;
        expected["state"] = json!("NM_HANDBACK_READY");
        expected["file"] = ready["file"].clone();
        ensure!(ready == expected && ready["file"].is_object(), "CONFLICT: Core publication ready receipt changed");
        expected["state"] = json!("NM_HANDBACK_PUBLISHED");
        ensure!(receipt == expected && receipt["publishedSha256"].as_str().is_some_and(|v| hex(v, 64)),
            "CONFLICT: Core publication has no matching completed receipt");
        Ok(Self { receipt, records })
    }

    fn verify(&self) -> Result<()> {
        for file in &self.records { file.verify_binding()?; }
        Ok(())
    }
}

impl Store {
    fn release_path(&self, parent: uuid::Uuid) -> PathBuf {
        self.artifact(parent, "handback-release-plan")
    }

    pub(super) fn review_release(&self, journal: &Journal, plan: &Plan, matrix: uuid::Uuid, restore: &str,
        retirement: &Value, source: &Value,
    ) -> Result<Value> {
        ensure!(plan.baseline.firewall_fence.as_ref().is_some_and(dual_fence::Origin::was_absent),
            "CONFLICT: handback cannot release a preexisting system firewall fence");
        let parent = journal.operation_id;
        let folder = Path::new(PUBLICATIONS).join(parent.to_string());
        let publication = Publication::read(&folder, parent, matrix, restore, source)?;
        snapshots(Path::new(SNAPSHOTS), &publication.receipt, core_layout()?)?;
        let files = startup::retired_release_files(&self.root, parent, &journal.plan_sha256)?;
        ensure!(*retirement == self.retirement_original(journal, plan)?
            && retirement["retirementSha256"] == source["retirementSha256"], "CONFLICT: retirement changed during handback review");
        ensure!(fs::symlink_metadata("/var/lib/kura-recovery-launch/selection.json").is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound),
            "CONFLICT: Core has a conflicting recovery Main selection");
        publication.verify()?;
        Ok(json!({"schemaVersion":1,"state":"NM_HANDBACK_RELEASE_REVIEWED","operationId":parent,
            "matrixOperationId":matrix,"restoreId":restore,"systemRoot":publication.receipt["systemRoot"],
            "writerRoot":source["writerRoot"],"physicalEpoch":source["physicalEpoch"],
            "retirementSha256":retirement["retirementSha256"],"sourceProofSha256":source["sourceProofSha256"],
            "publicationReceiptSha256":durable::hash(&publication.records[2].bytes),
            "snapshotId":publication.receipt["snapshotId"],"snapshotSha256":publication.receipt["publishedSha256"],
            "startupFiles":files,"ownerGrant":false,"kernelEffect":false}))
    }

    pub(super) fn prepare_release(&self, parent: uuid::Uuid, review: Value, expected: &str) -> Result<Value> {
        ensure!(review["state"] == "NM_HANDBACK_RELEASE_REVIEWED" && review["operationId"] == json!(parent)
            && review["ownerGrant"] == false && review["kernelEffect"] == false && digest(&review)? == expected,
            "CONFLICT: original handback release review changed");
        let record = json!({"schemaVersion":1,"state":"NM_HANDBACK_RELEASE_PREPARED","reviewSha256":expected,"review":review});
        let serialized = serde_json::to_vec(&record)?;
        ensure!(serialized.len() as u64 <= MAX_RECEIPT, "RESOURCE_EXHAUSTED: handback release plan");
        durable::publish_new(&self.release_path(parent), &serialized, FileMetadata::private())
            .context("OUTCOME_UNKNOWN: query the original handback release plan")?;
        Ok(record)
    }

    pub(super) fn read_release_plan(&self, parent: uuid::Uuid) -> Result<Value> {
        let path = self.release_path(parent);
        match fs::symlink_metadata(&path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound =>
                return Err(error).context("NOT_FOUND: original prepared handback release"),
            result => { result?; }
        }
        let file = BoundFile::open(&path, MAX_RECEIPT)?;
        let record: Value = serde_json::from_slice(&file.bytes)?;
        let review = &record["review"];
        ensure!(record["schemaVersion"] == 1 && record["state"] == "NM_HANDBACK_RELEASE_PREPARED"
            && record["reviewSha256"] == digest(review)? && review["state"] == "NM_HANDBACK_RELEASE_REVIEWED"
            && review["operationId"] == json!(parent)
            && review["systemRoot"] == identity(&fs::symlink_metadata("/")?)
            && review["ownerGrant"] == false && review["kernelEffect"] == false,
            "CONFLICT: prepared handback release belongs to another original");
        file.verify_binding()?;
        Ok(record)
    }

    pub(super) fn release_original(&self, parent: uuid::Uuid, matrix: uuid::Uuid, restore: &str, retirement: &Value) -> Result<Value> {
        let plan = self.read_release_plan(parent)?;
        let review = &plan["review"];
        ensure!(review["matrixOperationId"] == json!(matrix) && review["restoreId"] == restore
            && review["retirementSha256"] == retirement["retirementSha256"],
            "CONFLICT: prepared release does not match the original matrix, recovery and retirement");
        Ok(plan)
    }

    pub(in crate::nm) fn completed_handback_for_review(&self) -> Result<Option<Value>> {
        let Some((journal, plan)) = self.load()? else { return Ok(None) };
        let Some(execution) = self.release_execution(journal.operation_id)? else { return Ok(None) };
        let retirement = self.retirement_original(&journal, &plan)?;
        let receipt = execution.completed(self)?
            .context("OUTCOME_UNKNOWN: finish the original handback before reviewing a new owner")?;
        let release = self.read_release_plan(journal.operation_id)?;
        ensure!(release["review"]["retirementSha256"] == retirement["retirementSha256"],
            "CONFLICT: original handback retirement changed");
        Ok(Some(receipt))
    }

    pub(super) fn historical_release_fence(&self, journal: &Journal, path: &Path) -> Result<Option<MarkerIdentity>> {
        if !execution::absent(path)? {
            return Ok(None);
        }
        self.release_execution(journal.operation_id)?
            .map(|execution| execution.files()?.archived_marker(path)).transpose()
    }

}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn release_preparation_requires_exact_review_and_never_replaces_original() {
        let root = std::env::temp_dir().join(format!("nm-handback-release-{}", uuid::Uuid::new_v4()));
        let store = Store::new(&root);
        durable::directory(&store.root).unwrap();
        let parent = uuid::Uuid::new_v4();
        let matrix = uuid::Uuid::new_v4();
        let restore = format!("rec-{}", uuid::Uuid::new_v4());
        let retired = json!({"retirementSha256":"a".repeat(64)});
        let review = json!({"state":"NM_HANDBACK_RELEASE_REVIEWED","operationId":parent,"matrixOperationId":matrix,"restoreId":restore,
            "systemRoot":identity(&fs::symlink_metadata("/").unwrap()),"retirementSha256":retired["retirementSha256"],
            "ownerGrant":false,"kernelEffect":false});
        assert!(store.prepare_release(parent, review.clone(), &"0".repeat(64)).is_err());
        assert!(!store.release_path(parent).exists());
        let hash = digest(&review).unwrap();
        let prepared = store.prepare_release(parent, review.clone(), &hash).unwrap();
        let before = fs::metadata(store.release_path(parent)).unwrap();
        assert!(store.prepare_release(parent, review, &hash).is_err());
        assert_eq!(store.release_original(parent, matrix, &restore, &retired).unwrap(), prepared);
        assert!(store.release_original(parent, uuid::Uuid::new_v4(), &restore, &retired).is_err());
        assert_eq!(fs::metadata(store.release_path(parent)).unwrap().ino(), before.ino());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn snapshot_and_recovery_identifiers_cannot_escape_their_original_directories() {
        assert!(snapshot_number("snapshot_0.xml").is_ok());
        assert!(snapshot_number("snapshot_001.xml").is_err());
        assert!(snapshot_number("../snapshot_1.xml").is_err());
        assert!(restore_id("rec-00000000-0000-0000-0000-000000000000").is_err());
        assert!(restore_id("rec-../rec-11111111-1111-4111-8111-111111111111").is_err());
    }

    #[test]
    fn only_the_published_inode_above_the_unchanged_catalog_can_be_released() {
        let directory = std::env::temp_dir().join(format!("nm-handback-catalog-{}", uuid::Uuid::new_v4()));
        durable::directory(&directory).unwrap();
        let old = directory.join("snapshot_1.xml");
        let new = directory.join("snapshot_2.xml");
        let layout = FileMetadata::private();
        durable::publish_new(&old, b"old", layout).unwrap();
        durable::publish_new(&new, b"new", layout).unwrap();
        let base = json!({"name":"snapshot_1.xml","file":identity(&fs::metadata(&old).unwrap()),
            "size":3,"sha256":durable::hash(b"old")});
        let published = json!({"snapshotId":"2","directory":identity(&fs::metadata(&directory).unwrap()),
            "file":identity(&fs::metadata(&new).unwrap()),"publishedSize":3,"publishedSha256":durable::hash(b"new"),
            "review":{"base":base,"catalogSha256":digest(&json!([base])).unwrap()}});
        snapshots(&directory, &published, layout).unwrap();
        fs::rename(&new, directory.join("preserved-test-snapshot")).unwrap();
        durable::publish_new(&new, b"new", layout).unwrap();
        assert!(snapshots(&directory, &published, layout).unwrap_err().to_string().contains("published ordinary snapshot changed"));
        fs::remove_dir_all(directory).unwrap();
    }
}
