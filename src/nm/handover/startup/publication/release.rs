use super::*;

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Retention {
    path: PathBuf,
    retain_as: PathBuf,
    parent: Directory,
    image: Image,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Arguments {
    copy_from: PathBuf,
    path: PathBuf,
    parent: Directory,
    image: Image,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(in crate::nm::handover) struct ReleaseFiles {
    retained_agent_files: Vec<Retention>,
    ordinary_arguments: Arguments,
}

impl ReleaseFiles {
    pub(in crate::nm::handover) fn from_review(review: &Value, operation: uuid::Uuid) -> Result<Self> {
        let files: Self = serde_json::from_value(review["startupFiles"].clone())?;
        let args = &files.ordinary_arguments;
        let [generated, fences @ ..] = files.retained_agent_files.as_slice() else {
            anyhow::bail!("CONFLICT: original release files missing");
        };
        ensure!(fences.len() == 4 && generated.path == args.path && generated.parent == args.parent,
            "CONFLICT: original release files differ from the approved startup slots");
        let mut paths = BTreeSet::new();
        for item in &files.retained_agent_files {
            let file = item.path.file_name().and_then(|name| name.to_str())
                .context("CONFLICT: original release filename")?;
            ensure!(item.retain_as == item.path.with_file_name(format!(".{file}.nm-released-{operation}"))
                && paths.insert(&item.path), "CONFLICT: invalid original release retention slot");
        }
        Ok(files)
    }

    fn archived(item: &Retention, parent: &Parent) -> Result<Observed> {
        let archived = parent.read(&item.retain_as, PLAN_LIMIT)?;
        ensure!(original_inode(&archived.image, &item.image), "CONFLICT: archived startup file differs from the original");
        Ok(archived)
    }

    pub(in crate::nm::handover) fn archived_marker(&self, path: &Path) -> Result<MarkerIdentity> {
        let item = self.retained_agent_files.iter().skip(1).find(|item| item.path == path)
            .context("CONFLICT: original fence has no approved retention slot")?;
        let parent = Parent::bound(&item.parent)?;
        ensure!(!parent.exists(path)?, "CONFLICT: original fence still has a live slot");
        let archived = Self::archived(item, &parent)?;
        Ok(MarkerIdentity { sha256: archived.image.sha256, device: archived.image.device, inode: archived.image.inode })
    }

    // Validate every current slot before making any additional transition. On
    // interruption only the exact recorded source or adjacently retained inode
    // may be recognized. The ordinary preimage stays at its original location.
    pub(in crate::nm::handover) fn reconcile(&self, operation: uuid::Uuid, apply: bool) -> Result<Value> {
        let args = &self.ordinary_arguments;
        let args_parent = Parent::bound(&args.parent)?;
        let backup = args_parent.read(&args.copy_from, ARGS_LIMIT)?;
        ensure!(backup.image == args.image, "CONFLICT: ordinary JVM arguments preimage changed");
        let matching_arguments = |observed: &Observed| {
            observed.bytes == backup.bytes && observed.image.metadata == backup.image.metadata
                && observed.image.device == backup.image.device && observed.image.inode != backup.image.inode
        };

        let mut pending = Vec::new();
        for (index, item) in self.retained_agent_files.iter().enumerate() {
            let parent = Parent::bound(&item.parent)?;
            if parent.exists(&item.retain_as)? {
                Self::archived(item, &parent)?;
                if parent.exists(&item.path)? {
                    ensure!(index == 0 && matching_arguments(&parent.read(&item.path, ARGS_LIMIT)?),
                        "CONFLICT: archived original still has an unexpected live slot");
                }
            } else {
                ensure!(apply, "CONFLICT: required startup archive missing");
                let live = parent.read(&item.path, PLAN_LIMIT)?;
                ensure!(live.image == item.image, "CONFLICT: live startup file differs from the original");
                pending.push((item, parent, live));
            }
        }
        for (item, parent, live) in pending {
            parent.verify_file(&item.path, &live)?;
            parent.retain(&item.path, &item.retain_as)?;
            let retained = Self::archived(item, &parent)?;
            parent.sync(&item.retain_as, &retained)?;
        }
        args_parent.verify_file(&args.copy_from, &backup)?;
        if !args_parent.exists(&args.path)? {
            ensure!(apply, "CONFLICT: ordinary JVM arguments were not republished");
            args_parent.publish(&args.path, &backup.bytes, backup.image.metadata, operation, 6)?;
        }
        let ordinary = args_parent.read(&args.path, ARGS_LIMIT)?;
        ensure!(matching_arguments(&ordinary), "CONFLICT: live ordinary JVM arguments differ from the original");
        if apply {
            args_parent.sync(&args.path, &ordinary)?;
        }
        Ok(json!({"sha256":ordinary.image.sha256,"device":ordinary.image.device,"inode":ordinary.image.inode}))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handback_release_retains_exact_files_and_reconciles_an_interrupted_prefix() {
        let root = std::env::temp_dir().join(format!("kura-handback-files-{}", uuid::Uuid::new_v4()));
        durable::directory(&root).unwrap();
        let parent = Parent::open(&root).unwrap();
        let operation = uuid::Uuid::new_v4();
        let prepare = |name: &str, bytes: &[u8]| {
            let path = root.join(name);
            durable::publish_new(&path, bytes, FileMetadata::private()).unwrap();
            let image = parent.read(&path, PLAN_LIMIT).unwrap().image;
            (path, image)
        };
        let (copy_from, image) = prepare("ordinary", b"original arguments");
        let (path, _) = prepare("args", b"Agent arguments");
        let retained_agent_files = ["args", "system-network", "system-firewall", "framework-network", "framework-firewall"]
            .into_iter().map(|name| {
                let path = root.join(name);
                if name != "args" {
                    prepare(name, name.as_bytes());
                }
                Retention {
                    image: parent.read(&path, PLAN_LIMIT).unwrap().image,
                    retain_as: root.join(format!(".{name}.nm-released-{operation}")),
                    parent: parent.identity.clone(),
                    path,
                }
            }).collect::<Vec<_>>();
        let files = ReleaseFiles {
            retained_agent_files,
            ordinary_arguments: Arguments { copy_from, path, parent: parent.identity.clone(), image },
        };
        let generated = &files.retained_agent_files[0];
        parent.retain(&generated.path, &generated.retain_as).unwrap();
        assert!(files.reconcile(operation, false).is_err());
        assert_eq!(files.reconcile(operation, true).unwrap(), files.reconcile(operation, false).unwrap());
        for fence in &files.retained_agent_files[1..] {
            assert_eq!(files.archived_marker(&fence.path).unwrap().inode, fence.image.inode);
        }
        let fence = &files.retained_agent_files[1];
        fs::rename(&fence.retain_as, root.join("preserved-original")).unwrap();
        durable::publish_new(&fence.retain_as, b"system-network", FileMetadata::private()).unwrap();
        assert!(files.reconcile(operation, true).is_err());
        fs::remove_dir_all(root).unwrap();
    }
}
