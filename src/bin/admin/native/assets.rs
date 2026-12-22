// SPDX-License-Identifier: EPL-2.0
//! Snapshot the stopped native runtime without authorizing unknown files.
//! The names, owner checks and SHA-256 rows are shared by all maintainers.
use super::*;
const REQUIRED: [&str; 3] = [
    ".native-profile-v1",
    "results.sqlite",
    "results.sqlite.plan-key",
];
const BASE_DIRS: [&str; 6] = [
    "network",
    "firewall",
    "recovery",
    "recovery/backups",
    "recovery/receipts",
    "recovery/staging",
];
const OPTIONAL: [&str; 5] = [
    "remote-management.json",
    "system-change.lock",
    "network/coordinator.lock",
    "results.sqlite-wal",
    "results.sqlite-shm",
];
const ENV_KEYS: [&str; 3] = [ENV, INIT, CONTINUITY];
const PUBLIC_KEYS: [&str; 7] = [
    IDENTITY,
    CONTINUITY,
    WRITE,
    PEER,
    MATERIAL.public,
    SWITCH.public,
    ENDPOINT.public,
];

pub fn without(value: &Json, names: &[&str]) -> Result<Json> {
    Ok(Json::Object(
        object(value)?
            .iter()
            .filter(|(k, _)| !names.contains(&k.as_str()))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect(),
    ))
}
pub fn empty_legacy() -> Result<()> {
    for path in [host::LEGACY, host::OLD_STATE] {
        if exists(path)? {
            check_dir(path, 0, 0, 0o755)?;
            ensure!(names(path)?.is_empty(), "preserve original legacy state");
        }
    }
    Ok(())
}
fn maximum(path: &str, business: bool) -> u64 {
    if Path::new(path).starts_with(SOURCES.dir) && path.ends_with(".prerm") {
        return archive::MAX_HOOK as u64;
    }
    if business {
        if path == DB || path == format!("{DB}-wal") {
            return state::LIMIT;
        }
        if path == format!("{DB}-shm") {
            return 16 * 1024 * 1024;
        }
    }
    8 * 1024 * 1024
}
fn validate_remote(v: &Json, actor: &str, paired: bool) -> Result<()> {
    keys(v, &["version", "revision", "enabled", "actor"])?;
    valid_id(v, "revision")?;
    ensure!(
        v["version"] == 1
            && v["enabled"].is_boolean()
            && (if paired {
                matches!(field(v, "actor")?, "installation" | "local-uid:0")
            } else {
                v["enabled"] == false && v["actor"] == actor
            }),
        "unexpected native remote decision"
    );
    Ok(())
}
#[derive(Default)]
pub struct Capture {
    pub paths: BTreeSet<String>,
    pub owners: BTreeMap<String, (u32, u32)>,
    pub dirs: BTreeSet<String>,
    pub files: BTreeSet<String>,
    pub verified: BTreeMap<String, Json>,
}
#[derive(Default, Clone, Copy)]
pub struct Scope {
    pub skip_switch: bool,
    pub skip_endpoint: bool,
    pub relay: bool,
    pub online: bool,
}
impl Capture {
    fn collect(&mut self, desc: &Json, actor: &str, business: bool, paired: bool) -> Result<()> {
        let root = Path::new(STATE);
        check_dir(
            root,
            grant::uid(desc, "uid")?,
            grant::uid(desc, "gid")?,
            0o700,
        )?;
        self.paths.insert(STATE.into());
        let mut pending = vec![root.to_owned()];
        let mut observed = BTreeSet::new();
        while let Some(dir) = pending.pop() {
            let before = fs::symlink_metadata(&dir)?;
            ensure!(before.is_dir(), "unsafe native directory");
            for name in names(&dir)? {
                let path = dir.join(name);
                let rel = path
                    .strip_prefix(root)?
                    .to_str()
                    .context("unexpected runtime filename")?;
                let absolute = path.to_str().context("unexpected runtime path")?;
                let m = fs::symlink_metadata(&path)?;
                if BASE_DIRS.contains(&rel) || self.dirs.contains(rel) {
                    state::owned(&m, desc)?;
                    ensure!(
                        m.is_dir() && m.mode() & 0o7777 == 0o700,
                        "unsafe native runtime directory"
                    );
                    pending.push(path.clone());
                } else {
                    ensure!(
                        REQUIRED.contains(&rel)
                            || OPTIONAL.contains(&rel)
                            || self.files.contains(rel),
                        "preserve unreviewed runtime entry {rel}"
                    );
                    state::bound(&m, desc, maximum(absolute, business))?;
                    if matches!(rel, "system-change.lock" | "network/coordinator.lock")
                        || (!business && rel == "results.sqlite-wal")
                    {
                        ensure!(m.len() == 0, "nonempty runtime lock or WAL");
                    }
                    if !business && rel == "results.sqlite-shm" {
                        ensure!(matches!(m.len(), 0 | 32768), "unreviewed shared memory");
                    }
                    if rel == "remote-management.json" {
                        validate_remote(
                            &decode(state::runtime_file(&path, desc, 4096)?)?,
                            actor,
                            paired,
                        )?;
                    }
                }
                observed.insert(rel.to_owned());
                self.paths.insert(absolute.to_owned());
            }
            ensure!(
                stamp(&before) == stamp(&fs::symlink_metadata(&dir)?),
                "runtime directory changed"
            );
        }
        ensure!(
            REQUIRED.iter().all(|v| observed.contains(*v)),
            "incomplete native state"
        );
        ensure!(
            observed.contains(OPTIONAL[0])
                || observed.iter().all(|k| REQUIRED.contains(&k.as_str())
                    || matches!(k.as_str(), "results.sqlite-wal" | "results.sqlite-shm")),
            "lost original remote decision"
        );
        Ok(())
    }
    pub fn proof(&mut self, j: Journal) -> Result<()> {
        no_paths(&[j.pending])?;
        j.no_orphan()?;
        let Some(mut ptr) = j.current()? else {
            return Ok(());
        };
        self.paths
            .extend([j.dir.into(), j.public.into(), j.current.into()]);
        let mut seen = BTreeSet::new();
        let mut first = true;
        while !ptr.is_null() {
            let result = history::pointed(j, &ptr)?;
            let op = id(&result)?;
            ensure!(seen.insert(op.to_owned()), "cyclic transport proof");
            let dir = Path::new(j.dir).join(op);
            check_dir(&dir, 0, 0, 0o700)?;
            let mut fields = set(&["intent.json", "published.json", "result.json"]);
            if j == SWITCH {
                fields.extend(set(&["previous.env", "incoming.env"]));
            }
            ensure!(names(&dir)? == fields, "unreviewed authority proof assets");
            self.paths.insert(format!("{}/{op}", j.dir));
            for name in fields {
                self.paths.insert(format!("{}/{op}/{name}", j.dir));
            }
            let request = j.get(op, "intent.json")?;
            let grant = if j == SWITCH {
                &request["grant"]
            } else {
                &request["config"]
            };
            ensure!(
                j.get(op, "published.json")? == history::published(op, &result, grant)?
                    && (!first || public(j.public)? == *grant),
                "changed authority publication"
            );
            first = false;
            if j == SWITCH {
                break;
            }
            ptr = result["previousPublication"].clone();
        }
        if j == ENDPOINT {
            ensure!(
                names(j.dir)? == seen,
                "unreviewed endpoint publication history"
            );
        }
        Ok(())
    }
    pub fn snapshot(
        mut self,
        desc: &Json,
        actor: &str,
        scope: Scope,
        report: Option<&Json>,
    ) -> Result<Json> {
        self.collect(desc, actor, report.is_some(), scope.online)?;
        if !scope.skip_switch {
            self.proof(SWITCH)?;
        }
        if !scope.skip_endpoint {
            self.proof(ENDPOINT)?;
        }
        self.fingerprint(desc, scope.relay, report)
    }
    pub fn fingerprint(mut self, desc: &Json, relay: bool, report: Option<&Json>) -> Result<Json> {
        if exists(WRITE)? {
            profile::writes(installation(&load(INIT)?)?)?;
            self.paths.insert(WRITE.into());
        }
        let mut config = set(&["agent.env"]);
        if relay {
            config.insert("enrollment-relay-grant.json".into());
        }
        ensure!(
            names(ETC)? == config,
            "native credentials require separate maintenance"
        );
        empty_legacy()?;
        if report.is_none() {
            state::require_empty()?;
        }
        self.paths.extend(set(&ENV_KEYS));
        let mut result = json!({});
        let runtime = (grant::uid(desc, "uid")?, grant::uid(desc, "gid")?);
        for path in self.paths {
            let p = Path::new(&path);
            let (uid, gid) = self
                .owners
                .get(&path)
                .copied()
                .unwrap_or(if p.starts_with(STATE) {
                    runtime
                } else {
                    (0, 0)
                });
            let mode = if fs::symlink_metadata(p)?.is_dir() {
                0o700
            } else if PUBLIC_KEYS.contains(&path.as_str()) {
                0o644
            } else {
                0o600
            };
            result[&path] =
                business::fingerprint(p, uid, gid, mode, maximum(&path, report.is_some()))?;
        }
        if let Some(report) = report {
            business::report(
                report,
                desc,
                field(&report["inventory"], "initializationId")?,
                Some(&result),
            )?;
        }
        for (name, row) in self.verified {
            ensure!(
                result[name] == row,
                "retained enrollment changed during inspection"
            );
        }
        Ok(result)
    }
}
pub fn stopped() -> Result<()> {
    host::stopped(host::OLD_UNIT)?;
    host::stopped(UNIT)
}
pub fn initial(desc: &Json, scope: Scope, extra: &[&str]) -> Result<Json> {
    stopped()?;
    let _locks = state::locks(desc)?;
    let mut capture = Capture::default();
    capture.paths.extend(set(extra));
    if scope.online {
        ensure!(
            !scope.skip_endpoint && !scope.skip_switch && !scope.relay && extra.is_empty(),
            "online maintenance cannot authorize other changes"
        );
        host::stopped(CORE)?;
        let init = load(INIT)?;
        let pair = state::pair(desc, installation(&init)?)?;
        let report = business::installed(desc, installation(&init)?)?;
        ensure!(
            report["inventory"]["unresolvedExecutions"] == 0,
            "resolve original executions before upgrade"
        );
        let mut value = capture.snapshot(desc, "installation", scope, Some(&report))?;
        value["onlinePairSha256"] = json!(pair);
        value["onlineInventorySha256"] = report["inventory"]["logicalSha256"].clone();
        Ok(value)
    } else {
        capture.snapshot(desc, "installation", scope, None)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn paired_remote_state_does_not_authorize_unpaired_defaults() {
        let mut v = json!({"version":1,"enabled":true,"actor":"local-uid:0","revision":new_id()});
        assert!(validate_remote(&v, "installation", true).is_ok());
        assert!(validate_remote(&v, "installation", false).is_err());
        v["actor"] = json!("other");
        assert!(validate_remote(&v, "installation", true).is_err());
        v["actor"] = json!("installation");
        v["enabled"] = json!(false);
        assert!(validate_remote(&v, "installation", false).is_ok());
    }
    #[test]
    fn expanded_limits_only_apply_to_actual_sqlite_paths() {
        assert_eq!(maximum(DB, true), state::LIMIT);
        assert_eq!(maximum(DB, false), 8 * 1024 * 1024);
        assert_eq!(maximum("/tmp/results.sqlite", true), 8 * 1024 * 1024);
    }
}
