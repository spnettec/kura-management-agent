// SPDX-License-Identifier: EPL-2.0
//! Feed the real recovery writer's exported receipts to the dpkg guard.
//! No changes are made to the original journal or its archived decisions.
use super::*;

#[test]
#[ignore = "export YOFC_ORDINARY_CANCEL_GUARD_FIXTURE from the ordinary-cancel producer in an isolated Linux Root"]
fn original_recovery_producer_and_maintenance_guard_agree() -> Result<()> {
    let dir = PathBuf::from(std::env::var("YOFC_ORDINARY_CANCEL_GUARD_FIXTURE")?);
    let meta = decode(fs::read(dir.join("fixture.json"))?)?;
    let root = Path::new(field(&meta, "state")?);
    ensure!(dir.is_absolute() && root.starts_with(&dir));
    let path = root.join("transaction.json");
    let raw = evidence::bytes(&path, true)?;
    let v = decode(&raw)?;
    ensure!(v["state"] == "ORDINARY_CANCELLED");
    evidence::cancelled(root, &v)?;
    for (field, value) in [
        ("cancelled", json!(false)),
        ("issued", json!(true)),
        ("verified", json!(true)),
        ("issued_command", json!({})),
        ("observation", json!({})),
        ("confirm_token", json!(new_id())),
        ("grant_sha256", json!(sha(b"not the grant"))),
        ("receipt_sha256", json!(sha(b"not the receipt"))),
        ("source_sha256", json!(sha(b"not the source"))),
        ("profile_digest", json!(sha(b"not the profile"))),
    ] {
        let mut changed = v.clone();
        changed["ordinary"][field] = value;
        ensure!(
            evidence::cancelled(root, &changed).is_err(),
            "accepted drift in {field}"
        );
    }
    ensure!(evidence::bytes(&path, true)? == raw);
    evidence::cancelled(root, &v)
}
