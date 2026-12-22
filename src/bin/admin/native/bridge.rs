// SPDX-License-Identifier: EPL-2.0
//! Reconcile only the peer owned by the online pairing controller. This
//! oneshot never grants material, configuration writes or a remote switch.
use super::*;
use std::time::Duration;
const DIR: &str = "/var/lib/yofc-agent-bridge";
const RESUME: &str = "/var/lib/yofc-agent-bridge/resume.json";
#[derive(PartialEq, Eq, Debug, Clone, Copy)]
enum Action {
    Grant,
    Retire,
}
fn installed() -> Result<bool> {
    match host::core_status()?.as_deref() {
        None | Some("not-installed" | "config-files") => Ok(false),
        Some("installed") => Ok(true),
        _ => bail!("Core package transition in progress"),
    }
}
fn plan(has_core: bool, current: Option<&str>, owner: Option<&str>) -> Result<Option<Action>> {
    let Some(owner) = owner else {
        return Ok((has_core && current.is_none()).then_some(Action::Grant));
    };
    ensure!(
        current.is_none_or(|value| value == owner),
        "different authority; preserve original peer"
    );
    Ok(if !has_core {
        Some(Action::Retire)
    } else if current.is_none() {
        Some(Action::Grant)
    } else {
        None
    })
}
fn action() -> Result<Option<Action>> {
    let owner = optional(OWNER, 0o600)?;
    let op = owner.as_ref().map(id).transpose()?;
    if let Some(t) = PEERS.pending()? {
        ensure!(
            Some(id(&t)?) == op,
            "pending grant belongs to another controller"
        );
        return Ok(Some(Action::Grant));
    }
    if let Some(op) = op
        && exists(Path::new(DIR).join(op))?
    {
        ensure!(!installed()?, "complete withdrawal before installing Core");
        return Ok(Some(Action::Retire));
    }
    plan(
        installed()?,
        PEERS.current()?.as_ref().map(id).transpose()?,
        op,
    )
}
fn idle() -> Result<bool> {
    Ok(system(&[
        "list-units",
        "--no-legend",
        "--plain",
        "--state=activating,active,deactivating",
        "kura-management-package-updater@*.service",
    ])?
    .trim()
    .is_empty())
}
fn ctl(verb: &str, unit: &str) -> Result<()> {
    run(cmd("/usr/bin/systemctl").args([verb, unit]), &[], 8192, 150)?;
    Ok(())
}
fn resume() -> Result<()> {
    let Some(intent) = optional(RESUME, 0o600)? else {
        return Ok(());
    };
    keys(&intent, &["active"])?;
    let active = intent["active"]
        .as_array()
        .context("missing service resume state")?;
    ensure!(
        active.iter().all(|v| *v == UNIT || *v == CORE),
        "unexpected service in resume intent"
    );
    for name in [UNIT, CORE] {
        if active.iter().any(|v| *v == name) && (name != CORE || installed()?) {
            ctl("start", name)?;
        }
    }
    remove(RESUME)
}
fn archive(src: &str, dir: &Path, name: &str) -> Result<()> {
    let target = dir.join(name);
    if !exists(&target)? {
        fs::rename(src, &target)?;
        sync(Path::new(src).parent().context("missing record parent")?)?;
        sync(dir)?;
    }
    no_paths(&[src])
}
fn retire(desc: &Json, owner: &Json, dry_run: bool) -> Result<()> {
    let op = id(owner)?;
    let dir = Path::new(DIR).join(op);
    let record = Path::new(PEERS.dir).join(op);
    let env = raw(ENV, 0o600)?;
    if exists(&dir)? {
        check_dir(&dir, 0, 0, 0o700)?;
    } else {
        let (result, digest) = history::peer_original()?;
        let effective = history::current(PEERS, &result["peer"], &digest)?;
        transition::only_changes(&result["peer"], &effective, &["nativeIdentitySha256"])?;
        ensure!(
            id(&result)? == op
                && result["envSha256"] == sha(&env)
                && core::members(desc)? == ["kurad"]
                && PEERS.records()? == [op]
                && effective["nativeIdentitySha256"] == sha(raw(IDENTITY, 0o644)?),
            "local bridge approval changed"
        );
        no_paths(&[
            SWITCH.public,
            MATERIAL.public,
            WRITE,
            ENDPOINT.public,
            PEERS.pending,
        ])?;
    }
    let folder = if exists(&record)? {
        record
    } else {
        dir.join("records").join(op)
    };
    let ticket = load(folder.join("intent.json"))?;
    let old = raw(folder.join("previous.env"), 0o600)?;
    let current = sha(&env);
    ensure!(
        id(&ticket)? == op
            && sha(&old) == ticket["previousEnvSha256"]
            && (current == ticket["incomingEnvSha256"] || current == ticket["previousEnvSha256"]),
        "original group grant changed"
    );
    if dry_run {
        return Ok(());
    }
    mkdir(&dir)?;
    let withdrawal = dir.join("withdraw.json");
    if core::members(desc)? == ["kurad"] {
        ensure!(
            !exists(&withdrawal)?,
            "uncertain group removal; inspect original operation"
        );
        save(&withdrawal, owner)?;
        output(cmd("/usr/bin/gpasswd").args(["--delete", "kurad", host::GROUP]))?;
    }
    ensure!(
        core::members(desc)?.is_empty() && load(withdrawal)? == *owner,
        "control group changed"
    );
    replace(ENV, &old, 0o600)?;
    for (src, name) in [
        (PEER, "peer.json"),
        (PEERS.current, "current.json"),
        (PEERS.dir, "records"),
    ] {
        archive(src, &dir, name)?;
    }
    approval::check(false)?;
    archive(OWNER, &dir, "owner.json")
}
fn inspect() -> Result<Json> {
    peer::pair_proof(&profile::descriptor()?)
}
fn capture_active() -> Result<()> {
    if !exists(RESUME)? {
        let mut active = vec![];
        for unit in [UNIT, CORE] {
            let state = system(&["show", "--property=ActiveState", "--value", unit])?;
            match state.trim() {
                "active" => active.push(unit),
                "inactive" | "failed" => {}
                _ => bail!("service transition in progress"),
            }
        }
        save(RESUME, &json!({"active":active}))?;
    }
    Ok(())
}
fn execute(which: Action, proof: &Json) -> Result<()> {
    if which == Action::Grant {
        ctl("stop", CORE)?;
    }
    ctl("stop", UNIT)?;
    let _held = setup_lock()?;
    ensure!(
        action()? == Some(which) && idle()?,
        "package operation started"
    );
    peer::stopped()?;
    ensure!(inspect()? == *proof, "task or registration changed");
    match which {
        Action::Grant => {
            if !exists(OWNER)? {
                save(OWNER, &json!({"requestId":new_id(),"pair":proof["pair"]}))?;
            }
            let owner = load(OWNER)?;
            ensure!(owner["pair"] == proof["pair"], "paired identity changed");
            let op = id(&owner)?;
            let reply = if exists(PEERS.pending)? {
                peer::complete(PEERS, op, true)?
            } else {
                peer::authorize(PEERS, op, true)?
            };
            ensure!(
                reply["currentReadiness"] == "READY",
                "original peer not ready"
            );
        }
        Action::Retire => {
            let _dpkg = acquire_dpkg()?;
            let owner = load(OWNER)?;
            ensure!(
                !installed()? && owner["pair"] == proof["pair"],
                "Core reinstall or registration in progress"
            );
            retire(&profile::descriptor()?, &owner, false)?;
        }
    }
    ensure!(inspect()? == *proof, "retained authority or tasks changed");
    println!("Local bridge {which:?} complete. Pairing and task inventory unchanged.");
    Ok(())
}
fn reconcile(dry_run: bool) -> Result<()> {
    let (which, proof) = {
        let held = setup_lock()?;
        let Some(which) = action()? else {
            if exists(RESUME)? {
                approval::check(false)?;
                drop(held);
                if !dry_run {
                    resume()?;
                }
            }
            return Ok(());
        };
        ensure!(idle()?, "package task active");
        let _dpkg = acquire_dpkg()?;
        let desc = profile::descriptor()?;
        if which == Action::Grant && !exists(PEERS.pending)? {
            approval::check(false)?;
            ensure!(
                approval::peer(&desc, false)?.is_none() && core::members(&desc)?.is_empty(),
                "preserve existing authority"
            );
            core::inspect(&desc, &transition::bridge()?, false)?;
        }
        let proof = peer::pair_proof(&desc)?;
        if let Some(owner) = optional(OWNER, 0o600)? {
            ensure!(owner["pair"] == proof["pair"], "paired identity changed");
            if which == Action::Retire {
                retire(&desc, &owner, true)?;
            }
        }
        println!(
            "Local bridge action: {}",
            if which == Action::Grant {
                "grant"
            } else {
                "retire"
            }
        );
        (which, proof)
    };
    if dry_run {
        return Ok(());
    }
    // Let the package RPC return before stopping either service. No locks held.
    std::thread::sleep(Duration::from_secs(5));
    {
        let _held = setup_lock()?;
        ensure!(
            action()? == Some(which) && idle()?,
            "package state changed; defer"
        );
        let _dpkg = acquire_dpkg()?;
        ensure!(inspect()? == proof, "task or registration changed; defer");
        capture_active()?;
    }
    let result = execute(which, &proof);
    if !exists(PEERS.pending)? {
        let partial = if let Some(owner) = optional(OWNER, 0o600)? {
            exists(Path::new(DIR).join(id(&owner)?))?
        } else {
            false
        };
        if !partial {
            resume()?;
        }
    }
    result
}
pub fn main(args: &[String]) -> Result<()> {
    ensure!(
        args.is_empty() || args == ["--check"],
        "unexpected bridge arguments"
    );
    if !exists(Path::new(PAIR).join("pair.json"))? {
        return Ok(());
    }
    mkdir(DIR)?;
    if !args.is_empty() {
        return reconcile(true);
    }
    for _ in 0..25 {
        if idle()? {
            match acquire_dpkg() {
                Ok(locks) => {
                    drop(locks);
                    return reconcile(false);
                }
                Err(e) if e.to_string() == "package manager is busy" => {}
                Err(e) => return Err(e),
            }
        }
        std::thread::sleep(Duration::from_secs(2));
    }
    println!("Package operation still running. Defer to next timer.");
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn manual_grants_are_neither_replaced_nor_withdrawn() {
        for installed in [false, true] {
            assert_eq!(plan(installed, Some("manual"), None).unwrap(), None);
            assert!(plan(installed, Some("manual"), Some("other")).is_err());
        }
    }
    #[test]
    fn installed_core_is_automatically_reconciled_without_reissuing() {
        assert_eq!(plan(false, None, None).unwrap(), None);
        assert_eq!(plan(true, None, None).unwrap(), Some(Action::Grant));
        assert_eq!(plan(true, Some("a"), Some("a")).unwrap(), None);
        assert_eq!(
            plan(false, Some("a"), Some("a")).unwrap(),
            Some(Action::Retire)
        );
    }
}
