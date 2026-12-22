// SPDX-License-Identifier: EPL-2.0
//! Opt-in only. Run in a disposable Linux fixture, never on a business gateway.
//! All state in these cases is synthetic. No network operation is authorized.
#![cfg(target_os = "linux")]
use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::fd::AsRawFd;
use std::os::unix::{
    fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    process::CommandExt,
};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

const STATE: &str = "/var/lib/kura-legacy-firewall";
const PUB: &str = "/var/lib/kura-legacy-firewall/publication";
const LEASE: &str = "/run/kura-key-service/writers/lease.lock";
const MARKER: &str = ".root-domain-v2";
const ID: &str = "11111111-1111-4111-8111-111111111111";
const INIT: &str = "--initialize-persistent-root";

fn create(path: &Path) -> Result<()> {
    Ok(fs::DirBuilder::new().mode(0o700).create(path)?)
}
fn write(path: &Path, bytes: &[u8]) -> Result<()> {
    Ok(OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?
        .write_all(bytes)?)
}
fn snapshot(path: &Path) -> Result<(Vec<u8>, u64)> {
    Ok((fs::read(path)?, fs::metadata(path)?.ino()))
}
fn ok(out: Output) -> Result<Value> {
    ensure!(out.status.success(), "{out:?}");
    Ok(serde_json::from_slice(&out.stdout)?)
}
fn reject(out: Output, text: &str) -> Result<()> {
    ensure!(
        !out.status.success() && String::from_utf8_lossy(&out.stderr).contains(text),
        "{out:?}"
    );
    Ok(())
}
fn bind(dir: &Path) -> Result<()> {
    ensure!(
        Command::new("mount")
            .arg("--bind")
            .arg(dir)
            .arg(STATE)
            .status()?
            .success(),
        "bind"
    );
    Ok(())
}
fn legacy_scope() -> Result<String> {
    let machine = fs::read_to_string("/etc/machine-id")?;
    let root = fs::metadata("/")?;
    let journal = fs::metadata(PUB)?;
    let wire = serde_json::to_vec(&(
        "kura-firewall-publication-v1",
        machine.trim_end(),
        root.dev(),
        root.ino(),
        journal.dev(),
        journal.ino(),
    ))?;
    Ok(format!("{:x}", Sha256::digest(wire)))
}
struct Case {
    dir: PathBuf,
    worker: PathBuf,
}
impl Case {
    fn invoke(
        &self,
        args: &[&str],
        lease: Option<&Path>,
        request: Option<Value>,
        trace: Option<&str>,
    ) -> Result<Output> {
        let mut cmd = if let Some(log) = trace {
            let mut cmd = Command::new("strace");
            cmd.args(["-qq", "-f", "-o"])
                .arg(self.dir.join(log))
                .args(["-e", "trace=%file"]);
            if log == "publish-eintr.trace" {
                cmd.args(["-e", "inject=renameat2:error=EINTR:when=1"]);
            }
            cmd.arg("setpriv");
            cmd
        } else {
            Command::new("setpriv")
        };
        let file = lease.map(File::open).transpose()?;
        let fd = file.as_ref().map(AsRawFd::as_raw_fd);
        cmd.args(["--bounding-set=-all", "--no-new-privs"])
            .arg(&self.worker)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        // SAFETY: only async-signal-safe descriptor operations before exec.
        unsafe {
            cmd.pre_exec(move || {
                if let Some(fd) = fd {
                    if libc::dup2(fd, 3) < 0 || libc::fcntl(3, libc::F_SETFD, 0) < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                } else {
                    libc::close(3);
                }
                Ok(())
            });
        }
        let mut child = cmd.spawn()?;
        if let Some(data) = &request {
            writeln!(child.stdin.take().unwrap(), "{data}")?;
        }
        let output = child.wait_with_output()?;
        let mut log = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(self.dir.join("calls.jsonl"))?;
        writeln!(
            log,
            "{}",
            json!({"args":args,"request":request,"exit":output.status.code(),
                   "stdout":String::from_utf8_lossy(&output.stdout),"stderr":String::from_utf8_lossy(&output.stderr)})
        )?;
        Ok(output)
    }
    fn call(&self, args: &[&str]) -> Result<Output> {
        self.invoke(args, Some(Path::new(LEASE)), None, None)
    }
    fn query(&self) -> Result<Output> {
        self.invoke(
            &[],
            Some(Path::new(LEASE)),
            Some(json!({"schema":1,"action":"scope"})),
            None,
        )
    }
    fn check(&self, hook: &str, action: &str) -> Result<Output> {
        self.invoke(&["--package-maintenance", hook, action], None, None, None)
    }
    fn incomplete(&self) -> Result<()> {
        ensure!(
            !self.check("prerm", "remove")?.status.success(),
            "incomplete Root binding admitted"
        );
        Ok(())
    }
    fn run(&self, name: &str) -> Result<()> {
        bind(&self.dir)?;
        let marker = Path::new(PUB).join(MARKER);
        let final_path = marker.join("binding.json");
        let staged = marker.join("binding.staged");
        let pending = Path::new(PUB).join(format!("{ID}.intent"));
        match name {
            "fence" => {
                reject(
                    self.invoke(&[INIT], None, None, None)?,
                    "inherited Core writer fence",
                )?;
                let wrong = self.dir.join("wrong-lock");
                write(&wrong, b"")?;
                reject(
                    self.invoke(&[INIT], Some(&wrong), None, None)?,
                    "Core writer fence",
                )?;
                let lease = File::open(LEASE)?;
                lease.try_lock_shared()?;
                reject(self.call(&[INIT])?, "BUSY")?;
                ensure!(!marker.exists());
            }
            "legacy" | "rules" | "boot" => {
                let path = if name == "legacy" {
                    pending
                } else {
                    let dir = Path::new(STATE).join(if name == "rules" {
                        "rules"
                    } else {
                        "boot-restore"
                    });
                    create(&dir)?;
                    dir.join("retained-test-state")
                };
                write(&path, b"SYNTHETIC retained state\n")?;
                if name == "legacy" {
                    ensure!(ok(self.query()?)?["rootScope"] == legacy_scope()?);
                }
                let original = snapshot(&path)?;
                reject(self.call(&[INIT])?, "LEGACY_DOMAIN")?;
                ensure!(snapshot(&path)? == original && !marker.exists());
            }
            "empty-marker" | "partial-staged" => {
                create(&marker)?;
                if name == "partial-staged" {
                    write(&staged, br#"{"schema":2,"#)?;
                    reject(self.call(&[INIT])?, "UNRESOLVED")?;
                    ensure!(fs::read(&staged)? == br#"{"schema":2,"# && !final_path.exists());
                }
                reject(self.query()?, "UNRESOLVED")?;
                self.incomplete()?;
            }
            "interrupted" => {
                reject(
                    self.invoke(
                        &[INIT],
                        Some(Path::new(LEASE)),
                        None,
                        Some("publish-eintr.trace"),
                    )?,
                    "UNRESOLVED",
                )?;
                ensure!(
                    !final_path.exists()
                        && fs::read_to_string(self.dir.join("publish-eintr.trace"))?
                            .contains("EINTR")
                );
                let original = snapshot(&staged)?;
                reject(self.query()?, "UNRESOLVED")?;
                self.incomplete()?;
                ensure!(ok(self.call(&[INIT])?)?["state"] == "INITIALIZED");
                ensure!(snapshot(&final_path)? == original && !staged.exists());
            }
            "fresh" | "pending" | "foreign-binding" | "corrupt-final" => {
                let init = ok(self.call(&[INIT])?)?;
                ensure!(
                    init["state"] == "INITIALIZED" && init["rootScopeScheme"] == "kernel-fh-v2"
                );
                ensure!(init["rootScope"] != legacy_scope()?);
                ensure!(
                    ok(self.query()?)? == json!({"state":"SCOPE","rootScope":init["rootScope"]})
                );
                ensure!(self.check("preinst", "upgrade")?.status.success());
                let original = snapshot(&final_path)?;
                ensure!(
                    fs::metadata(&final_path)?.mode() & 0o7777 == 0o400
                        && fs::metadata(&marker)?.mode() & 0o7777 == 0o700
                );
                match name {
                    "fresh" => {
                        ensure!(ok(self.call(&[INIT])?)?["state"] == "EXISTS");
                        ensure!(ok(self.call(&["--boot-model"])?)?["publications"] == 0);
                        let observed = ok(self.call(&["--inspect-root-identity"])?)?;
                        ensure!(
                            observed["rootScopeScheme"] == "kernel-fh-v2"
                                && observed["authorizesMigration"] == false
                        );
                    }
                    "pending" => {
                        write(&pending, b"SYNTHETIC pending sentinel\n")?;
                        let untouched = snapshot(&pending)?;
                        for (hook, action) in [("prerm", "remove"), ("postrm", "purge")] {
                            reject(self.check(hook, action)?, "publication is pending")?;
                        }
                        let abort = self.check("postinst", "abort-upgrade")?;
                        ensure!(abort.status.success() && abort.stdout == b"preserve\n");
                        let req = json!({"schema":1,"action":"outcome","operationId":ID,
                                   "rootScope":legacy_scope()?,"requestSha256":"0".repeat(64)});
                        reject(
                            self.invoke(
                                &[],
                                Some(Path::new(LEASE)),
                                Some(req),
                                Some("wrong-scope.trace"),
                            )?,
                            "UNPAIRED",
                        )?;
                        ensure!(
                            !fs::read_to_string(self.dir.join("wrong-scope.trace"))?.contains(ID)
                        );
                        ensure!(
                            snapshot(&pending)? == untouched
                                && ok(self.call(&[INIT])?)?["state"] == "EXISTS"
                        );
                    }
                    "corrupt-final" => {
                        fs::set_permissions(&final_path, fs::Permissions::from_mode(0o600))?;
                        let mut raw = original.0;
                        raw.push(b' ');
                        fs::write(&final_path, &raw)?;
                        fs::set_permissions(&final_path, fs::Permissions::from_mode(0o400))?;
                        reject(self.query()?, "UNPAIRED")?;
                        reject(self.call(&[INIT])?, "UNPAIRED")?;
                        self.incomplete()?;
                        ensure!(fs::read(&final_path)? == raw);
                        return Ok(());
                    }
                    _ => {
                        ensure!(Command::new("umount").arg(STATE).status()?.success());
                        let other = self.dir.join("replacement-state");
                        create(&other)?;
                        create(&other.join("publication"))?;
                        let repl = other.join("publication").join(MARKER);
                        create(&repl)?;
                        fs::copy(
                            self.dir
                                .join("publication")
                                .join(MARKER)
                                .join("binding.json"),
                            repl.join("binding.json"),
                        )?;
                        bind(&other)?;
                        reject(self.query()?, "UNPAIRED")?;
                        reject(self.call(&[INIT])?, "UNPAIRED")?;
                        self.incomplete()?;
                        ensure!(fs::read(&final_path)? == original.0);
                        return Ok(());
                    }
                }
                ensure!(snapshot(&final_path)? == original);
            }
            _ => anyhow::bail!("unexpected case"),
        }
        Ok(())
    }
}

#[test]
#[ignore = "explicit disposable ARM64 mount namespace and no installed Kura required"]
fn isolated_root_domain() -> Result<()> {
    ensure!(unsafe { libc::geteuid() == 0 && libc::getegid() == 0 });
    ensure!(!Path::new("/opt/eclipse/kura").try_exists()?);
    let dir = PathBuf::from(
        std::env::var_os("KURA_FIREWALL_TEST_PARENT").context("new test directory required")?,
    );
    ensure!(dir.is_absolute());
    let worker = std::env::var_os("KURA_FIREWALL_TEST_WORKER")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_kura-firewall-publish")));
    ensure!(worker.is_absolute() && worker.is_file());
    let state = Path::new(STATE);
    ensure!(
        !state.try_exists()? || fs::read_dir(state)?.next().is_none(),
        "retained firewall state"
    );
    if let Ok(name) = std::env::var("KURA_FIREWALL_TEST_CASE") {
        ensure!(fs::read_link("/proc/1/ns/mnt")? != fs::read_link("/proc/self/ns/mnt")?);
        return Case { dir, worker }.run(&name);
    }
    create(&dir)?;
    if !state.try_exists()? {
        create(state)?;
    }
    let lease = Path::new(LEASE);
    fs::DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(lease.parent().unwrap())?;
    if !lease.try_exists()? {
        write(lease, b"")?;
    }
    let m = fs::symlink_metadata(lease)?;
    ensure!(
        m.is_file() && m.nlink() == 1 && m.uid() == 0 && m.len() == 0 && m.mode() & 0o7777 == 0o600
    );
    let mut results = Vec::new();
    for name in [
        "fence",
        "legacy",
        "rules",
        "boot",
        "fresh",
        "pending",
        "interrupted",
        "empty-marker",
        "partial-staged",
        "foreign-binding",
        "corrupt-final",
    ] {
        let case = dir.join(name);
        create(&case)?;
        create(&case.join("publication"))?;
        let output = Command::new("unshare")
            .args(["--mount", "--propagation", "private"])
            .arg(std::env::current_exe()?)
            .args([
                "--ignored",
                "--exact",
                "isolated_root_domain",
                "--nocapture",
            ])
            .env("KURA_FIREWALL_TEST_PARENT", case)
            .env("KURA_FIREWALL_TEST_CASE", name)
            .output()?;
        fs::write(
            dir.join(format!("{name}.log")),
            [&output.stdout[..], &output.stderr[..]].concat(),
        )?;
        results.push(json!({"case":name,"exit":output.status.code()}));
        fs::write(
            dir.join("results.json"),
            serde_json::to_vec_pretty(&results)?,
        )?;
        ensure!(output.status.success(), "{name}: {output:?}");
    }
    Ok(())
}
