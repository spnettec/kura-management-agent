//! A single OS-backed admission boundary for network, firewall, recovery and
//! online Kura writes. Persistent unresolved journals survive releasing the lock.
use anyhow::{Context, Result, ensure};
use std::{
    fs::{File, Metadata, OpenOptions},
    os::unix::{fs::{MetadataExt, OpenOptionsExt}, io::AsRawFd},
    path::Path,
};

#[cfg(target_os = "linux")]
mod linux_lock;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Subsystem {
    Network,
    Nm,
    NmOwnership,
    Firewall,
    FirewallBoot,
    #[cfg(target_os = "linux")]
    RetiredInverse,
    Recovery,
    Configuration,
    Identity,
    OrdinaryBoot,
    SystemControl,
}
pub struct Guard {
    // Closing the final copy releases the flock. A duplicate handed to a
    // worker must keep the phase locked if the originating process exits.
    file: File,
}

impl Guard {
    pub(crate) fn native_boot_lock(path: &Path) -> Result<Self> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)?;
        let validate = |m: Metadata| -> Result<()> {
            ensure!(
                m.is_file() && m.uid() == unsafe { libc::geteuid() } && m.mode() & 0o077 == 0,
                "FORBIDDEN: unsafe Core boot maintenance lock"
            );
            Ok(())
        };
        validate(file.metadata()?)?;
        let guard = Self::initial_writer(file, path, "CONFLICT: Core boot maintenance is executing")?;
        validate(guard.file.metadata()?)?;
        Ok(guard)
    }

    // A concurrent fork can hold a CLOEXEC copy until exec, even after the
    // initiating thread has dropped its guard. Wait only for this first flock.
    // No transaction has been admitted yet. Never unlock another descriptor,
    // retry an operation, or extend an explicit caller-supplied timeout.
    fn initial_writer(file: File, path: &Path, busy: &'static str) -> Result<Self> {
        let guard = Self::wait_lock(file, libc::LOCK_EX, std::time::Duration::from_millis(25))
            .context(busy)?;
        let held = guard.file.metadata()?;
        let named = std::fs::symlink_metadata(path).context("CONFLICT: maintenance lock disappeared")?;
        ensure!(
            named.is_file() && (held.dev(), held.ino()) == (named.dev(), named.ino()),
            "CONFLICT: maintenance lock replaced"
        );
        Ok(guard)
    }
    pub fn acquire(root: &Path, caller: Subsystem) -> Result<Self> {
        let guard = Self::observe(root)?;
        Self::admit(root, caller)?;
        Ok(guard)
    }

    pub(crate) fn acquire_for(
        root: &Path,
        caller: Subsystem,
        timeout: std::time::Duration,
    ) -> Result<Self> {
        let guard = Self::observe_exclusive_for(root, timeout)?;
        Self::admit(root, caller)?;
        Ok(guard)
    }
    /// The early actor shares the existing lock without modifying the Root or its modes.
    pub(crate) fn acquire_existing_firewall_boot(root: &Path) -> Result<Self> {
        let guard = Self::existing_lock(root, libc::LOCK_EX)?;
        crate::firewall::admit_boot_restore(root)?;
        Self::admit(root, Subsystem::FirewallBoot)?;
        Ok(guard)
    }

    pub(crate) fn observe_existing_shared(root: &Path) -> Result<Self> {
        Self::existing_lock(root, libc::LOCK_SH)
    }

    pub(crate) fn observe_existing_shared_for(root: &Path, timeout: std::time::Duration) -> Result<Self> {
        Self::wait_shared(Self::open_existing(root)?, timeout)
    }

    pub(crate) fn acquire_existing_for(root: &Path, caller: Subsystem, timeout: std::time::Duration) -> Result<Self> {
        let guard = Self::observe_existing_exclusive_for(root, timeout)?;
        Self::admit(root, caller)?;
        Ok(guard)
    }

    pub(crate) fn observe_existing_exclusive_for(root: &Path, timeout: std::time::Duration) -> Result<Self> {
        Self::wait_lock(Self::open_existing(root)?, libc::LOCK_EX, timeout)
    }

    pub(crate) fn acknowledge_original_firewall_boot(root: &Path) -> Result<Self> {
        Self::existing_lock(root, libc::LOCK_EX)
    }

    fn existing_lock(root: &Path, operation: libc::c_int) -> Result<Self> {
        let file = Self::open_existing(root)?;
        ensure!(
            unsafe { libc::flock(file.as_raw_fd(), operation | libc::LOCK_NB) } == 0,
            "CONFLICT: another system change is executing"
        );
        Ok(Self { file })
    }

    /// A local administrative caller keeps this exact open description locked across
    /// Core publication. Validate the inherited Linux flock without taking a new one.
    #[cfg(target_os = "linux")]
    pub(crate) fn borrowed_retired_inverse(root: &Path, raw: i32) -> Result<Self> {
        use std::os::fd::FromRawFd;
        ensure!(raw > 2, "INVALID_ARGUMENT: inherited system-change descriptor");
        let duplicate = unsafe { libc::fcntl(raw, libc::F_DUPFD_CLOEXEC, 3) };
        ensure!(duplicate >= 0, "CONFLICT: unavailable handback descriptor");
        let guard = Self { file: unsafe { File::from_raw_fd(duplicate) } };
        guard.require_original_exclusive(root)?;
        Self::admit(root, Subsystem::RetiredInverse)?;
        Ok(guard)
    }

    fn open_existing(root: &Path) -> Result<File> {
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
            .open(root.join("system-change.lock"))?;
        Self::validate_file(&file.metadata()?)?;
        Ok(file)
    }

    fn validate_file(metadata: &Metadata) -> Result<()> {
        ensure!(
            metadata.is_file()
                && metadata.nlink() == 1
                && metadata.uid() == unsafe { libc::geteuid() }
                && metadata.mode() & 0o7777 == 0o600,
            "FORBIDDEN: unsafe original system-change lock"
        );
        Ok(())
    }

    /// Verify the exact already-exclusive open file description and the current
    /// name. Linux reads the kernel's descriptor evidence. The portable check
    /// requires a separately opened contender to see the existing lock first.
    pub(crate) fn require_original_exclusive(&self, root: &Path) -> Result<()> {
        let owned = self.file.metadata()?;
        Self::validate_file(&owned)?;
        let contender = Self::open_existing(root)
            .context("CONFLICT: original system-change lock unavailable")?;
        let named = contender.metadata()?;
        ensure!(
            (named.dev(), named.ino()) == (owned.dev(), owned.ino()),
            "CONFLICT: original system-change lock replaced"
        );
        #[cfg(target_os = "linux")]
        linux_lock::require_exclusive(&self.file, &owned)?;
        #[cfg(not(target_os = "linux"))]
        self.require_exclusive_portable(&contender)?;
        let current = std::fs::symlink_metadata(root.join("system-change.lock"))?;
        Self::validate_file(&current)?;
        ensure!(
            (current.dev(), current.ino()) == (owned.dev(), owned.ino()),
            "CONFLICT: original system-change lock replaced"
        );
        Ok(())
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn native_writer_descriptor(&self) -> Result<&File> {
        self.require_original_exclusive(Path::new(crate::runtime_identity::STATE))?;
        Ok(&self.file)
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn verify_native_writer_descriptor(file: &File, uid: u32) -> Result<()> {
        linux_lock::require_named(
            file,
            &Path::new(crate::runtime_identity::STATE).join("system-change.lock"),
            uid,
        )
    }

    #[cfg(not(target_os = "linux"))]
    fn require_exclusive_portable(&self, contender: &File) -> Result<()> {
        let shared = unsafe { libc::flock(contender.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB) };
        ensure!(
            shared < 0 && std::io::Error::last_os_error().kind() == std::io::ErrorKind::WouldBlock,
            "CONFLICT: original system-change lock is not exclusive"
        );
        ensure!(
            unsafe { libc::flock(self.file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0,
            "CONFLICT: different holder of system-change lock"
        );
        Ok(())
    }

    /// Serialize a coherent observation without admitting a system write. This
    /// intentionally works while retained journals require recovery.
    pub(crate) fn observe(root: &Path) -> Result<Self> {
        let guard = Self::initial_writer(
            Self::open(root)?, &root.join("system-change.lock"), "CONFLICT: another system change is executing",
        )?;
        Self::validate_file(&guard.file.metadata()?)?;
        Ok(guard)
    }
    /// Wait for a coherent original-outcome query that can settle already-issued evidence.
    pub(crate) fn observe_exclusive_for(root: &Path, timeout: std::time::Duration) -> Result<Self> {
        Self::wait_lock(Self::open(root)?, libc::LOCK_EX, timeout)
    }
    /// Coherent reads may overlap each other, but never a system writer. Wait
    /// only for this lock, before executing the read, and never retry an action.
    pub(crate) fn observe_shared(root: &Path, timeout: std::time::Duration) -> Result<Self> {
        Self::wait_shared(Self::open(root)?, timeout)
    }
    fn wait_shared(file: File, timeout: std::time::Duration) -> Result<Self> {
        Self::wait_lock(file, libc::LOCK_SH, timeout)
    }

    fn wait_lock(file: File, operation: libc::c_int, timeout: std::time::Duration) -> Result<Self> {
        let started = std::time::Instant::now();
        loop {
            if unsafe { libc::flock(file.as_raw_fd(), operation | libc::LOCK_NB) } == 0 {
                return Ok(Self { file });
            }
            let error = std::io::Error::last_os_error();
            if !matches!(error.raw_os_error(), Some(libc::EAGAIN | libc::EINTR)) {
                return Err(error.into());
            }
            ensure!(
                started.elapsed() < timeout,
                "CONFLICT: system change lock timed out"
            );
            std::thread::sleep(
                std::time::Duration::from_millis(5).min(timeout.saturating_sub(started.elapsed())),
            );
        }
    }
    fn open(root: &Path) -> Result<File> {
        crate::durable::directory(root)?;
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
            .open(root.join("system-change.lock"))?;
        Self::validate_file(&file.metadata()?)?;
        Ok(file)
    }
    #[cfg(target_os = "linux")]
    pub(crate) fn require_archive_source(&self, root: &Path) -> Result<()> {
        self.require_original_exclusive(root)?;
        Self::admit(root, Subsystem::RetiredInverse)
    }

    fn admit(root: &Path, caller: Subsystem) -> Result<()> {
        #[cfg(target_os = "linux")]
        crate::nm::handover::history::require_settled(root)?;
        if caller != Subsystem::FirewallBoot {
            #[cfg(target_os = "linux")]
            if caller == Subsystem::RetiredInverse {
                crate::nm::handover::require_retired_native(root)?;
            } else {
                crate::nm::handover::require_unretired_native(root)?;
            }
            #[cfg(not(target_os = "linux"))]
            crate::nm::handover::require_unretired_native(root)?;
            crate::firewall::admit_boot_restore(root)?;
        }
        // The ownership controller validates its exact original record before
        // any action. It must remain able to adjudicate incomplete ownership
        // evidence; every other writer still requires a fully settled proof.
        if caller!=Subsystem::NmOwnership {
            ensure!(crate::nm::handover::admission(root)?,"CONFLICT: unresolved NM ownership handover");
        }
        let nm_settled = crate::nm::transaction::admission(root)?;
        ensure!(
            caller == Subsystem::Nm || nm_settled,
            "CONFLICT: unresolved joint NM transaction"
        );

        for (kind, name, terminal) in [
            (
                Subsystem::Network,
                "network",
                &["COMMITTED", "ROLLED_BACK"][..],
            ),
            (
                Subsystem::Firewall,
                "firewall",
                &["COMMITTED", "ROLLED_BACK"][..],
            ),
            (
                Subsystem::Recovery,
                "recovery",
                &[
                    "SUCCEEDED",
                    "FAILED",
                    "COMPLETED_APPROVED_CHECKS",
                    "ORDINARY_ACTIVE_APPROVED_CHECKS",
                    "ORDINARY_CANCELLED",
                ][..],
            ),
            (
                Subsystem::OrdinaryBoot,
                "ordinary-boot",
                &["BOOT_POLICY_COMMITTED", "CANCELLED"][..],
            ),
            (
                Subsystem::SystemControl,
                "system-control",
                &["COMPLETED", "CANCELLED"][..],
            ),
        ] {
            if caller == kind {
                continue;
            }
            // Configuration writes and ordinary network updates are independent;
            // recovery is the only writer allowed to stop/replace Kura state.
            if caller == Subsystem::Configuration
                && !matches!(
                    kind,
                    Subsystem::Recovery | Subsystem::OrdinaryBoot | Subsystem::SystemControl
                )
            {
                continue;
            }
            if kind == Subsystem::Firewall
                && crate::nm::handover::initialization::owns_firewall_domain(root)?
            {
                // The imported classifier validates its original history and
                // pointer. Its terminal phases are foreign to the private journal.
                ensure!(crate::nm::handover::initialization::transaction_settled(root)?,
                    "CONFLICT: unresolved imported firewall transaction");
                continue;
            }
            let path = root.join(name).join("transaction.json");
            if kind == Subsystem::SystemControl {
                crate::system_control::validate_retained(root)?;
            }
            if kind == Subsystem::Recovery && !path.exists() {
                ensure!(
                    !crate::recovery::ordinary_command_evidence(&root.join(name))?,
                    "CONFLICT: orphan ordinary handoff evidence; preserve state"
                );
            }
            if kind == Subsystem::Recovery && path.exists() {
                crate::recovery::validate_cancelled_handoff(&root.join(name))?;
            }
            if kind == Subsystem::OrdinaryBoot {
                crate::ordinary_boot::Boot::new(root.into())?.status()?;
            }
            if path.exists() {
                let (bytes, _) = crate::durable::read(&path, 1_048_576)?;
                let value: serde_json::Value = serde_json::from_slice(&bytes)?;
                ensure!(
                    value["state"]
                        .as_str()
                        .is_some_and(|s| terminal.contains(&s)),
                    "CONFLICT: unresolved {name} transaction"
                );
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_lived_descriptor_copies_never_bypass_writer_exclusion() {
        use std::{thread, time::Duration};
        let root = std::env::temp_dir().join(format!("system-spawn-{}", uuid::Uuid::new_v4()));
        let writer = Guard::observe(&root).unwrap();
        let inherited = writer.file.try_clone().unwrap();
        drop(writer);
        assert!(Guard::observe_exclusive_for(&root, Duration::ZERO).is_err());
        let child = thread::spawn(move || {
            thread::sleep(Duration::from_millis(2));
            drop(inherited);
        });
        let next = Guard::observe(&root).unwrap();
        child.join().unwrap();
        assert!(Guard::observe_existing_shared(&root).is_err());
        drop(next);

        let core = root.join("core.lock");
        let active = Guard::native_boot_lock(&core).unwrap();
        assert!(Guard::native_boot_lock(&core).is_err());
        drop(active);
        let stale = Guard::open_existing(&root).unwrap();
        let path = root.join("system-change.lock");
        std::fs::rename(&path, root.join("old")).unwrap();
        let replacement = Guard::observe(&root).unwrap();
        assert!(Guard::initial_writer(stale, &path, "busy").is_err());
        drop(replacement);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn original_lock_proof_rejects_shared_and_replaced_files() {
        let root = std::env::temp_dir().join(format!("original-system-lock-{}", uuid::Uuid::new_v4()));
        let writer = Guard::observe(&root).unwrap();
        writer.require_original_exclusive(&root).unwrap();
        let same_inode = Guard { file: Guard::open_existing(&root).unwrap() };
        let error = same_inode.require_original_exclusive(&root).unwrap_err();
        assert!(error.to_string().starts_with("CONFLICT:"), "{error}");
        drop(writer);
        // A concurrently spawning test helper may hold a CLOEXEC copy until
        // exec completes, even after this test has closed the original.
        let shared = Guard::observe_existing_shared_for(&root, std::time::Duration::from_secs(1)).unwrap();
        assert!(shared.require_original_exclusive(&root).is_err());
        drop(shared);

        let writer = Guard::observe_exclusive_for(&root, std::time::Duration::from_secs(1)).unwrap();
        let original = root.join("system-change.lock");
        std::fs::rename(&original, root.join("prior.lock")).unwrap();
        let replacement = Guard::observe(&root).unwrap();
        let error = writer.require_original_exclusive(&root).unwrap_err();
        assert!(error.to_string().contains("original system-change lock replaced"), "{error}");
        replacement.require_original_exclusive(&root).unwrap();
        drop(replacement);
        drop(writer);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn inherited_lock_remains_exclusive_until_the_last_open_description_closes() {
        use std::{
            os::unix::process::CommandExt,
            process::{Command, Stdio},
        };

        let root = std::env::temp_dir().join(format!("inherited-system-lock-{}", uuid::Uuid::new_v4()));
        let guard = Guard::observe(&root).unwrap();
        let descriptor = guard.file.as_raw_fd();
        let mut command = Command::new("/bin/sh");
        command.args(["-c", "read -r release"]).stdin(Stdio::piped());
        unsafe {
            command.pre_exec(move || {
                // The executable fixture holds the same open file description.
                // dup2 also clears FD_CLOEXEC on the recipient's descriptor.
                let inherited = 9;
                if descriptor == inherited {
                    if libc::fcntl(descriptor, libc::F_SETFD, 0) < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                } else if libc::dup2(descriptor, inherited) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut holder = command.spawn().unwrap();
        drop(guard);
        let excluded = Guard::observe_existing_shared(&root).is_err();
        drop(holder.stdin.take());
        assert!(holder.wait().unwrap().code().is_some());
        assert!(excluded, "a separate writer entered while the worker still held the lock");
        Guard::observe(&root).unwrap().require_original_exclusive(&root).unwrap();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn transferred_lock_is_proved_in_a_separate_process_without_reacquiring_it() {
        use std::{
            io::{Read, Write},
            os::{fd::FromRawFd, unix::{net::UnixStream, process::CommandExt}},
            process::Command,
            time::{Duration, Instant},
        };

        const CHILD_ROOT: &str = "KURA_TEST_ORIGINAL_WRITER_LOCK_ROOT";
        if let Some(root) = std::env::var_os(CHILD_ROOT) {
            let mut peer = unsafe { UnixStream::from_raw_fd(9) };
            let mut fds = Vec::new();
            let mut marker = [0; 1];
            let count = crate::enrollment::reader::receive_descriptors(
                &peer, &mut marker, &mut fds, Instant::now() + Duration::from_secs(3),
            ).unwrap();
            assert_eq!((count, marker, fds.len()), (1, *b"L", 1));
            let loan = Guard { file: File::from(fds.pop().unwrap()) };
            loan.require_original_exclusive(Path::new(&root)).unwrap();
            peer.write_all(b"Y").unwrap();
            peer.read_exact(&mut marker).unwrap();
            assert_eq!(marker, *b"F");
            return;
        }

        let root = std::env::temp_dir().join(format!("transferred-system-lock-{}", uuid::Uuid::new_v4()));
        let loan = Guard::observe(&root).unwrap();
        let (mut parent, child) = UnixStream::pair().unwrap();
        parent.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let child_socket = child.as_raw_fd();
        let mut command = Command::new(std::env::current_exe().unwrap());
        command.args(["--exact", "system_change::tests::transferred_lock_is_proved_in_a_separate_process_without_reacquiring_it"])
            .env(CHILD_ROOT, &root);
        unsafe {
            command.pre_exec(move || {
                let result = if child_socket == 9 {
                    libc::fcntl(child_socket, libc::F_SETFD, 0)
                } else {
                    libc::dup2(child_socket, 9)
                };
                if result < 0 { Err(std::io::Error::last_os_error()) } else { Ok(()) }
            });
        }
        let mut worker = command.spawn().unwrap();
        drop(child);
        crate::core_validation::send_input(&mut parent, b"L", &loan.file).unwrap();
        let mut marker = [0; 1];
        parent.read_exact(&mut marker).unwrap();
        assert_eq!(marker, *b"Y");
        drop(loan);
        let excluded = Guard::observe_existing_shared(&root).is_err();
        parent.write_all(b"F").unwrap();
        assert!(worker.wait().unwrap().success());
        assert!(excluded);
        Guard::observe_exclusive_for(&root, Duration::from_secs(1)).unwrap();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn early_firewall_attaches_to_the_existing_lock_without_reinitializing_it() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        let root = std::env::temp_dir().join(format!("fw-boot-lock-{}", uuid::Uuid::new_v4()));
        crate::durable::directory(&root).unwrap();
        let lock = root.join("system-change.lock");
        assert!(Guard::acquire_existing_firewall_boot(&root).is_err());
        assert!(!lock.exists());

        let competing = Guard::observe(&root).unwrap();
        let before = std::fs::metadata(&lock).unwrap();
        assert!(Guard::acquire_existing_firewall_boot(&root).is_err());
        drop(competing);
        assert!(Guard::acquire_existing_firewall_boot(&root).is_ok());
        let observation = Guard::observe_existing_shared(&root).unwrap();
        let other_observation = Guard::observe_existing_shared(&root).unwrap();
        assert!(Guard::acknowledge_original_firewall_boot(&root).is_err());
        drop(observation);
        drop(other_observation);
        assert!(Guard::acknowledge_original_firewall_boot(&root).is_ok());
        let observation = Guard::observe_existing_shared(&root).unwrap();
        assert!(Guard::acquire_existing_for(&root, Subsystem::NmOwnership, std::time::Duration::ZERO).is_err());
        drop(observation);
        assert!(Guard::acquire_existing_for(&root, Subsystem::NmOwnership, std::time::Duration::ZERO).is_ok());
        let after = std::fs::metadata(&lock).unwrap();
        assert_eq!((after.dev(), after.ino(), after.mode()), (before.dev(), before.ino(), before.mode()));

        std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(Guard::acquire_existing_firewall_boot(&root).is_err());
        assert_eq!(std::fs::metadata(&lock).unwrap().mode() & 0o7777, 0o644);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn incomplete_ownership_never_unlocks_other_writers_but_original_controller_can_observe_it() {
        let root=std::env::temp_dir().join(format!("ownership-admission-{}",uuid::Uuid::new_v4()));
        crate::durable::directory(&root.join("nm-ownership")).unwrap();
        std::fs::write(root.join("nm-ownership/transaction.json"),b"incomplete original").unwrap();
        assert!(Guard::acquire(&root,Subsystem::Network).is_err());assert!(Guard::acquire(&root,Subsystem::Configuration).is_err());
        assert!(Guard::acquire_for(&root, Subsystem::Firewall, std::time::Duration::ZERO).is_err());
        assert!(Guard::acquire(&root,Subsystem::NmOwnership).is_ok());
        std::fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn shared_observation_waits_for_writer_and_times_out_without_admission() {
        use std::time::{Duration, Instant};
        let root = std::env::temp_dir().join(format!("system-read-{}", uuid::Uuid::new_v4()));
        let writer = Guard::acquire(&root, Subsystem::Firewall).unwrap();
        let started = Instant::now();
        assert!(Guard::observe_shared(&root, Duration::from_millis(30)).is_err());
        assert!(started.elapsed() < Duration::from_secs(1));
        let waiting_root = root.clone();
        let waiter = std::thread::spawn(move || {
            Guard::observe_shared(&waiting_root, Duration::from_secs(1))
        });
        drop(writer);
        let read = waiter.join().unwrap().unwrap();
        let other = Guard::observe_shared(&root, Duration::ZERO).unwrap();
        assert!(Guard::acquire(&root, Subsystem::Network).is_err());
        drop(read);
        drop(other);
        assert!(Guard::acquire(&root, Subsystem::Network).is_ok());
        std::fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn original_outcome_waits_for_the_writer_and_keeps_an_exclusive_guard() {
        use std::time::Duration;

        let root = std::env::temp_dir().join(format!("original-outcome-lock-{}", uuid::Uuid::new_v4()));
        let writer = Guard::acquire(&root, Subsystem::Firewall).unwrap();
        assert!(Guard::observe_exclusive_for(&root, Duration::from_millis(25)).is_err());

        let waiting_root = root.clone();
        let waiter = std::thread::spawn(move || {
            Guard::observe_exclusive_for(&waiting_root, Duration::from_secs(1))
        });
        drop(writer);
        let observer = waiter.join().unwrap().unwrap();
        assert!(Guard::observe_shared(&root, Duration::ZERO).is_err());
        assert!(Guard::acquire(&root, Subsystem::Firewall).is_err());
        drop(observer);
        assert!(Guard::acquire(&root, Subsystem::Firewall).is_ok());
        std::fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn writers_share_one_lock_and_recovery_required_blocks_admission() {
        let root = std::env::temp_dir().join(format!("system-change-{}", uuid::Uuid::new_v4()));
        let first = Guard::acquire(&root, Subsystem::Network).unwrap();
        assert!(Guard::acquire(&root, Subsystem::Firewall).is_err());
        drop(first);
        crate::durable::directory(&root.join("recovery")).unwrap();
        crate::durable::json(
            &root.join("recovery/transaction.json"),
            &serde_json::json!({"state":"RECOVERY_REQUIRED"}),
        )
        .unwrap();
        assert!(Guard::acquire(&root, Subsystem::Configuration).is_err());
        assert!(Guard::acquire(&root, Subsystem::Network).is_err());
        std::fs::remove_dir_all(root).unwrap();
    }
}
