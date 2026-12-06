//! Fixed local entry point for the native NetworkManager transaction coordinator.
use crate::{
    core_validation,
    enrollment::reader::receive_descriptors,
    runtime_identity,
    system_change::{Guard, Subsystem},
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    fs::{self, File},
    io::{ErrorKind, Read, Write},
    net::Shutdown,
    os::unix::fs::MetadataExt,
    os::{fd::FromRawFd, unix::net::UnixStream},
    path::Path,
    time::{Duration, Instant},
};
use uuid::Uuid;

const SOCKET: &str = "/run/kura-management-nm-writer.sock";
pub(crate) const STATE: &str = "/var/lib/kura-management-nm-writer";
const LEGACY_STATE: &str = "/var/lib/kura-management-agent";
const FRAME_LIMIT: usize = 1024 * 1024;

mod commissioning;
const IO_TIMEOUT: Duration = Duration::from_secs(3);

#[derive(Serialize, Deserialize)]
#[serde(
    tag = "action",
    rename_all = "camelCase",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub(super) enum Command {
    Source {},
    Prepare { proposal: Value },
    Apply { operation_id: Uuid },
    Confirm { operation_id: Uuid, token: String },
    Rollback { operation_id: Uuid, token: String },
    Status {},
    Recover { operation_id: Uuid },
    Archive { operation_id: Uuid },
}

impl Command {
    pub(super) fn operation(&self) -> Option<Uuid> {
        match self {
            Self::Source {} | Self::Prepare { .. } | Self::Status {} => None,
            Self::Apply { operation_id }
            | Self::Confirm { operation_id, .. }
            | Self::Rollback { operation_id, .. }
            | Self::Recover { operation_id }
            | Self::Archive { operation_id } => Some(*operation_id),
        }
    }

    fn validate(&self) -> Result<()> {
        ensure!(
            !self.operation().is_some_and(|id| id.is_nil()),
            "INVALID_ARGUMENT: original NM transaction required"
        );
        if let Self::Confirm { token, .. } | Self::Rollback { token, .. } = self {
            ensure!(
                token.len() == 32 && token.bytes().all(|byte| byte.is_ascii_hexdigit()),
                "INVALID_ARGUMENT: original NM confirmation token required"
            );
        }
        Ok(())
    }

    fn may_write(&self) -> bool {
        !matches!(self, Self::Source {} | Self::Status {})
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct DelegatedRequest {
    handover_operation_id: Uuid,
    command: Command,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "operation", rename_all = "camelCase", deny_unknown_fields)]
enum Request {
    Review {
        #[serde(rename = "handoverOperationId")]
        handover_operation_id: Uuid,
    },
    ConfirmCurrent {
        #[serde(rename = "handoverOperationId")]
        handover_operation_id: Uuid,
        #[serde(rename = "originalBindingSha256")]
        original_binding_sha256: String,
        owner: Box<super::roles::Owner>,
    },
    Execute {
        #[serde(rename = "handoverOperationId")]
        handover_operation_id: Uuid,
        #[serde(rename = "originalBindingSha256")]
        original_binding_sha256: String,
        owner: Box<super::roles::Owner>,
        command: Command,
    },
    Commission {
        command: commissioning::Command,
        source: Option<Box<commissioning::RegisteredSource>>,
    },
    Deposit {
        chunk: Value,
        instance: Uuid,
        epoch: u64,
    },
    CoreView { query: CoreView },
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "view", rename_all = "camelCase", deny_unknown_fields)]
enum CoreView {
    Template {},
    Chunk { binding: super::handover::ConfirmedTemplateChunk },
    Firewall {},
}

impl CoreView {
    fn parse(method: &str, params: Value) -> Result<Self> {
        if method == "network.nm.template.chunk" {
            let binding = serde_json::from_value(params).context("INVALID_ARGUMENT: confirmed chunk binding")?;
            return Ok(Self::Chunk { binding });
        }
        ensure!(params.is_null() || params == json!({}), "INVALID_ARGUMENT: confirmed view fields");
        match method {
            "network.nm.template.confirmed" => Ok(Self::Template {}),
            "firewall.kura.view" => Ok(Self::Firewall {}),
            _ => anyhow::bail!("UNSUPPORTED: native Core confirmed view"),
        }
    }

    fn observe(self, root: &Path) -> Result<Value> {
        let store = super::handover::Store::new(root);
        let _guard = Guard::observe_existing_shared_for(root, Duration::from_millis(150))?;
        store.require_initialized_core_views()?;
        match self {
            Self::Template {} => store.mirror("network.nm.template.confirmed", Value::Null),
            Self::Chunk { binding } => store.mirror("network.nm.template.chunk", serde_json::to_value(binding)?),
            Self::Firewall {} => super::handover::initialization::core_view(root)?
                .context("UNSUPPORTED: original imported firewall view is absent"),
        }
    }
}

pub(crate) async fn core_view(method: &str, params: Value) -> Result<Value> {
    let query = CoreView::parse(method, params)?;
    exchange(Request::CoreView { query }).await
}

fn read_request(stream: &UnixStream) -> Result<(Request, File)> {
    let deadline = Instant::now() + IO_TIMEOUT;
    let mut descriptors = Vec::new();
    let mut exact = |bytes: &mut [u8]| -> Result<()> {
        let mut offset = 0;
        while offset < bytes.len() {
            let count =
                receive_descriptors(stream, &mut bytes[offset..], &mut descriptors, deadline)?;
            ensure!(
                count > 0,
                "INVALID_ARGUMENT: truncated native writer request"
            );
            offset += count;
        }
        Ok(())
    };
    let mut size = [0; 4];
    exact(&mut size)?;
    let len = u32::from_be_bytes(size) as usize;
    ensure!(
        (1..=FRAME_LIMIT).contains(&len),
        "INVALID_ARGUMENT: native writer frame size"
    );
    let mut bytes = vec![0; len];
    exact(&mut bytes)?;
    let mut trailing = [0; 1];
    ensure!(
        receive_descriptors(stream, &mut trailing, &mut descriptors, deadline)? == 0
            && descriptors.len() == 1,
        "INVALID_ARGUMENT: native writer requires one descriptor and one request"
    );
    let request =
        serde_json::from_slice(&bytes).context("INVALID_ARGUMENT: typed native writer request")?;
    Ok((request, File::from(descriptors.remove(0))))
}

fn frame(payload: &impl Serialize) -> Result<Vec<u8>> {
    let payload = serde_json::to_vec(payload)?;
    ensure!(
        (1..=FRAME_LIMIT).contains(&payload.len()),
        "INVALID_ARGUMENT: native writer frame size"
    );
    let mut bytes = (payload.len() as u32).to_be_bytes().to_vec();
    bytes.extend(payload);
    Ok(bytes)
}

pub(super) fn writer_root() -> Result<Option<&'static Path>> {
    let root = Path::new(STATE);
    match fs::symlink_metadata(root) {
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
        Ok(metadata) => {
            ensure!(
                metadata.is_dir() && metadata.uid() == 0 && metadata.mode() & 0o7777 == 0o700,
                "FORBIDDEN: protected original NM writer Root required"
            );
            Ok(Some(root))
        }
    }
}

pub(crate) fn maintenance() -> Result<Value> {
    ensure!(
        unsafe { libc::geteuid() } == 0,
        "FORBIDDEN: Root NM writer audit required"
    );
    match writer_root()? {
        Some(root) => {
            // Provisioning keeps the gateway Root root:root. The fixed
            // inspector runs in the original writer's group for its records.
            let mut status = super::maintenance_state(root, 0)?;
            if crate::firewall::admit_boot_restore(root).is_err() {
                status["nmOwnership"] = json!("PENDING");
            }
            Ok(status)
        }
        None => Ok(json!({"networkManager":"ABSENT","nmOwnership":"ABSENT"})),
    }
}

fn owner_binding(
    root: &Path,
    active: &super::handover::Active,
    original: &super::roles::Owner,
    expected: &str,
    owner: &super::roles::Owner,
) -> Result<()> {
    ensure!(
        crate::durable::hash(&serde_json::to_vec(&active.binding)?) == expected,
        "CONFLICT: original Kura broker lease changed"
    );
    let firewall = crate::firewall::core_confirmed_witness(root)?;
    owner.require_current_owner(
        &active.binding,
        original,
        firewall.revision,
        &firewall.source_digest,
    )
}

fn handle_request(request: Request, lock: &File, uid: u32) -> Result<Value> {
    match request {
        Request::Commission { command, source } => {
            commissioning::worker(command, source.map(|source| *source), lock, uid)
        }
        Request::Deposit {
            chunk,
            instance,
            epoch,
        } => commissioning::deposit(chunk, instance, epoch, lock, uid),
        Request::CoreView { query } => query.observe(writer_root()?
            .context("UNSUPPORTED: original native NM writer Root is absent")?),
        request => ownership_review(request, lock, uid),
    }
}

fn ownership_review(request: Request, lock: &File, uid: u32) -> Result<Value> {
    let (id, effect) = match &request {
        Request::Review {
            handover_operation_id,
        }
        | Request::ConfirmCurrent {
            handover_operation_id,
            ..
        } => (*handover_operation_id, false),
        Request::Execute {
            handover_operation_id,
            command,
            ..
        } => {
            command.validate()?;
            (*handover_operation_id, true)
        }
        _ => anyhow::bail!("INVALID_ARGUMENT: native writer ownership request"),
    };
    ensure!(
        !id.is_nil(),
        "INVALID_ARGUMENT: original Kura handover operation required"
    );
    let root = match writer_root()? {
        Some(root) => root,
        None if !effect => Path::new(LEGACY_STATE),
        None => anyhow::bail!("UNSUPPORTED: commissioned native NM ownership is absent"),
    };
    match fs::symlink_metadata(root.join("nm-ownership")) {
        Err(error) if error.kind() == ErrorKind::NotFound && !effect => {
            return Ok(projection("ABSENT"));
        }
        Err(error) => {
            return Err(error).context("UNSUPPORTED: original NM ownership records unavailable");
        }
        Ok(_) => {}
    }
    let execute_guard = if effect {
        Some(Guard::acquire_existing_for(
            root,
            Subsystem::Nm,
            Duration::from_millis(150),
        )?)
    } else {
        None
    };
    let _read_guard = if effect {
        None
    } else {
        Some(Guard::observe_existing_shared_for(
            root,
            Duration::from_millis(150),
        )?)
    };
    super::handover::require_unretired_native(root)?;
    let Some((active, original)) = super::handover::Store::new(root).active_owner()? else {
        ensure!(
            !effect,
            "FORBIDDEN: committed native NM ownership is required"
        );
        return Ok(projection("UNVERIFIED"));
    };
    ensure!(
        active.binding.operation() == id,
        "CONFLICT: different original Kura ownership operation"
    );
    match request {
        Request::Review { .. } => {
            let mut result = projection("ORIGINAL_VERIFIED");
            result["originalBindingSha256"] =
                json!(crate::durable::hash(&serde_json::to_vec(&active.binding)?));
            Ok(result)
        }
        Request::ConfirmCurrent {
            original_binding_sha256,
            owner,
            ..
        } => {
            owner_binding(root, &active, &original, &original_binding_sha256, &owner)?;
            Ok(projection("CURRENT_CORE_VERIFIED"))
        }
        Request::Execute {
            original_binding_sha256,
            owner,
            command,
            ..
        } => {
            owner_binding(root, &active, &original, &original_binding_sha256, &owner)?;
            let guard = execute_guard
                .as_ref()
                .context("CONFLICT: original NM writer guard is unavailable")?;
            Guard::verify_native_writer_descriptor(lock, uid)?;
            let nm = super::Nm::for_delegated_writer(&active)?;
            let coordinator = if matches!(command, Command::Prepare { .. }) {
                super::coordinator::Coordinator::new(nm, root)?
            } else {
                super::coordinator::Coordinator::observer(nm, root)
            };
            coordinator.with_native_loan(lock, uid)?.delegated_command(
                guard,
                &active.binding,
                command,
            )
        }
        _ => anyhow::bail!("INVALID_ARGUMENT: native writer ownership request"),
    }
}

fn projection(ownership: &str) -> Value {
    json!({"schemaVersion":1,"lockVerified":true,"ownership":ownership,"writeEnabled":false})
}

/// The native side's answer: the code for the Agent's routing, plus the
/// authored domain message when there is one. A withheld INTERNAL cause is
/// not sent (the Root journal keeps it).
fn refusal_reply(error: &anyhow::Error) -> Value {
    let mut response = json!({"error":crate::network::error_code(&error)});
    if let Some(detail) = crate::network::diagnostic(error) {
        response["detail"] = json!(detail);
    }
    response
}

/// What the Agent raises for a native refusal: the code first (routing and
/// the caller's reply depend on the prefix), then the authored detail. An
/// INTERNAL detail, if one ever arrived, is not repeated into a caller-visible
/// message.
fn refusal_message(code: &str, detail: Option<&str>) -> String {
    match detail {
        Some(detail) if code != "INTERNAL" && !detail.is_empty() => {
            format!("{code}: native writer broker review ({detail})")
        }
        _ => format!("{code}: native writer broker review"),
    }
}

fn worker(mut stream: UnixStream, uid: u32) -> Result<()> {
    stream.set_write_timeout(Some(IO_TIMEOUT))?;
    let reply = (|| -> Result<Value> {
        let (request, lock) = read_request(&stream)?;
        Guard::verify_native_writer_descriptor(&lock, uid)?;
        let owner = handle_request(request, &lock, uid)?;
        Guard::verify_native_writer_descriptor(&lock, uid)?;
        Ok(owner)
    })();
    let response = match reply {
        Ok(value) => json!({"result":value}),
        Err(error) => {
            // The complete cause stays in this Root journal. Only an authored
            // domain message travels back: OS, serializer and subprocess errors
            // can carry private detail (see network::diagnostic).
            eprintln!("Native NM writer request refused: {error:#}");
            refusal_reply(&error)
        }
    };
    stream.write_all(&frame(&response)?)?;
    Ok(())
}

pub(crate) async fn serve() -> Result<()> {
    ensure!(
        unsafe { libc::geteuid() } == 0,
        "FORBIDDEN: fixed Root NM writer"
    );
    let fd = unsafe { libc::fcntl(libc::STDIN_FILENO, libc::F_DUPFD_CLOEXEC, 3) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let stream = unsafe { UnixStream::from_raw_fd(fd) };
    stream.set_nonblocking(true)?;
    let stream = tokio::net::UnixStream::from_std(stream)?;
    let peer = stream.peer_cred()?;
    super::broker::service_client(
        peer.pid().context("FORBIDDEN: missing Agent peer")?,
        peer.uid(),
    )?;
    let stream = stream.into_std()?;
    stream.set_nonblocking(false)?;
    tokio::task::spawn_blocking(move || worker(stream, peer.uid())).await?
}

pub(crate) async fn review(local: &crate::local::Local, id: Uuid) -> Result<Value> {
    ensure!(
        !id.is_nil(),
        "INVALID_ARGUMENT: original Kura handover operation required"
    );
    let initial = exchange(Request::Review {
        handover_operation_id: id,
    })
    .await?;
    if initial["ownership"] != "ORIGINAL_VERIFIED" {
        return Ok(initial);
    }
    let binding = initial["originalBindingSha256"]
        .as_str()
        .context("CONFLICT: original Kura broker lease binding missing")?;
    // The real Core owner callback may call the Agent's shared firewall
    // reader. Keep both callback reads outside the exclusive writer lock.
    let witness = current_owner(local).await?;
    let checked = exchange(Request::ConfirmCurrent {
        handover_operation_id: id,
        original_binding_sha256: binding.to_owned(),
        owner: Box::new(witness.clone()),
    })
    .await?;
    ensure!(
        checked["ownership"] == "CURRENT_CORE_VERIFIED",
        "CONFLICT: original Kura ownership changed during review"
    );
    let again = current_owner(local).await?;
    ensure!(
        witness == again,
        "CONFLICT: current registered Kura ownership changed during review"
    );
    Ok(checked)
}

pub(crate) use commissioning::{commission, deposit_template};

pub(crate) async fn execute(local: &crate::local::Local, params: Value) -> Result<Value> {
    let input: DelegatedRequest = serde_json::from_value(params)
        .context("INVALID_ARGUMENT: typed native NM writer command")?;
    input.command.validate()?;
    let id = input.handover_operation_id;
    let initial = exchange(Request::Review {
        handover_operation_id: id,
    })
    .await?;
    ensure!(
        initial["ownership"] == "ORIGINAL_VERIFIED",
        "UNSUPPORTED: commissioned native NM ownership is unavailable"
    );
    let binding = initial["originalBindingSha256"]
        .as_str()
        .context("CONFLICT: original Kura broker lease binding missing")?;
    let witness = current_owner(local).await?;
    let (instance, epoch) = witness.registration();
    local
        .network_owner_registration(instance, epoch)
        .await
        .map_err(|code| anyhow::anyhow!("{code}: original Kura registration changed"))?;
    let result = exchange(Request::Execute {
        handover_operation_id: id,
        original_binding_sha256: binding.to_owned(),
        owner: Box::new(witness),
        command: input.command,
    })
    .await?;
    local
        .network_owner_registration(instance, epoch)
        .await
        .map_err(|_| {
            anyhow::anyhow!(
                "OUTCOME_UNKNOWN: Kura registration changed during delegated NM command"
            )
        })?;
    Ok(result)
}

async fn current_owner(local: &crate::local::Local) -> Result<super::roles::Owner> {
    local.network_owner().await.map_err(|code| match code {
        "KURA_UNAVAILABLE" | "UNSUPPORTED" => {
            anyhow::anyhow!("UNSUPPORTED: current registered Kura owner unavailable")
        }
        _ => anyhow::anyhow!("{code}: current registered Kura ownership unavailable"),
    })
}

async fn exchange(request: Request) -> Result<Value> {
    let response_timeout = match &request {
        Request::Execute { .. } => Duration::from_secs(40),
        Request::Commission { .. } => Duration::from_secs(36),
        _ => IO_TIMEOUT,
    };
    let original_read = matches!(&request, Request::Commission {
        command: commissioning::Command::Original { .. }, source: None,
    });
    let may_write = match &request {
        Request::Execute { command, .. } => command.may_write(),
        Request::Commission { command, .. } => !original_read && command.may_write(),
        Request::Deposit { .. } => true,
        _ => false,
    };
    let subsystem = if matches!(
        &request,
        Request::Commission { .. } | Request::Deposit { .. } | Request::CoreView { .. }
    ) {
        Subsystem::NmOwnership
    } else {
        Subsystem::Nm
    };
    let stream = tokio::time::timeout(IO_TIMEOUT, tokio::net::UnixStream::connect(SOCKET))
        .await
        .context("TIMEOUT: native writer broker socket")?
        .map_err(|error| match error.kind() {
            ErrorKind::NotFound | ErrorKind::ConnectionRefused => {
                anyhow::anyhow!("UNSUPPORTED: native writer broker unavailable")
            }
            _ => error.into(),
        })?;
    let peer = stream.peer_cred()?;
    ensure!(
        peer.uid() == 0 && peer.pid() == Some(1),
        "FORBIDDEN: native writer broker is not the installed PID 1 socket"
    );
    let mut stream = stream.into_std()?;
    stream.set_nonblocking(false)?;
    tokio::task::spawn_blocking(move || {
        let state = Path::new(runtime_identity::STATE);
        let guard = if original_read {
            Guard::observe_existing_exclusive_for(state, IO_TIMEOUT)?
        } else {
            Guard::acquire(state, subsystem)?
        };
        stream.set_read_timeout(Some(response_timeout))?;
        stream.set_write_timeout(Some(IO_TIMEOUT))?;
        let request = frame(&request)?;
        let lock = guard.native_writer_descriptor()?;
        let result = (|| -> Result<Value> {
            core_validation::send_input(&mut stream, &request, lock)?;
            stream.shutdown(Shutdown::Write)?;
            let mut size = [0; 4];
            stream.read_exact(&mut size)?;
            let len = u32::from_be_bytes(size) as usize;
            ensure!(
                (1..=FRAME_LIMIT).contains(&len),
                "INVALID_ARGUMENT: native writer response size"
            );
            let mut bytes = vec![0; len];
            stream.read_exact(&mut bytes)?;
            let reply: Value = serde_json::from_slice(&bytes)?;
            if let Some(code) = reply["error"].as_str() {
                // An authored domain message from the native side is part of
                // the refusal; a withheld INTERNAL cause stays in the native
                // writer journal.
                anyhow::bail!("{}", refusal_message(code, reply["detail"].as_str()));
            }
            reply
                .get("result")
                .cloned()
                .context("UNAVAILABLE: missing native writer response")
        })();
        result.map_err(|error| {
            if may_write && matches!(crate::network::error_code(&error), "INTERNAL" | "TIMEOUT") {
                error.context("OUTCOME_UNKNOWN: delegated NM broker response unavailable")
            } else {
                error
            }
        })
    })
    .await?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_confirmed_view_accepts_only_the_three_read_shapes() {
        for method in ["network.nm.template.confirmed", "firewall.kura.view"] {
            assert!(CoreView::parse(method, json!({})).is_ok());
            assert!(CoreView::parse(method, json!({"root":"/var/lib/other"})).is_err());
        }
        let mut chunk = json!({"operationId":Uuid::new_v4(),"planSha256":"a".repeat(64),
            "templateSha256":"b".repeat(64),"chunkIndex":0});
        assert!(CoreView::parse("network.nm.template.chunk", chunk.clone()).is_ok());
        chunk["ciphertextChunk"] = json!("forged");
        assert!(CoreView::parse("network.nm.template.chunk", chunk).is_err());
        assert!(CoreView::parse("firewall.kura.apply", json!({})).is_err());
    }

    #[test]
    fn delegated_commands_bind_transaction_ids_and_reject_backend_fields() {
        let id = Uuid::new_v4();
        let input = json!({
            "handoverOperationId": id,
            "command": {"action": "confirm", "operationId": id, "token": "a".repeat(32)}
        });
        let request: DelegatedRequest = serde_json::from_value(input.clone()).unwrap();
        assert_eq!(request.command.operation(), Some(id));
        assert!(request.command.validate().is_ok());
        for bad in [
            json!({"action":"apply", "operationId":id, "busAddress":"unix:path=/tmp/bus"}),
            json!({"action":"recover", "operationId":id, "statePath":"/tmp/state"}),
            json!({"action":"CheckpointCreate", "operationId":id}),
        ] {
            let mut request = input.clone();
            request["command"] = bad;
            assert!(serde_json::from_value::<DelegatedRequest>(request).is_err());
        }
        let mut request = input;
        request["command"]["operationId"] = json!(Uuid::nil());
        let request: DelegatedRequest = serde_json::from_value(request).unwrap();
        assert!(request.command.validate().is_err());
    }

    #[test]
    fn review_accepts_one_typed_request_and_one_descriptor() {
        let file = File::open("/dev/null").unwrap();
        let id = Uuid::new_v4();
        let request = frame(&Request::Review {
            handover_operation_id: id,
        })
        .unwrap();
        let (mut sender, receiver) = UnixStream::pair().unwrap();
        core_validation::send_input(&mut sender, &request, &file).unwrap();
        sender.shutdown(Shutdown::Write).unwrap();
        let (
            Request::Review {
                handover_operation_id,
            },
            _,
        ) = read_request(&receiver).unwrap()
        else {
            panic!("expected review request");
        };
        assert_eq!(handover_operation_id, id);

        for invalid in [
            json!({"operation":"review","handoverOperationId":id,"statePath":"/tmp/alternate"}),
            json!({"operation":"CheckpointCreate","handoverOperationId":id}),
        ] {
            let (mut sender, receiver) = UnixStream::pair().unwrap();
            core_validation::send_input(&mut sender, &frame(&invalid).unwrap(), &file).unwrap();
            sender.shutdown(Shutdown::Write).unwrap();
            assert!(read_request(&receiver).is_err());
        }
        let (mut sender, receiver) = UnixStream::pair().unwrap();
        sender.write_all(&request).unwrap();
        sender.shutdown(Shutdown::Write).unwrap();
        assert!(read_request(&receiver).is_err());

        let (mut sender, receiver) = UnixStream::pair().unwrap();
        core_validation::send_input(&mut sender, &request, &file).unwrap();
        core_validation::send_input(&mut sender, b"X", &file).unwrap();
        sender.shutdown(Shutdown::Write).unwrap();
        assert!(read_request(&receiver).is_err());
    }
}

#[cfg(test)]
mod refusal_tests {
    use super::*;

    #[test]
    fn an_authored_refusal_keeps_its_message_and_code() {
        let error = anyhow::anyhow!("CONFLICT: managed CM role differs from the actual adopted backend device");
        let reply = refusal_reply(&error);
        assert_eq!(reply, json!({"error":"CONFLICT","detail":"CONFLICT: managed CM role differs from the actual adopted backend device"}));
        assert_eq!(
            refusal_message("CONFLICT", reply["detail"].as_str()),
            "CONFLICT: native writer broker review (CONFLICT: managed CM role differs from the actual adopted backend device)"
        );
        assert_eq!(crate::network::error_code(&anyhow::anyhow!(refusal_message("CONFLICT", reply["detail"].as_str()))), "CONFLICT");
    }

    #[test]
    fn a_withheld_internal_cause_is_neither_returned_nor_repeated() {
        let error = anyhow::Error::new(std::io::Error::new(std::io::ErrorKind::NotFound, "/var/lib/private/path"));
        let reply = refusal_reply(&error);
        assert_eq!(reply, json!({"error":"INTERNAL"}));
        assert_eq!(refusal_message("INTERNAL", Some("/var/lib/private/path")), "INTERNAL: native writer broker review");
        assert_eq!(refusal_message("TIMEOUT", None), "TIMEOUT: native writer broker review");
        assert_eq!(refusal_message("FORBIDDEN", Some("")), "FORBIDDEN: native writer broker review");
    }
}
