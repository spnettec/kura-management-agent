//! Fixed entry point for checking a native writer's lock and original ownership.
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
    os::{fd::FromRawFd, unix::net::UnixStream},
    path::Path,
    time::{Duration, Instant},
};
use uuid::Uuid;

const SOCKET: &str = "/run/kura-management-nm-writer.sock";
const LEGACY_STATE: &str = "/var/lib/kura-management-agent";
const FRAME_LIMIT: usize = 64 * 1024;
const IO_TIMEOUT: Duration = Duration::from_secs(3);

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

fn ownership_review(request: Request) -> Result<Value> {
    let id = match &request {
        Request::Review {
            handover_operation_id,
        }
        | Request::ConfirmCurrent {
            handover_operation_id,
            ..
        } => *handover_operation_id,
    };
    ensure!(
        !id.is_nil(),
        "INVALID_ARGUMENT: original Kura handover operation required"
    );
    let root = Path::new(LEGACY_STATE);
    match fs::symlink_metadata(root.join("nm-ownership")) {
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(projection("ABSENT")),
        Err(error) => return Err(error.into()),
        Ok(_) => {}
    }
    let _lock = Guard::observe_existing_shared_for(root, Duration::from_millis(150))?;
    let Some((active, original)) = super::handover::Store::new(root).active_owner()? else {
        return Ok(projection("UNVERIFIED"));
    };
    ensure!(
        active.binding.operation() == id,
        "CONFLICT: different original Kura ownership operation"
    );
    let digest = crate::durable::hash(&serde_json::to_vec(&active.binding)?);
    match request {
        Request::Review { .. } => {
            let mut result = projection("ORIGINAL_VERIFIED");
            result["originalBindingSha256"] = json!(digest);
            Ok(result)
        }
        Request::ConfirmCurrent {
            original_binding_sha256,
            owner,
            ..
        } => {
            ensure!(
                digest == original_binding_sha256,
                "CONFLICT: original Kura broker lease changed"
            );
            let firewall = crate::firewall::core_confirmed_witness(root)?;
            owner.require_current_owner(
                &active.binding,
                &original,
                firewall.revision,
                &firewall.source_digest,
            )?;
            Ok(projection("CURRENT_CORE_VERIFIED"))
        }
    }
}

fn projection(ownership: &str) -> Value {
    json!({"schemaVersion":1,"lockVerified":true,"ownership":ownership,"writeEnabled":false})
}

fn worker(mut stream: UnixStream, uid: u32) -> Result<()> {
    stream.set_write_timeout(Some(IO_TIMEOUT))?;
    let reply = (|| -> Result<Value> {
        let (request, lock) = read_request(&stream)?;
        Guard::verify_native_writer_descriptor(&lock, uid)?;
        let owner = ownership_review(request)?;
        Guard::verify_native_writer_descriptor(&lock, uid)?;
        Ok(owner)
    })();
    let response = match reply {
        Ok(value) => json!({"result":value}),
        Err(error) => json!({"error":crate::network::error_code(&error)}),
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

async fn current_owner(local: &crate::local::Local) -> Result<super::roles::Owner> {
    local.network_owner().await.map_err(|code| match code {
        "KURA_UNAVAILABLE" | "UNSUPPORTED" => {
            anyhow::anyhow!("UNSUPPORTED: current registered Kura owner unavailable")
        }
        _ => anyhow::anyhow!("{code}: current registered Kura ownership unavailable"),
    })
}

async fn exchange(request: Request) -> Result<Value> {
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
        let guard = Guard::acquire(Path::new(runtime_identity::STATE), Subsystem::Nm)?;
        stream.set_read_timeout(Some(IO_TIMEOUT))?;
        stream.set_write_timeout(Some(IO_TIMEOUT))?;
        let request = frame(&request)?;
        core_validation::send_input(&mut stream, &request, guard.native_writer_descriptor()?)?;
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
            anyhow::bail!("{code}: native writer broker review");
        }
        reply
            .get("result")
            .cloned()
            .context("UNAVAILABLE: missing native writer review")
    })
    .await?
}

#[cfg(test)]
mod tests {
    use super::*;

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
