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
const FRAME_LIMIT: usize = 1024;
const IO_TIMEOUT: Duration = Duration::from_secs(3);

#[derive(Serialize, Deserialize)]
#[serde(tag = "operation", rename_all = "camelCase", deny_unknown_fields)]
enum Request {
    Review {
        #[serde(rename = "handoverOperationId")]
        handover_operation_id: Uuid,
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

fn original_owner(id: Uuid) -> Result<&'static str> {
    ensure!(
        !id.is_nil(),
        "INVALID_ARGUMENT: original Kura handover operation required"
    );
    let root = Path::new(LEGACY_STATE);
    match fs::symlink_metadata(root.join("nm-ownership")) {
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok("ABSENT"),
        Err(error) => return Err(error.into()),
        Ok(_) => {}
    }
    let _lock = Guard::observe_existing_shared_for(root, Duration::from_millis(150))?;
    let Some((active, _)) = super::handover::Store::new(root).active_owner()? else {
        return Ok("UNVERIFIED");
    };
    ensure!(
        active.binding.operation() == id,
        "CONFLICT: different original Kura ownership operation"
    );
    Ok("ORIGINAL_VERIFIED")
}

fn worker(mut stream: UnixStream, uid: u32) -> Result<()> {
    stream.set_write_timeout(Some(IO_TIMEOUT))?;
    let reply = (|| -> Result<Value> {
        let (request, lock) = read_request(&stream)?;
        Guard::verify_native_writer_descriptor(&lock, uid)?;
        let Request::Review {
            handover_operation_id,
        } = request;
        let owner = original_owner(handover_operation_id)?;
        Guard::verify_native_writer_descriptor(&lock, uid)?;
        Ok(json!({"schemaVersion":1,"lockVerified":true,"ownership":owner,"writeEnabled":false}))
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

pub(crate) async fn review(id: Uuid) -> Result<Value> {
    ensure!(
        !id.is_nil(),
        "INVALID_ARGUMENT: original Kura handover operation required"
    );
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
        let request = frame(&Request::Review {
            handover_operation_id: id,
        })?;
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
        ) = read_request(&receiver).unwrap();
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
