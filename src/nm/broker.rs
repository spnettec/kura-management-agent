//! Fixed, local NetworkManager observation for the native Agent profile.
use super::Nm;
use crate::runtime_identity;
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::Value;
use std::{
    fs, io::ErrorKind, os::fd::FromRawFd, os::unix::fs::MetadataExt, path::Path, time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
    time::timeout,
};

const SOCKET: &str = "/run/kura-management-nm-observer.sock";
const CONFIG_DIR: &str = "/etc/kura-management-nm-observer";
const CONFIG: &str = "/etc/kura-management-nm-observer/config.json";
const REQUEST_LIMIT: usize = 64 * 1024;
const REPLY_LIMIT: usize = 1024 * 1024;

#[derive(Serialize, Deserialize)]
#[serde(tag = "operation", rename_all = "camelCase", deny_unknown_fields)]
pub(crate) enum Request {
    Inspect {},
    Preview { proposal: Value },
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "camelCase", deny_unknown_fields)]
enum Reply {
    Ok { result: Value },
    Refused { code: Failure },
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
enum Failure {
    InvalidArgument,
    Forbidden,
    Conflict,
    Unsupported,
    Timeout,
    Unavailable,
    Internal,
}

impl Failure {
    fn from_error(error: &anyhow::Error) -> Self {
        match crate::network::error_code(error) {
            "INVALID_ARGUMENT" => Self::InvalidArgument,
            "FORBIDDEN" => Self::Forbidden,
            "CONFLICT" => Self::Conflict,
            "UNSUPPORTED" => Self::Unsupported,
            "TIMEOUT" => Self::Timeout,
            "UNAVAILABLE" => Self::Unavailable,
            _ => Self::Internal,
        }
    }

    fn code(self) -> &'static str {
        match self {
            Self::InvalidArgument => "INVALID_ARGUMENT",
            Self::Forbidden => "FORBIDDEN",
            Self::Conflict => "CONFLICT",
            Self::Unsupported => "UNSUPPORTED",
            Self::Timeout => "TIMEOUT",
            Self::Unavailable => "UNAVAILABLE",
            Self::Internal => "INTERNAL",
        }
    }
}

async fn read<T: DeserializeOwned>(stream: &mut UnixStream, limit: usize) -> Result<T> {
    let size = stream.read_u32().await? as usize;
    ensure!(
        size > 0 && size <= limit,
        "INVALID_ARGUMENT: NM broker frame size"
    );
    let mut bytes = vec![0; size];
    stream.read_exact(&mut bytes).await?;
    serde_json::from_slice(&bytes).context("INVALID_ARGUMENT: typed NM observation request")
}

async fn write(stream: &mut UnixStream, value: &impl Serialize, limit: usize) -> Result<()> {
    let bytes = serde_json::to_vec(value)?;
    ensure!(
        bytes.len() <= limit,
        "INVALID_ARGUMENT: NM broker frame size"
    );
    stream.write_u32(bytes.len() as u32).await?;
    stream.write_all(&bytes).await?;
    Ok(())
}

pub(super) fn service_client(pid: i32, uid: u32) -> Result<()> {
    let account = std::ffi::CString::new(runtime_identity::USER)?;
    let passwd = unsafe { libc::getpwnam(account.as_ptr()) };
    ensure!(
        pid > 1 && uid != 0 && !passwd.is_null() && unsafe { (*passwd).pw_uid } == uid,
        "FORBIDDEN: native NM observer accepts only the Agent UID"
    );
    let process = Path::new("/proc").join(pid.to_string());
    let cgroup = fs::read_to_string(process.join("cgroup"))?;
    ensure!(
        cgroup
            .lines()
            .any(|line| line == "0::/system.slice/kura-management-agent-v2.service"),
        "FORBIDDEN: native NM observer requires the installed Agent service"
    );
    Ok(())
}

pub(super) fn open_reviewed_scope() -> Result<Nm> {
    for parent in ["/", "/etc", CONFIG_DIR] {
        let info = fs::symlink_metadata(parent).map_err(|error| match error.kind() {
            ErrorKind::NotFound => {
                anyhow::anyhow!("UNSUPPORTED: native NM observer has no reviewed scope")
            }
            _ => error.into(),
        })?;
        ensure!(
            info.is_dir() && info.uid() == 0 && info.mode() & 0o022 == 0,
            "FORBIDDEN: native NM observer requires a Root-controlled configuration directory"
        );
    }
    Nm::open_profile(Path::new(CONFIG), None, true).map_err(|error| {
        if error
            .downcast_ref::<std::io::Error>()
            .is_some_and(|io| io.kind() == ErrorKind::NotFound)
        {
            anyhow::anyhow!("UNSUPPORTED: native NM observer has no reviewed scope")
        } else {
            error
        }
    })
}

async fn dispatch(request: Request) -> Result<Value> {
    let nm = open_reviewed_scope()?;
    match request {
        Request::Inspect {} => nm.inspect().await,
        Request::Preview { proposal } => nm.preview(proposal).await,
    }
}

pub(crate) async fn serve() -> Result<()> {
    ensure!(
        unsafe { libc::geteuid() } == 0,
        "FORBIDDEN: fixed Root NM observation service"
    );
    let fd = unsafe { libc::fcntl(libc::STDIN_FILENO, libc::F_DUPFD_CLOEXEC, 3) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let stream = unsafe { std::os::unix::net::UnixStream::from_raw_fd(fd) };
    stream.set_nonblocking(true)?;
    let mut stream = UnixStream::from_std(stream)?;
    let peer = stream.peer_cred()?;
    // Refuse before reading a request or touching the NetworkManager bus.
    service_client(
        peer.pid().context("FORBIDDEN: missing Agent peer PID")?,
        peer.uid(),
    )?;
    let result = timeout(Duration::from_secs(2), read(&mut stream, REQUEST_LIMIT)).await;
    let reply = match result {
        Ok(Ok(request)) => match dispatch(request).await {
            Ok(result) => Reply::Ok { result },
            Err(error) => Reply::Refused {
                code: Failure::from_error(&error),
            },
        },
        Ok(Err(_)) => Reply::Refused {
            code: Failure::InvalidArgument,
        },
        Err(_) => Reply::Refused {
            code: Failure::Timeout,
        },
    };
    timeout(
        Duration::from_secs(2),
        write(&mut stream, &reply, REPLY_LIMIT),
    )
    .await??;
    Ok(())
}

pub(crate) async fn observe(request: Request) -> std::result::Result<Value, &'static str> {
    timeout(Duration::from_secs(10), async {
        let mut socket = UnixStream::connect(SOCKET)
            .await
            .map_err(|error| match error.kind() {
                ErrorKind::NotFound | ErrorKind::ConnectionRefused => "UNSUPPORTED",
                _ => "UNAVAILABLE",
            })?;
        let peer = socket.peer_cred().map_err(|_| "UNAVAILABLE")?;
        if peer.uid() != 0 || peer.pid() != Some(1) {
            return Err("FORBIDDEN");
        }
        write(&mut socket, &request, REQUEST_LIMIT)
            .await
            .map_err(|_| "INVALID_ARGUMENT")?;
        match read(&mut socket, REPLY_LIMIT)
            .await
            .map_err(|_| "UNAVAILABLE")?
        {
            Reply::Ok { result } => Ok(result),
            Reply::Refused { code } => Err(code.code()),
        }
    })
    .await
    .map_err(|_| "TIMEOUT")?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn native_nm_observer_has_no_write_or_arbitrary_bus_request() {
        assert!(serde_json::from_str::<Request>(r#"{"operation":"inspect"}"#).is_ok());
        assert!(
            serde_json::from_str::<Request>(r#"{"operation":"inspect","path":"/tmp/socket"}"#)
                .is_err()
        );
        for operation in ["call", "CheckpointCreate", "apply", "prepare", "ownership"] {
            let input = serde_json::json!({"operation": operation, "proposal": {}});
            assert!(serde_json::from_value::<Request>(input).is_err());
        }
        let (mut writer, mut reader) = UnixStream::pair().unwrap();
        writer.write_u32(REQUEST_LIMIT as u32 + 1).await.unwrap();
        assert!(read::<Request>(&mut reader, REQUEST_LIMIT).await.is_err());
    }
}
