//! Optional companion for the native Agent's explicit CSR pairing. Uses the
//! existing client identity and remote switch. No Kura RPC, SSH or listening port.
use anyhow::{Result, ensure};
use serde::Deserialize;
#[path = "support/paired.rs"]
mod paired;
use paired::{STATE, enabled, identity};
#[cfg(test)]
use std::fs;
use std::{path::Path, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
    sync::mpsc,
    time,
};
use tokio_stream::wrappers::ReceiverStream;

use uuid::Uuid;
use yofc_management_protocol::v1::{LogReply, LogSource, gateway_logs_client::GatewayLogsClient};

#[path = "support/log_reader.rs"]
mod reader;

const JOURNAL: &str = "/run/yofc-agent-journal.sock";
const APPLICATION: &str = "/run/yofc-agent-kura-log.sock";
#[derive(Deserialize, serde::Serialize, Default)]
#[serde(deny_unknown_fields)]
struct Tail {
    lines: Vec<String>,
    truncated: bool,
    #[serde(default)]
    next_cursor: String,
    #[serde(default)]
    expired: bool,
}

async fn tail(source: LogSource, cursor: &str) -> Result<Tail> {
    let (path, code) = match source {
        LogSource::AgentJournal => (JOURNAL, b'A'),
        LogSource::KuraJournal => (JOURNAL, b'K'),
        LogSource::KuraApplication => (APPLICATION, b'L'),
        _ => anyhow::bail!("invalid source"),
    };
    let mut socket = UnixStream::connect(path).await?;
    ensure!(socket.peer_cred()?.uid() == 0, "expected systemd socket");
    ensure!(
        cursor.len() <= 512
            && cursor
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b":;=_-".contains(&b)),
        "invalid log position"
    );
    socket.write_all(&[code]).await?;
    socket.write_all(cursor.as_bytes()).await?;
    socket.shutdown().await?;
    let mut data = Vec::new();
    socket.take(512 * 1024 + 1).read_to_end(&mut data).await?;
    ensure!(data.len() <= 512 * 1024, "invalid response");
    let result: Tail = serde_json::from_slice(&data)?;
    ensure!(
        result.next_cursor.len() <= 512
            && result.lines.len() <= 100
            && result.lines.iter().all(|s| s.len() <= 8192)
            && result.lines.iter().map(String::len).sum::<usize>() <= 128 * 1024,
        "invalid response"
    );
    Ok(result)
}

async fn serve(revision: Uuid) -> Result<()> {
    let (gateway_id, endpoint) = identity()?;
    let mut client = GatewayLogsClient::new(endpoint.connect().await?)
        .max_decoding_message_size(1024)
        .max_encoding_message_size(256 * 1024);
    let (tx, rx) = mpsc::channel(1);
    tx.send(LogReply {
        gateway_id,
        binding_generation: 1,
        ..Default::default()
    })
    .await?;
    let mut requests = client.watch(ReceiverStream::new(rx)).await?.into_inner();
    while let Some(r) = requests.message().await? {
        ensure!(
            Uuid::parse_str(&r.id)?.to_string() == r.id && revision == enabled(Path::new(STATE))?,
            "inactive"
        );
        let source = LogSource::try_from(r.source)?;
        let mut reply = LogReply {
            id: r.id,
            ..Default::default()
        };
        if let Ok(Ok(data)) = time::timeout(Duration::from_secs(5), tail(source, &r.cursor)).await {
            reply.lines = data.lines;
            reply.truncated = data.truncated;
            reply.next_cursor = data.next_cursor;
            reply.cursor_expired = data.expired;
        } else {
            reply.unavailable = true;
        }
        ensure!(revision == enabled(Path::new(STATE))?, "disabled");
        tx.send(reply).await?;
    }
    Ok(())
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    ensure!(
        unsafe { libc::geteuid() } != 0,
        "native Agent user required"
    );
    match std::env::args().skip(1).collect::<Vec<_>>().as_slice() {
        [] => (),
        [mode] if mode == "application" || mode == "journal" => return reader::read(mode),
        _ => anyhow::bail!("unsupported log mode"),
    }
    let _ = rustls::crypto::ring::default_provider().install_default();
    loop {
        if let Ok(revision) = enabled(Path::new(STATE)) {
            // Cancel the stream, including a read in progress, on a switch change.
            let switched = async {
                while enabled(Path::new(STATE)).ok() == Some(revision) {
                    time::sleep(Duration::from_secs(1)).await;
                }
            };
            tokio::select! { _=switched=>(), result=serve(revision)=>if result.is_err(){eprintln!("Agent log reader waiting for a verified control session");} }
        }
        time::sleep(Duration::from_secs(5)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};
    #[test]
    fn switch_is_fail_closed() {
        let dir = std::env::temp_dir().join(Uuid::new_v4().to_string());
        fs::create_dir(&dir).unwrap();
        let decision = dir.join("remote-management.json");
        let rev = Uuid::new_v4();
        let write = |on| {
            fs::write(
                &decision,
                serde_json::json!({"version":1,"revision":rev,"enabled":on,"actor":"local"})
                    .to_string(),
            )
            .unwrap();
            fs::set_permissions(&decision, fs::Permissions::from_mode(0o600)).unwrap();
        };
        assert!(enabled(&dir).is_err());
        write(false);
        assert!(enabled(&dir).is_err());
        write(true);
        assert_eq!(enabled(&dir).unwrap(), rev);
        symlink("missing", dir.join("remote-management-pending.json")).unwrap();
        assert!(enabled(&dir).is_err());
        fs::remove_dir_all(dir).unwrap();
    }
}
