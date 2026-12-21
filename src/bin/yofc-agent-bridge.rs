//! Read-only observation under the Agent uid. This process never grants a peer.
#[path = "support/paired.rs"]
mod paired;
use anyhow::{Result, ensure};
use paired::{STATE, enabled, identity};
use std::{path::Path, time::Duration};
use tokio::time;
use uuid::Uuid;
use yofc_management_protocol::v1::{BridgeObservation, bridge_monitor_client::BridgeMonitorClient};

fn observe(unit: &Path, proof: &Path) -> Result<(bool, bool)> {
    let installed = unit.try_exists()?;
    Ok((installed, installed && proof.try_exists()?))
}

async fn report(revision: Uuid) -> Result<()> {
    let (gateway_id, endpoint) = identity()?;
    let mut client =
        BridgeMonitorClient::new(endpoint.timeout(Duration::from_secs(5)).connect().await?)
            .max_decoding_message_size(1024)
            .max_encoding_message_size(1024);
    loop {
        let (installed, authorized) = observe(
            Path::new("/usr/lib/systemd/system/kura.service"),
            Path::new("/etc/kura-management-runtime/kura-peer.json"),
        )?;
        ensure!(enabled(Path::new(STATE))? == revision, "inactive");
        client
            .report(BridgeObservation {
                gateway_id: gateway_id.clone(),
                binding_generation: 1,
                installed,
                authorized,
            })
            .await?;
        time::sleep(Duration::from_secs(6)).await;
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    ensure!(unsafe { libc::geteuid() } != 0, "native Agent uid required");
    let _ = rustls::crypto::ring::default_provider().install_default();
    loop {
        if let Ok(revision) = enabled(Path::new(STATE)) {
            let switched = async {
                while enabled(Path::new(STATE)).ok() == Some(revision) {
                    time::sleep(Duration::from_secs(1)).await;
                }
            };
            tokio::select! { _=switched=>(), _=report(revision)=>() }
        }
        time::sleep(Duration::from_secs(5)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reports_absent_without_unit_even_if_grant_is_retained() {
        let missing = std::env::temp_dir().join(Uuid::new_v4().to_string());
        let present = std::env::current_exe().unwrap();
        assert_eq!(observe(&missing, &present).unwrap(), (false, false));
        assert_eq!(observe(&present, &missing).unwrap(), (true, false));
        assert_eq!(observe(&present, &present).unwrap(), (true, true));
    }
}
