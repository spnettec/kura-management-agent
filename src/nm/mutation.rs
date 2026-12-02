use super::{BusBinding, BusCall, NAME, ROOT, object_path};
use anyhow::{Result, ensure};
use serde_json::{Value, json};
use std::collections::BTreeSet;

pub(super) const CONNECTION: &str = "org.freedesktop.NetworkManager.Settings.Connection";
pub(super) const DEVICE: &str = "org.freedesktop.NetworkManager.Device";

pub(super) const CONFIRM_SECONDS: std::ops::RangeInclusive<u64> = 30..=300;
const UPDATE_TO_DISK: u32 = 0x01;
const UPDATE_NO_REAPPLY: u32 = 0x40;

// Only the coordinator's verified action intents may produce these calls.
// Destination and handshake authentication come from the original journal.
pub(super) enum Mutation<'a> {
    CreateCheckpoint {
        devices: &'a [Value],
        timeout_seconds: u64,
    },
    UpdateProfile {
        path: &'a str,
        settings: &'a Value,
        version: u64,
    },
    ReapplyDevice {
        path: &'a str,
        settings: &'a Value,
        applied_version: u64,
    },
    RollbackCheckpoint(&'a str),
    DestroyCheckpoint(&'a str),
}

impl Mutation<'_> {
    pub(super) fn into_call(self, binding: &BusBinding) -> Result<BusCall> {
        let (path, interface, method, arguments) = match self {
            Self::CreateCheckpoint {
                devices,
                timeout_seconds,
            } => {
                ensure!(
                    !devices.is_empty() && devices.len() <= 16,
                    "CONFLICT: NM checkpoint requires bounded device scope"
                );
                ensure!(
                    CONFIRM_SECONDS.contains(&timeout_seconds),
                    "CONFLICT: NM checkpoint timeout"
                );
                let mut scope = BTreeSet::new();
                for device in devices {
                    ensure!(
                        scope.insert(object_path(device, "Devices")?),
                        "CONFLICT: duplicate NM checkpoint device"
                    );
                }
                (
                    ROOT.to_owned(),
                    NAME,
                    "CheckpointCreate",
                    vec![
                        json!({"type":"ao","data":devices}),
                        json!({"type":"u","data":timeout_seconds}),
                        json!({"type":"u","data":0}),
                    ],
                )
            }
            Self::UpdateProfile {
                path,
                settings,
                version,
            } => {
                ensure!(version > 0, "CONFLICT: NM stored profile CAS token");
                // TO_DISK and NO_REAPPLY keep persistence and device application
                // distinct. The latter has its own applied-version check.
                (
                    object_path(&json!(path), "Settings")?,
                    CONNECTION,
                    "Update2",
                    vec![
                        json!({"type":"a{sa{sv}}","data":settings}),
                        json!({"type":"u","data":UPDATE_TO_DISK | UPDATE_NO_REAPPLY}),
                        json!({"type":"a{sv}","data":{"version-id":{"type":"t","data":version}}}),
                    ],
                )
            }
            Self::ReapplyDevice {
                path,
                settings,
                applied_version,
            } => {
                ensure!(
                    applied_version > 0,
                    "CONFLICT: NM applied profile CAS token"
                );
                (
                    object_path(&json!(path), "Devices")?,
                    DEVICE,
                    "Reapply",
                    vec![
                        json!({"type":"a{sa{sv}}","data":settings}),
                        json!({"type":"t","data":applied_version}),
                        json!({"type":"u","data":0}),
                    ],
                )
            }
            Self::RollbackCheckpoint(path) | Self::DestroyCheckpoint(path) => {
                let path = object_path(&json!(path), "Checkpoint")?;
                let method = match self {
                    Self::RollbackCheckpoint(_) => "CheckpointRollback",
                    _ => "CheckpointDestroy",
                };
                (
                    ROOT.to_owned(),
                    NAME,
                    method,
                    vec![json!({"type":"o","data":path})],
                )
            }
        };
        Ok(BusCall {
            destination: binding.identity.service_owner.clone(),
            path,
            interface: interface.into(),
            method: method.into(),
            arguments,
            expected_server_guid: Some(binding.server_guid.clone()),
        })
    }
}

#[cfg(all(test, target_os = "linux"))]
mod live_tests;
