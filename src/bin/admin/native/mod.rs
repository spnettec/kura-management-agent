// SPDX-License-Identifier: EPL-2.0
//! Native non-root profile. Every operation authenticates the original
//! namespace before opening an operation record. No adoption of legacy files.
use super::{common::*, grant, host, tls};
use std::collections::{BTreeMap, BTreeSet};
use std::os::fd::AsRawFd;
mod ledger;
use ledger::*;
mod state;

const IDENTITY: &str = "/etc/kura-management-runtime/agent.json";
const CONTINUITY: &str = "/etc/kura-management-runtime/continuity.json";
const ENV: &str = "/etc/kura-management-agent-runtime/agent.env";
const WRITE: &str = "/etc/kura-management-runtime/configuration-write.json";
const RELAY: &str = "/etc/kura-management-agent-runtime/enrollment-relay-grant.json";
const INIT_PENDING: &str = "/var/lib/kura-management-agent-admin/.initialization-pending";
const JAVA: &str = "/usr/share/kura-management-agent/java-bridge.json";
const READER: &str = "/usr/share/kura-management-agent/enrollment-reader.json";
const VERSION: &str = "native-nonroot-v1";
const VENDOR_UNIT: &str = "/usr/lib/systemd/system/kura-management-agent-v2.service";
const PROFILES: [&str; 4] = [ADMIN, ETC, PUBLIC, STATE];
const MAX_RECORD: usize = 1024 * 1024;
const MASK: &str = "/run/systemd/system/kura-management-agent-v2.service";
const PERMANENT_MASK: &str = "/etc/systemd/system/kura-management-agent-v2.service";
const DB: &str = "/var/lib/kura-management-agent-runtime/results.sqlite";
const PLAN_KEY: &str = "/var/lib/kura-management-agent-runtime/results.sqlite.plan-key";
const MARKER: &str = "/var/lib/kura-management-agent-runtime/.native-profile-v1";
const PRERM: &str = "/var/lib/dpkg/info/kura-management-agent.prerm";
const POSTRM: &str = "/var/lib/dpkg/info/kura-management-agent.postrm";
mod approval;
mod archive;
mod assets;
pub mod bridge;
mod business;
mod candidate;
pub mod cli;
mod companion;
mod core;
mod enrollment;
mod history;
pub mod hook;
mod legacy;
pub mod lifecycle;
mod loader;
mod peer;
mod profile;
mod publication;
mod removal;
mod retained;
mod review;
mod snapshot;
mod source;
mod successor;
mod transition;
mod transport;
pub use legacy::cli as legacy_cli;
#[cfg(test)]
mod release_tests;
