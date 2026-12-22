// SPDX-License-Identifier: EPL-2.0
use super::common::*;

pub const UPSTREAM: &str = "/run/kura-management-enrollment-reader.sock";
pub const SOCKET: &str = "/run/kura-management-agent-enrollment.sock";
pub const SOURCE: &str = "/opt/eclipse/kura/data/management-enrollment";

pub fn operator(name: &str) -> Result<&str> {
    use std::sync::LazyLock;
    static DISALLOWED: LazyLock<regex::Regex> =
        LazyLock::new(|| regex::Regex::new(r"[\p{C}\p{Z}&&[^ ]]").expect("Unicode categories"));
    ensure!(
        (1..=128).contains(&name.len()) && !DISALLOWED.is_match(name),
        "invalid operator"
    );
    Ok(name)
}
pub fn uid(v: &Json, key: &str) -> Result<u32> {
    let n = u32::try_from(v[key].as_u64().context("missing user or group")?)?;
    ensure!(n != 0 && n != u32::MAX, "invalid user or group");
    Ok(n)
}
pub fn relay(raw: &[u8]) -> Result<Json> {
    let g = decode(raw)?;
    keys(
        &g,
        &[
            "schemaVersion",
            "requestId",
            "agentUid",
            "agentGid",
            "readerGid",
            "sourceUid",
            "sourceRoot",
            "upstreamSocket",
            "socket",
            "publisherPairSha256",
            "relayPairSha256",
            "operator",
        ],
    )?;
    ensure!(
        g["schemaVersion"] == 1
            && uid(&g, "agentUid")? != uid(&g, "sourceUid")?
            && uid(&g, "agentGid")? != uid(&g, "readerGid")?
            && g["sourceRoot"] == SOURCE
            && g["upstreamSocket"] == UPSTREAM
            && g["socket"] == SOCKET,
        "unexpected relay grant"
    );
    uuid(field(&g, "requestId")?)?;
    operator(field(&g, "operator")?)?;
    for name in ["publisherPairSha256", "relayPairSha256"] {
        ensure!(digest(field(&g, name)?), "invalid grant fingerprint")
    }
    Ok(g)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn relay_is_bound_to_both_identities_and_fixed_sockets() {
        let g = json!({"schemaVersion":1,"requestId":new_id(),"agentUid":996,"agentGid":989,"readerGid":988,"sourceUid":997,"sourceRoot":SOURCE,
        "upstreamSocket":UPSTREAM,"socket":SOCKET,"publisherPairSha256":"a".repeat(64),"relayPairSha256":"b".repeat(64),"operator":"值班 team"});
        assert_eq!(relay(&line(&g).unwrap()).unwrap(), g);
        for (field, val) in [
            ("schemaVersion", json!(true)),
            ("agentUid", json!(997)),
            ("agentGid", json!(988)),
            ("readerGid", json!(0)),
            ("sourceUid", json!(-1)),
            ("socket", json!("/tmp/test")),
            ("operator", json!("a\nb")),
            ("extra", json!(false)),
            ("publisherPairSha256", json!("A".repeat(64))),
        ] {
            let mut bad = g.clone();
            bad[field] = val;
            assert!(relay(&line(&bad).unwrap()).is_err(), "{field}");
        }
    }
}
