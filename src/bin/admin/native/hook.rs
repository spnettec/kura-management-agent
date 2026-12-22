// SPDX-License-Identifier: EPL-2.0
//! dpkg runs preinst before unpacking and postrm after removing the payload.
//! Each hook is the same Rust program with a bounded, non-executable trailer.
//! Historical scripts are data only. Do not execute, evaluate or import them.
use super::*;
const MAGIC: &[u8] = b"YOFC-DEB-HOOK-v1\n";
pub const LEGACY_VERSION: &str = "legacy-root-v1";
pub fn hook_name(path: &Path) -> Option<&str> {
    let name = path.file_name()?.to_str()?;
    let name = name.strip_prefix("kura-management-agent.").unwrap_or(name);
    transition::CONTROLS.contains(&name).then_some(name)
}
pub fn parse(bytes: &[u8], name: &str) -> Result<Json> {
    let body = bytes.strip_suffix(MAGIC).context("missing dpkg metadata")?;
    let (data, len) = body
        .split_at_checked(body.len().checked_sub(4).context("short hook")?)
        .context("invalid hook")?;
    let len = u32::from_be_bytes(len.try_into()?) as usize;
    ensure!(
        (1..=4096).contains(&len)
            && data.len() > len
            && bytes.starts_with(b"\x7fELF")
            && transition::CONTROLS.contains(&name),
        "not an Agent dpkg hook"
    );
    let (image, raw) = data.split_at(data.len() - len);
    let v = decode(raw)?;
    keys(
        &v,
        &[
            "schemaVersion",
            "script",
            "profile",
            "version",
            "adminSha256",
            "coreLoaderSha256",
            "pair",
        ],
    )?;
    ensure!(
        v["schemaVersion"] == 1
            && v["script"] == name
            && v["adminSha256"] == sha(image)
            && transition::valid_version(field(&v, "version")?)
            && encode(&v)? == raw,
        "changed Agent maintainer metadata"
    );
    assert_digest(&v, "coreLoaderSha256")?;
    let pair = &v["pair"];
    if v["profile"] == VERSION {
        ensure!(
            transition::pins(pair)? == *pair,
            "different native maintainer pair"
        );
    } else {
        keys(pair, &["version", "binarySha256", "bridgeSha256"])?;
        ensure!(
            v["profile"] == LEGACY_VERSION && pair["version"] == v["version"],
            "unknown maintainer profile"
        );
        assert_digest(pair, "binarySha256")?;
        assert_digest(pair, "bridgeSha256")?;
    }
    Ok(v)
}
pub fn running() -> Result<Option<Json>> {
    let path = std::env::current_exe()?;
    let Some(name) = hook_name(&path) else {
        return Ok(None);
    };
    host::package_root()?;
    ensure!(
        std::env::var("DPKG_MAINTSCRIPT_NAME").is_ok_and(|s| s == name)
            && std::env::var("DPKG_MAINTSCRIPT_PACKAGE").is_ok_and(|s| s == AGENT),
        "expected original Agent dpkg invocation"
    );
    let raw = read(&path, archive::MAX_HOOK)?;
    Ok(Some(parse(&raw, name)?))
}
pub fn verify(
    bytes: &[u8],
    name: &str,
    pair: &Json,
    loader: &str,
    admin: &str,
    version: &str,
) -> Result<()> {
    let v = parse(bytes, name)?;
    ensure!(
        v["profile"] == VERSION
            && v["pair"] == *pair
            && v["coreLoaderSha256"] == loader
            && v["adminSha256"] == admin
            && v["version"] == version,
        "hook does not belong to this package"
    );
    Ok(())
}
pub fn installed(name: &str) -> Result<Vec<u8>> {
    ensure!(transition::CONTROLS.contains(&name), "unknown maintainer");
    host::asset(
        format!("/var/lib/dpkg/info/{AGENT}.{name}"),
        0o755,
        archive::MAX_HOOK,
    )
}
fn embedded(source: &[u8]) -> Result<&str> {
    let text = std::str::from_utf8(source)?;
    let index = text
        .rfind("\nif __name__ == '__main__':\n")
        .context("missing original main guard")?;
    Ok(&text[..index + 1])
}
fn dictionary(s: &str) -> Result<Json> {
    ensure!(
        s.starts_with('{')
            && s.ends_with('}')
            && s.bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"{':. -_+~,}".contains(&c)),
        "unsupported legacy metadata"
    );
    let v = decode(s.replace('\'', "\"").as_bytes())?;
    ensure!(
        object(&v)?.values().all(Json::is_string),
        "invalid historical maintainer metadata"
    );
    Ok(v)
}
fn historical(bytes: &[u8], name: &str, pair: &Json, loader: &str, legacy: &Json) -> Result<()> {
    let manifest = host::metadata(host::SOURCE)?;
    let files = profile::source_records(&manifest)?;
    let mut body = String::new();
    for path in [profile::OLD_SETUP, profile::OLD_RUNTIME] {
        let data = host::asset(path, 0o644, 2 * MAX_RECORD)?;
        let base = path.rsplit('/').next().context("missing source path")?;
        ensure!(
            files.get(&format!("packaging/{base}")) == Some(&sha(&data)),
            "previous source changed"
        );
        body.push_str(embedded(&data)?);
        body.push('\n');
    }
    let text = std::str::from_utf8(bytes)?
        .strip_prefix("#!/usr/bin/python3 -I\n")
        .context("unknown historical maintainer")?;
    let (prefix, tail) = text
        .split_once(&body)
        .context("different historical maintainer source")?;
    ensure!(
        !tail.contains(&body) && files.get("packaging/native_lifecycle.py") == Some(&sha(tail)),
        "changed historical lifecycle"
    );
    let mut seen = BTreeSet::new();
    for line in prefix.lines() {
        let (key, value) = line
            .split_once(" = ")
            .context("invalid historical maintainer prefix")?;
        ensure!(seen.insert(key), "duplicate historical field");
        let valid = match key {
            "SCRIPT_NAME" => value == format!("'{name}'"),
            "PACKAGE_CORE_LOADER_SHA256" => value == format!("'{loader}'"),
            "PACKAGE_NATIVE_PAIR" => dictionary(value)? == *pair,
            "PACKAGE_LEGACY_NM_PAIR" => dictionary(value)? == *legacy,
            _ => false,
        };
        ensure!(valid, "unexpected historical installer field");
    }
    ensure!(
        seen.contains("SCRIPT_NAME")
            && seen.contains("PACKAGE_CORE_LOADER_SHA256")
            && (!seen.contains("PACKAGE_LEGACY_NM_PAIR") || seen.contains("PACKAGE_NATIVE_PAIR")),
        "missing historical maintainer binding"
    );
    Ok(())
}
pub fn previous(desc: &Json, bridge: &Json) -> Result<Vec<u8>> {
    let bytes = installed("prerm")?;
    let pair = transition::pins(desc)?;
    let version = archive::installed(AGENT)?;
    let loader = field(bridge, "coreLoaderSha256")?;
    let meta = profile::profile_pair()?;
    if let Some(admin) = meta["files"].get(TOOL) {
        verify(
            &bytes,
            "prerm",
            &pair,
            loader,
            admin.as_str().context("missing admin digest")?,
            &version,
        )?;
    } else {
        let legacy = json!({"version":version,"binarySha256":desc["binarySha256"],"bridgeSha256":bridge["jarSha256"]});
        historical(&bytes, "prerm", &pair, loader, &legacy)?;
    }
    Ok(bytes)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn historical_data_is_only_a_literal_map() {
        assert_eq!(
            dictionary("{'version': '2.0~rc-1', 'x': 'abc'}").unwrap()["version"],
            "2.0~rc-1"
        );
        assert!(dictionary("{'x': 'a', 'x': 'b'}").is_err());
        assert!(dictionary("{'x': str(1)}").is_err());
    }
    #[test]
    fn hook_scope_detects_wrong_program_role_and_truncation() -> Result<()> {
        let mut bytes = b"\x7fELFtest".to_vec();
        let pair = json!({"binarySha256":sha(b"agent"),"unitSha256":sha(b"unit"),"sourceManifestSha256":sha(b"manifest")});
        let raw = encode(
            &json!({"schemaVersion":1,"script":"prerm","profile":VERSION,"version":"1.0","coreLoaderSha256":sha(b"loader"),"adminSha256":sha(&bytes),"pair":pair}),
        )?;
        bytes.extend_from_slice(&raw);
        bytes.extend_from_slice(&(raw.len() as u32).to_be_bytes());
        bytes.extend_from_slice(MAGIC);
        assert!(parse(&bytes, "prerm").is_ok());
        assert!(parse(&bytes, "postrm").is_err());
        bytes[5] ^= 1;
        assert!(parse(&bytes, "prerm").is_err());
        assert!(parse(&bytes[..bytes.len() - 1], "prerm").is_err());
        Ok(())
    }
}
