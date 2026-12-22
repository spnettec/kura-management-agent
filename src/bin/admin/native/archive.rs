// SPDX-License-Identifier: EPL-2.0
//! Stream dpkg-deb through the Rust tar reader. The package is never extracted
//! by this inspector. Keep only the specific bytes a caller needs to compare.
use super::*;
use sha2::{Digest, Sha256};
use std::io;

pub const MAX_HOOK: usize = 48 * MAX_RECORD;
pub const MAX_DEB: u64 = 64 * 1024 * 1024;
pub const MAX_COMPANION: u64 = 320 * 1024 * 1024;
const MAX_TAR: u64 = 512 * 1024 * 1024;

pub struct Entry {
    pub mode: u32,
    pub sha: String,
    pub data: Vec<u8>,
}
pub type Entries = BTreeMap<String, Entry>;
pub fn verify(path: &Path, expected: &str, limit: u64) -> Result<()> {
    ensure!(
        digest(expected)
            && path.is_absolute()
            && path.components().all(|c| matches!(
                c,
                std::path::Component::Normal(_) | std::path::Component::RootDir
            )),
        "invalid Debian package path or hash"
    );
    host::parents(path)?;
    let f = state::open(path)?;
    let m = f.metadata()?;
    ensure!(
        m.uid() == 0
            && m.gid() == 0
            && m.nlink() == 1
            && m.is_file()
            && m.mode() & 0o7777 == 0o600
            && m.len() <= limit
            && state::file_hash(&f, m.len())? == expected,
        "package checksum, mode or owner differs"
    );
    state::stable(path, &f, &m)
}
pub fn installed(package: &str) -> Result<String> {
    let row = host::dpkg(package, "${Version} ${db:Status-Status} ${db:Status-Eflag}")?
        .context("configured package required")?;
    let parts = row.split_whitespace().collect::<Vec<_>>();
    ensure!(
        parts.len() == 3
            && parts[1..] == ["installed", "ok"]
            && transition::valid_version(parts[0]),
        "configured package required: {package}"
    );
    Ok(parts[0].to_owned())
}
pub fn newer(version: &str, previous: &str) -> Result<()> {
    ensure!(
        transition::valid_version(version) && transition::valid_version(previous),
        "invalid package version"
    );
    output(cmd("/usr/bin/dpkg").args(["--compare-versions", version, "gt", previous]))?;
    Ok(())
}
pub fn architecture() -> Result<String> {
    Ok(
        String::from_utf8(output(cmd("/usr/bin/dpkg").arg("--print-architecture"))?)?
            .trim()
            .to_owned(),
    )
}
pub enum Policy<'a> {
    Exact(&'a BTreeMap<String, usize>),
    Selected(&'a [regex::Regex]),
}
fn safe_name(path: &Path) -> Result<String> {
    let s = path.to_str().context("unexpected package path encoding")?;
    ensure!(
        !s.starts_with('/') && !s.split('/').any(|p| p == ".."),
        "absolute or traversing package path"
    );
    let path = s
        .split('/')
        .filter(|p| !p.is_empty() && *p != ".")
        .collect::<Vec<_>>()
        .join("/");
    Ok(format!("/{path}"))
}
fn parse(reader: impl Read, policy: Policy<'_>) -> Result<Entries> {
    let mut archive = tar::Archive::new(reader.take(MAX_TAR + 8 * 1024 * 1024));
    let mut found = BTreeMap::new();
    let mut directories = BTreeSet::new();
    let mut total = 0;
    let mut count = 0;
    for entry in archive.entries()? {
        count += 1;
        ensure!(count <= 65536, "excessive package entries");
        let mut member = entry?;
        total += member.size();
        ensure!(total <= MAX_TAR, "oversized Debian package");
        let name = safe_name(&member.path()?)?;
        let header = member.header();
        let mode = header.mode()?;
        let limit = match &policy {
            Policy::Exact(allowed) => {
                ensure!(
                    header.uid()? == 0 && header.gid()? == 0 && mode & 0o7022 == 0,
                    "unsafe package owner or mode"
                );
                if header.entry_type().is_dir() {
                    ensure!(
                        directories.insert(name.clone())
                            && (name == "/"
                                || allowed.keys().any(|p| p.starts_with(&format!("{name}/")))),
                        "unexpected or duplicate package directory {name}"
                    );
                    continue;
                }
                *allowed
                    .get(&name)
                    .with_context(|| format!("unexpected package member {name}"))?
            }
            Policy::Selected(patterns) => {
                if !patterns.iter().any(|p| p.is_match(&name)) {
                    continue;
                }
                ensure!(member.size() > 0, "empty companion package member");
                2 * MAX_RECORD
            }
        };
        ensure!(
            header.entry_type().is_file()
                && header.uid()? == 0
                && header.gid()? == 0
                && mode & 0o7022 == 0
                && (limit == 0 || member.size() <= limit as u64)
                && !found.contains_key(&name),
            "unsafe or duplicate package member {name}"
        );
        let mut data = vec![];
        let mut hash = Sha256::new();
        let mut buffer = [0; 65536];
        let mut len = 0u64;
        loop {
            let n = member.read(&mut buffer)?;
            if n == 0 {
                break;
            }
            len += n as u64;
            hash.update(&buffer[..n]);
            if limit > 0 {
                data.extend_from_slice(&buffer[..n]);
            }
        }
        ensure!(len == member.size(), "incomplete package member");
        found.insert(
            name,
            Entry {
                mode: mode & 0o7777,
                sha: hex::encode(hash.finalize()),
                data,
            },
        );
    }
    let mut padding = Vec::new();
    let reader = archive.into_inner();
    ensure!(reader.limit() > 65536, "oversized package stream");
    reader.take(65537).read_to_end(&mut padding)?;
    ensure!(
        padding.len() <= 65536 && padding.iter().all(|b| *b == 0),
        "unexpected bytes after package end marker"
    );
    if let Policy::Selected(patterns) = policy {
        for p in patterns {
            ensure!(
                found.keys().filter(|n| p.is_match(n)).count() == 1,
                "ambiguous or missing companion entry"
            );
        }
    }
    Ok(found)
}
pub fn entries(path: &Path, controls: bool, policy: Policy<'_>) -> Result<Entries> {
    let mut child = cmd("/usr/bin/timeout")
        .args([
            "--kill-after=3",
            "45",
            "/usr/bin/dpkg-deb",
            if controls {
                "--ctrl-tarfile"
            } else {
                "--fsys-tarfile"
            },
        ])
        .arg(path)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let reader = child.stdout.take().context("missing package stream")?;
    let result = parse(io::BufReader::new(reader), policy);
    let status = child.wait()?;
    let rows = result?;
    ensure!(status.success(), "dpkg-deb inspection failed");
    Ok(rows)
}
pub fn control(raw: &[u8]) -> Result<BTreeMap<String, String>> {
    let mut fields = BTreeMap::new();
    for line in std::str::from_utf8(raw)?
        .lines()
        .filter(|s| !s.is_empty() && !s.starts_with(char::is_whitespace))
    {
        let (key, value) = line
            .split_once(": ")
            .context("invalid package control field")?;
        ensure!(
            fields
                .insert(key.to_ascii_lowercase(), value.to_owned())
                .is_none(),
            "duplicate package control field"
        );
    }
    Ok(fields)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn tar_bytes(paths: &[&str], mode: u32) -> Vec<u8> {
        let mut builder = tar::Builder::new(Vec::new());
        for path in paths {
            let mut h = tar::Header::new_gnu();
            h.set_size(4);
            h.set_mode(mode);
            h.set_uid(0);
            h.set_gid(0);
            h.set_cksum();
            builder.append_data(&mut h, path, &b"data"[..]).unwrap();
        }
        builder.into_inner().unwrap()
    }
    #[test]
    fn exact_inventory_rejects_code_injection_and_duplicates() {
        let allowed = BTreeMap::from([("/control".to_string(), 4)]);
        for t in [
            tar_bytes(&["control", "control"], 0o644),
            tar_bytes(&["control", "hook"], 0o644),
            tar_bytes(&["control"], 0o666),
        ] {
            assert!(parse(&t[..], Policy::Exact(&allowed)).is_err());
        }
        let mut t = tar_bytes(&["control"], 0o644);
        let files = parse(&t[..], Policy::Exact(&allowed)).unwrap();
        assert_eq!(files["/control"].sha, sha(b"data"));
        t.push(1);
        assert!(parse(&t[..], Policy::Exact(&allowed)).is_err());
    }
    #[test]
    fn control_field_names_are_case_insensitive() {
        assert!(control(b"Package: x\npackage: y\n").is_err());
        assert!(safe_name(Path::new("./etc/../root")).is_err());
        assert!(safe_name(Path::new("/etc/demo")).is_err());
    }
}
