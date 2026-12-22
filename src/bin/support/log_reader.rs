//! Readers run under the journal dynamic user or kurad, never the paired client.
use super::Tail;
use anyhow::{Context, Result, bail, ensure};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    fs::{File, Metadata, OpenOptions},
    io::{self, BufRead, BufReader, Read},
    os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt},
    path::Path,
    process::{Command, Stdio},
};
const MAX: usize = 128 * 1024;
const LINES: usize = 100;
const LINE: usize = 8192;

#[derive(Default)]
struct Page {
    bytes: usize,
    tail: Tail,
}
impl Page {
    fn push(&mut self, text: &str) -> bool {
        if self.tail.lines.len() == LINES {
            return false;
        }
        let cut = text.floor_char_boundary(LINE.min(text.len()));
        if self.bytes + cut > MAX {
            return false;
        }
        self.tail.truncated |= cut < text.len();
        self.bytes += cut;
        self.tail.lines.push(text[..cut].into());
        true
    }
    fn finish(mut self) -> Tail {
        // The socket protocol is oldest first within one reverse page.
        self.tail.lines.reverse();
        self.tail
    }
}
fn expired() -> Tail {
    Tail {
        expired: true,
        ..Default::default()
    }
}
fn position(f: &File, m: &Metadata, end: u64) -> Result<String> {
    let mut anchor = vec![0; end.min(256) as usize];
    f.read_exact_at(&mut anchor, end.saturating_sub(256))?;
    Ok(format!(
        "L:{}:{}:{end}:{:x}",
        m.dev(),
        m.ino(),
        Sha256::digest(anchor)
    ))
}
fn application(path: &Path, cursor: &str) -> Result<Tail> {
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
        .open(path)?;
    let st = f.metadata()?;
    ensure!(
        st.is_file() && st.uid() == unsafe { libc::geteuid() } && st.nlink() == 1,
        "invalid Kura log file"
    );
    let mut end = st.len();
    if !cursor.is_empty() {
        let Some(offset) = cursor.split(':').nth(3).and_then(|v| v.parse::<u64>().ok()) else {
            return Ok(expired());
        };
        if offset > st.len() || position(&f, &st, offset)? != cursor {
            return Ok(expired());
        }
        end = offset;
    }
    let from = end.saturating_sub(MAX as u64 + 1);
    let mut raw = vec![0; (end - from) as usize];
    if let Err(e) = f.read_exact_at(&mut raw, from) {
        if e.kind() == io::ErrorKind::UnexpectedEof {
            return Ok(expired());
        }
        return Err(e.into());
    }
    let mut page = Page::default();
    let mut slice = &raw[..];
    if raw.len() > MAX {
        // Include one byte of overlap to locate a real boundary. Consume
        // part of oversized lines too, so no cursor ever points to itself.
        let skip = raw
            .iter()
            .position(|&b| b == b'\n')
            .filter(|&n| n + 1 < raw.len())
            .map_or(1, |i| i + 1);
        slice = &raw[skip..];
    }
    while !slice.is_empty() {
        let line = slice.strip_suffix(b"\n").unwrap_or(slice);
        let start = line.iter().rposition(|&b| b == b'\n').map_or(0, |i| i + 1);
        let data = &line[start..];
        if !page.push(&String::from_utf8_lossy(
            data.strip_suffix(b"\r").unwrap_or(data),
        )) {
            break;
        }
        end -= (slice.len() - start) as u64;
        slice = &slice[..start];
    }
    if end > 0 {
        page.tail.next_cursor = position(&f, &st, end)?;
    }
    Ok(page.finish())
}
fn timestamp(v: &str) -> Result<String> {
    let micros = v.parse::<u64>()?;
    let time: libc::time_t = (micros / 1_000_000).try_into()?;
    let mut tm = std::mem::MaybeUninit::uninit();
    // SAFETY: gmtime_r writes a caller-owned tm on success.
    let tm = unsafe {
        ensure!(
            !libc::gmtime_r(&time, tm.as_mut_ptr()).is_null(),
            "bad time"
        );
        tm.assume_init()
    };
    Ok(format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:06}+00:00",
        tm.tm_year + 1900,
        tm.tm_mon + 1,
        tm.tm_mday,
        tm.tm_hour,
        tm.tm_min,
        tm.tm_sec,
        micros % 1_000_000
    ))
}
fn journal_line(v: &Value, page: &mut Page) -> Result<String> {
    let ts = timestamp(
        v["__REALTIME_TIMESTAMP"]
            .as_str()
            .context("missing timestamp")?,
    )?;
    let host = v["_HOSTNAME"].as_str().unwrap_or("");
    let id = ["SYSLOG_IDENTIFIER", "_COMM"]
        .into_iter()
        .filter_map(|k| v[k].as_str())
        .find(|s| !s.is_empty())
        .unwrap_or("systemd");
    let pid = v["_PID"]
        .as_str()
        .map_or_else(String::new, |p| format!("[{p}]"));
    let message = match &v["MESSAGE"] {
        Value::String(s) => s.clone(),
        Value::Array(_) => {
            String::from_utf8_lossy(&serde_json::from_value::<Vec<u8>>(v["MESSAGE"].clone())?)
                .into_owned()
        }
        Value::Null => {
            page.tail.truncated = true;
            "[journal entry exceeds the output limit]".to_string()
        }
        _ => bail!("invalid journal message"),
    };
    Ok(format!("{ts} {host} {id}{pid}: {message}"))
}
fn journal_page(mut stream: impl BufRead, code: char, anchor: &str) -> Result<Tail> {
    let mut page = Page::default();
    let mut line = Vec::new();
    let mut anchor_seen = anchor.is_empty();
    let mut last = String::new();
    loop {
        line.clear();
        let size = stream
            .by_ref()
            .take(MAX as u64)
            .read_until(b'\n', &mut line)?;
        if size == 0 {
            if !anchor_seen {
                return Ok(expired());
            }
            break;
        }
        ensure!(line.ends_with(b"\n"), "journal output too long");
        let row: Value = serde_json::from_slice(&line)?;
        let pos = row["__CURSOR"].as_str().context("journal position")?;
        if !anchor_seen {
            if pos != anchor {
                return Ok(expired());
            }
            anchor_seen = true;
            continue;
        }
        let text = journal_line(&row, &mut page)?;
        if !page.push(&text) {
            page.tail.next_cursor = last;
            break;
        }
        last = format!("{code}:{pos}");
    }
    Ok(page.finish())
}
fn journal(code: char, cursor: &str) -> Result<Tail> {
    let unit = match code {
        'A' => "kura-management-agent-v2.service",
        'K' => "kura.service",
        _ => bail!("unknown service"),
    };
    let mut cmd = Command::new("/usr/bin/journalctl");
    cmd.env_clear()
        .env("LANG", "C.UTF-8")
        .env("SYSTEMD_COLORS", "0")
        .args([
            "--no-pager",
            "--quiet",
            "--utc",
            "--reverse",
            "--output=json",
            "--output-fields=MESSAGE,_HOSTNAME,SYSLOG_IDENTIFIER,_COMM,_PID",
            "--lines=102",
        ])
        .arg(format!("--unit={unit}"))
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .stdout(Stdio::piped());
    let mut anchor = "";
    if !cursor.is_empty() {
        anchor = cursor
            .strip_prefix(&format!("{code}:"))
            .context("foreign cursor")?;
        ensure!(
            (1..=510).contains(&anchor.len())
                && anchor
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b";=_-".contains(&c)),
            "invalid cursor"
        );
        cmd.arg(format!("--cursor={anchor}"));
    }
    let mut child = cmd.spawn()?;
    let page = journal_page(BufReader::new(child.stdout.take().unwrap()), code, anchor);
    let complete = page
        .as_ref()
        .is_ok_and(|p| p.next_cursor.is_empty() && !p.expired);
    if !complete {
        let _ = child.kill();
    }
    let status = child.wait()?;
    ensure!(!complete || status.success(), "journal unavailable");
    page
}
fn response(mode: &str, request: &[u8]) -> Result<Tail> {
    ensure!(
        (1..=513).contains(&request.len()) && request.is_ascii(),
        "invalid request"
    );
    let cursor = std::str::from_utf8(&request[1..])?;
    match (mode, request[0] as char) {
        ("application", 'L') => application(Path::new("/var/log/kura.log"), cursor),
        ("journal", code @ ('A' | 'K')) => journal(code, cursor),
        _ => bail!("unknown source"),
    }
}
pub(super) fn read(mode: &str) -> Result<()> {
    let mut request = Vec::new();
    io::stdin().take(514).read_to_end(&mut request)?;
    serde_json::to_writer(io::stdout().lock(), &response(mode, &request)?)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, os::unix::fs::symlink};
    use uuid::Uuid;
    #[test]
    fn only_fixed_sources_and_cursors() {
        for (m, r) in [
            ("journal", "L"),
            ("application", "K"),
            ("application", "../"),
            ("journal", "AK"),
            ("journal", ""),
            ("journal", "other.service"),
            ("journal", "AK:abc"),
            ("journal", "AA:/dev/null"),
        ] {
            assert!(response(m, r.as_bytes()).is_err())
        }
        assert!(response("journal", &[b'A'; 514]).is_err());
    }
    fn with_log(f: impl FnOnce(&Path)) {
        let d = std::env::temp_dir().join(Uuid::new_v4().to_string());
        fs::create_dir(&d).unwrap();
        f(&d.join("kura.log"));
        fs::remove_dir_all(d).unwrap()
    }
    #[test]
    fn raw_lines_still_readable_after_service_stop() {
        with_log(|p| {
            assert!(application(p, "").is_err());
            fs::write(
                p,
                "故障\n".repeat(100) + "token=sample <script>原文</script>\n",
            )
            .unwrap();
            let page = application(p, "").unwrap();
            assert_eq!(page.lines.len(), 100);
            assert_eq!(
                page.lines.last().unwrap(),
                "token=sample <script>原文</script>"
            );
            assert!(!page.next_cursor.is_empty());
            fs::write(p, vec![b'A'; 200_000]).unwrap();
            let page = application(p, "").unwrap();
            assert!(page.truncated);
            assert_eq!(page.lines[0].len(), 8192);
            let old = p.with_extension("old");
            fs::rename(p, &old).unwrap();
            symlink(old, p).unwrap();
            assert!(application(p, "").is_err());
        });
    }
    #[test]
    fn older_pages_ignore_appends_and_detect_rotation_or_rewrites() {
        use std::io::Write;
        with_log(|p| {
            let lines = (0..247)
                .map(|i| format!("line {i} 中文"))
                .collect::<Vec<_>>();
            fs::write(p, lines.join("\r\n")).unwrap();
            let first = application(p, "").unwrap();
            assert_eq!(first.lines, lines[147..]);
            OpenOptions::new()
                .append(true)
                .open(p)
                .unwrap()
                .write_all(b"\nnewer\n")
                .unwrap();
            let second = application(p, &first.next_cursor).unwrap();
            assert_eq!(second.lines, lines[47..147]);
            let third = application(p, &second.next_cursor).unwrap();
            assert_eq!(third.lines, lines[..47]);
            assert!(third.next_cursor.is_empty());
            fs::rename(p, p.with_extension("old")).unwrap();
            fs::write(p, "xxxxxx\n".repeat(800)).unwrap();
            assert!(application(p, &first.next_cursor).unwrap().expired);
            let cursor = application(p, "").unwrap().next_cursor;
            fs::write(p, "zzzzzz\n".repeat(800)).unwrap();
            assert!(application(p, &cursor).unwrap().expired);
        });
    }
    #[test]
    fn multi_byte_boundaries_and_empty_logs() {
        with_log(|p| {
            fs::write(p, "").unwrap();
            assert_eq!(application(p, "").unwrap().lines.len(), 0);
            let lines = (0..350)
                .map(|i| format!("{}{i}", "中文".repeat(600)))
                .collect::<Vec<_>>();
            fs::write(p, lines.join("\n") + "\n").unwrap();
            let mut cursor = String::new();
            let mut all = Vec::new();
            loop {
                let page = application(p, &cursor).unwrap();
                all.extend(page.lines.into_iter().rev());
                if page.next_cursor.is_empty() {
                    break;
                }
                assert_ne!(cursor, page.next_cursor);
                cursor = page.next_cursor;
            }
            all.reverse();
            assert_eq!(all, lines);
        })
    }
    #[test]
    fn journal_anchor_date_and_budget() {
        let one=br#"{"__CURSOR":"s=a","MESSAGE":[228,184,173],"__REALTIME_TIMESTAMP":"1234567","_HOSTNAME":"gw","_COMM":"kura","_PID":"2"}
"#;
        let page = journal_page(&one[..], 'A', "").unwrap();
        assert_eq!(
            page.lines,
            ["1970-01-01T00:00:01.234567+00:00 gw kura[2]: 中"]
        );
        assert!(journal_page(&one[..], 'A', "other").unwrap().expired);
        let rows = one.repeat(102);
        let page = journal_page(&rows[..], 'K', "s=a").unwrap();
        assert_eq!(page.lines.len(), 100);
        assert_eq!(page.next_cursor, "K:s=a");
        assert!(journal_page(&vec![b'x'; MAX][..], 'A', "").is_err());
    }
}
