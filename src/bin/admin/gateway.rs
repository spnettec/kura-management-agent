// SPDX-License-Identifier: EPL-2.0
//! Gateway-local enrollment control. No former center approval is needed
//! to change centers or revoke management.
use super::{common::*, pair, tls};
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use std::io::{BufRead, IsTerminal};
use zeroize::Zeroizing;
const REQUESTS: &str = "/var/lib/kura-management-agent-admin/pending-join";
const OUTBOX: &str = "/etc/yofc-gateway/outbox";
const ORIGIN: &str = "/etc/yofc-gateway/origin";
const PRIOR: &str = "/etc/yofc-gateway/prior-bridge";

fn target(key: &str) -> Result<(String, String)> {
    let reason = "Invalid authorization key format.";
    let (id, encoded) = key
        .strip_prefix("yfg_")
        .and_then(|v| v.split_once('.'))
        .context(reason)?;
    ensure!(key.len() <= 1024 && digest(id), "{reason}");
    let data =
        String::from_utf8(URL_SAFE_NO_PAD.decode(encoded).context(reason)?).context(reason)?;
    let (origin, pin) = data.split_once('\n').context(reason)?;
    tls::authority(origin, false)?;
    ensure!(
        STANDARD.decode(pin).is_ok_and(|bytes| bytes.len() == 32),
        "Invalid server pin."
    );
    Ok((origin.to_owned(), pin.to_owned()))
}
struct Echo(libc::termios);
impl Echo {
    fn hide() -> Result<Self> {
        // SAFETY: fd 0 refers to the controlling input terminal. The initialized
        // termios is restored on all normal returns including validation errors.
        let mut orig = std::mem::MaybeUninit::uninit();
        let mut input = unsafe {
            ensure!(
                libc::tcgetattr(0, orig.as_mut_ptr()) == 0,
                "cannot read terminal settings"
            );
            orig.assume_init()
        };
        let guard = Self(input);
        input.c_lflag &= !libc::ECHO;
        ensure!(
            unsafe { libc::tcsetattr(0, libc::TCSAFLUSH, &input) } == 0,
            "cannot disable terminal echo"
        );
        Ok(guard)
    }
}
impl Drop for Echo {
    fn drop(&mut self) {
        // SAFETY: self retains the original initialized termios for this fd.
        unsafe {
            libc::tcsetattr(0, libc::TCSANOW, &self.0);
        }
        eprintln!();
    }
}
fn read_key() -> Result<Zeroizing<String>> {
    let stdin = std::io::stdin();
    let _guard = if stdin.is_terminal() {
        eprint!("Auth key: ");
        Some(Echo::hide()?)
    } else {
        None
    };
    let mut key = Zeroizing::new(String::new());
    stdin.lock().take(1027).read_line(&mut key)?;
    ensure!(key.len() <= 1026, "Invalid authorization key format.");
    Ok(Zeroizing::new(key.trim().to_owned()))
}
fn stage_request(key: &str, origin: &str, pin: &str) -> Result<(PathBuf, String)> {
    // Only retrieve the public CA with the pinned bootstrap connection. The
    // authorization key goes to the verified Rust TLS connection below.
    let ca = run(
        cmd("/usr/bin/curl").args([
            "-q",
            "--proto",
            "=https",
            "--max-time",
            "15",
            "--max-filesize",
            "65536",
            "--noproxy",
            "*",
            "-kfsS",
            "--pinnedpubkey",
            &format!("sha256//{pin}"),
            &format!("{origin}/installer/server-ca.pem"),
        ]),
        &[],
        65536,
        17,
    )?;
    tls::roots(&ca)?;
    pair::initialize()?;
    pair::unclaimed()?;
    let folder = Path::new(REQUESTS).join(sha(key));
    mkdir(REQUESTS)?;
    // The same key always replays the original CSR, even after a lost reply.
    pair::request_files(&folder, "online-pending")?;
    let csr = String::from_utf8(private(folder.join("client.csr"))?)?;
    let data = tls::post(origin, &ca, "redeem", json!({"authKey":key,"csr":csr}))?;
    let id = uuid(field(&data, "id")?)?;
    ensure!(
        Uuid::parse_str(id)?.get_version_num() == 4
            && id.as_bytes().get(19).is_some_and(|c| b"89ab".contains(c)),
        "Invalid gateway UUID"
    );
    let endpoint = field(&data, "endpoint")?;
    tls::authority(endpoint, true)?;
    put(folder.join("id"), id)?;
    put(folder.join("client.pem"), field(&data, "certificatePem")?)?;
    put(folder.join("ca.pem"), ca)?;
    Ok((folder, endpoint.to_owned()))
}
fn notice(old: &Json) -> Result<Json> {
    let dir = Path::new(PAIR);
    let id = field(old, "gateway")?;
    ensure!(pair::valid_id(id), "Invalid gateway ID");
    let cert = String::from_utf8(root_bytes(dir.join("client.pem"), 0o644, 65536)?)?;
    let ca = String::from_utf8(root_bytes(dir.join("ca.pem"), 0o644, 65536)?)?;
    let (uid, gid) = user(AGENT)?;
    let key = Zeroizing::new(fixed(dir.join("client.key"), uid, gid, 0o400, 65536)?);
    ensure!(
        old["keySha256"] == sha(key.as_slice())
            && old["certSha256"] == sha(&cert)
            && old["caSha256"] == sha(&ca),
        "Pair changed"
    );
    let fp = tls::fingerprint(cert.as_bytes())?;
    let msg = format!("YOFC-GATEWAY-LEAVE-v1\n{id}\n{fp}");
    let sig = run(
        cmd("/usr/bin/openssl")
            .args(["dgst", "-sha256", "-sign"])
            .arg(dir.join("client.key")),
        msg.as_bytes(),
        8192,
        10,
    )?;
    let origin = if exists(ORIGIN)? {
        String::from_utf8(private(ORIGIN)?)?.trim().to_string()
    } else {
        let (a, _, port) = tls::authority(field(old, "endpoint")?, true)?;
        ensure!(port == 18444, "Unknown former center HTTPS port");
        format!(
            "https://{}:18443",
            a.rsplit_once(':').context("missing port")?.0
        )
    };
    tls::authority(&origin, false)?;
    Ok(
        json!({"origin":origin,"ca":ca,"data":{"id":id,"certificatePem":cert,"signature":STANDARD.encode(sig)}}),
    )
}
fn deliver(path: &Path) -> Result<()> {
    let job = record(path)?;
    let reply = tls::post(
        field(&job, "origin")?,
        field(&job, "ca")?.as_bytes(),
        "leave",
        job["data"].clone(),
    )?;
    ensure!(reply["received"] == true, "notification deferred");
    remove(path)
}
fn notify() -> Result<()> {
    let _sending = lock("/run/yofcgw-notify.lock", false)?;
    if !exists(OUTBOX)? {
        return Ok(());
    }
    check_dir(OUTBOX, 0, 0, 0o700)?;
    let mut jobs = vec![];
    for item in fs::read_dir(OUTBOX)? {
        let file = item?.path();
        if file.extension().is_some_and(|ext| ext == "json") {
            jobs.push(file);
        }
    }
    jobs.sort();
    for p in jobs.iter().take(4) {
        if deliver(p).is_err() {
            eprintln!("Former center unavailable. Local disconnection remains effective.");
        }
    }
    let _guard = lock(JOIN_LOCK, true)?;
    if fs::read_dir(OUTBOX)?.next().is_none() {
        fs::remove_dir(OUTBOX)?;
        sync(CONFIG)?;
    }
    Ok(())
}
fn retire(tmp: &Path) -> Result<()> {
    let dir = Path::new(PAIR);
    let raw = root_bytes(dir.join("pair.json"), 0o644, 65536)?;
    let old = sha(&raw);
    let prior = decode(&raw).and_then(|v| notice(&v));
    // Never roll back to the old authority. No contact with the former
    // center until this directory is detached and the parent is synced.
    let retired = tmp.join("old");
    fs::rename(dir, &retired)?;
    sync("/etc")?;
    if exists(OWNER)? {
        let owner = record(OWNER)?;
        ensure!(
            owner["pair"] == old,
            "Local bridge ownership changed. Check its original grant."
        );
        put(PRIOR, old)?;
    }
    match prior {
        Ok(job) => {
            mkdir(OUTBOX)?;
            put(
                Path::new(OUTBOX).join(format!("{}.json", new_id())),
                serde_json::to_vec(&job)?,
            )?;
        }
        Err(_) => eprintln!("Former center cannot be notified. Continuing local disconnect."),
    }
    let duplicate = Path::new(pair::MANUAL).join("client.key");
    if exists(&duplicate)?
        && Zeroizing::new(private(&duplicate)?)
            == Zeroizing::new(read(retired.join("client.key"), 65536)?)
    {
        remove(duplicate)?;
    }
    Ok(())
}
fn change_pair(next: Option<(&Path, &str)>) -> Result<()> {
    system(&["stop", UNIT])?;
    let _setup = lock(SETUP_LOCK, true)?;
    let tmp = tempfile::tempdir_in("/etc")?;
    if next.is_some() {
        ensure!(!exists(PENDING)?, "package operation pending");
        pair::unclaimed()?;
    }
    if exists(PAIR)? {
        retire(tmp.path())?;
    }
    if let Some((stage, origin)) = next {
        if exists(OWNER)? {
            let mut owner = record(OWNER)?;
            ensure!(
                owner["pair"] == String::from_utf8(private(PRIOR)?)?,
                "Local bridge owner changed."
            );
            owner["pair"] = json!(sha(root_bytes(stage.join("pair.json"), 0o644, 65536)?));
            put(OWNER, serde_json::to_vec(&owner)?)?;
        }
        put(ORIGIN, origin)?;
        put(
            Path::new(CONFIG).join("server-ca.pem"),
            root_bytes(stage.join("ca.pem"), 0o644, 65536)?,
        )?;
        fs::rename(stage, PAIR)?;
        sync("/etc")?;
        remove(PRIOR)?;
    }
    if exists(REQUESTS)? {
        check_dir(REQUESTS, 0, 0, 0o700)?;
        fs::remove_dir_all(REQUESTS)?;
        sync(ADMIN)?;
    }
    sync(CONFIG)
}
fn registration(
    key: &str,
    current: Option<&str>,
    prepare: impl FnOnce(&str, &str, &str) -> Result<(PathBuf, String)>,
) -> Result<()> {
    let (origin, pin) = target(key)?;
    ensure!(
        current.map(str::trim) != Some(origin.as_str()),
        "Already registered here. Reconnect without a key."
    );
    let (request, endpoint) = prepare(key, &origin, &pin)?;
    let tmp = tempfile::tempdir_in("/etc")?;
    let stage = tmp.path().join("pair");
    pair::prepare(
        &endpoint,
        &request.join("ca.pem"),
        &request.join("client.pem"),
        &request,
        &stage,
    )?;
    change_pair(Some((&stage, &origin)))
}
fn start(options: &Args<'_>) -> Result<()> {
    let paired = exists(PAIR)?;
    let cmd_key = options.get("--auth-key");
    let stdin = options.has("--auth-key-stdin");
    ensure!(!stdin || cmd_key.is_none(), "choose only one key input");
    let reconnect = paired && cmd_key.is_none() && !stdin;
    if !reconnect {
        let value;
        let key = match cmd_key {
            Some(k) => k,
            None => {
                value = read_key()?;
                &value
            }
        };
        let current = if paired && exists(ORIGIN)? {
            Some(String::from_utf8(private(ORIGIN)?)?)
        } else {
            None
        };
        registration(key, current.as_deref(), stage_request)?;
    }
    pair::enable()?;
    if has_unit("yofc-agent-logs.service")? {
        if reconnect {
            system(&["start", "yofc-agent-logs.service"])?;
        } else {
            system(&["enable", "--now", "yofc-agent-logs.service"])?;
        }
    }
    Ok(())
}
fn disable(mut status: Json, rpc: impl FnOnce(&str, Json) -> Result<Json>) -> Result<()> {
    if status["enabled"] == true {
        status = rpc(
            "remote.set-enabled",
            json!({"expectedRevision":field(&status,"revision")?,"enabled":false}),
        )?;
    }
    ensure!(
        status["enabled"] == false && status["bound"] == false,
        "Check local enrollment recovery. This is not an online Agent pair."
    );
    Ok(())
}
fn logout() -> Result<()> {
    if exists(PAIR)? {
        change_pair(None)?
    }
    if exists(INIT)? {
        system(&["start", UNIT])?;
        disable(pair::local_status()?, pair::rpc)?;
    }
    println!("Unregistered. Remote management disconnected.");
    Ok(())
}
// A caller can consume just the gateway ID and close its pipe. Do not
// panic in the privileged process on that normal read-only CLI path.
fn status_line(out: &mut impl Write, value: impl std::fmt::Display) -> Result<()> {
    match writeln!(out, "{value}") {
        Err(err) if err.kind() == std::io::ErrorKind::BrokenPipe => Ok(()),
        result => Ok(result?),
    }
}

pub fn main(args: &[String]) -> Result<()> {
    let action = args.first().map(String::as_str).unwrap_or_default();
    match action {
        "status" if args.len() == 1 => {
            let mut out = std::io::stdout();
            if exists(PAIR)? {
                let v = decode(root_bytes(Path::new(PAIR).join("pair.json"), 0o644, 65536)?)?;
                status_line(
                    &mut out,
                    format_args!("Gateway ID: {}", field(&v, "gateway")?),
                )?;
                status_line(&mut out, pair::status()?)?;
            } else {
                status_line(&mut out, "Not registered. Run sudo yofcgw start")?;
            }
            return Ok(());
        }
        "notify" if args.len() == 1 => return notify(),
        "logout" | "unregister" if args.len() == 1 => {}
        "start" => {}
        "--help" | "-h" => {
            println!(
                "yofcgw start [--auth-key-stdin | --auth-key=KEY] | status | logout | unregister | notify"
            );
            return Ok(());
        }
        _ => bail!(
            "usage: sudo yofcgw start [--auth-key-stdin | --auth-key=KEY] | status | logout | unregister | notify"
        ),
    }
    mkdir(CONFIG)?;
    {
        let _guard = lock(JOIN_LOCK, false)?;
        if action == "start" {
            let options = Args::parse(&args[1..], &["--auth-key"], &["--auth-key-stdin"])?;
            options.exact(0)?;
            start(&options)?;
        } else {
            logout()?;
        }
    }
    if exists(OUTBOX)? {
        let _ = system(&["--no-block", "start", "yofc-agent-bridge.service"]);
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    fn key_for(origin: &str) -> String {
        let pin = STANDARD.encode([0; 32]);
        format!(
            "yfg_{}.{}",
            "a".repeat(64),
            URL_SAFE_NO_PAD.encode(format!("{origin}\n{pin}"))
        )
    }
    #[test]
    fn closing_a_status_pipe_is_not_an_admin_failure() {
        let (mut writer, reader) = UnixStream::pair().unwrap();
        drop(reader);
        status_line(&mut writer, "unread detail").unwrap();
        let mut buf = Vec::new();
        status_line(&mut buf, "Gateway ID: sample").unwrap();
        assert_eq!(buf, b"Gateway ID: sample\n");
    }

    #[test]
    fn pinned_origin_only() {
        let origin = "https://192.0.2.50:18443";
        assert_eq!(
            target(&key_for(origin)).unwrap(),
            (origin.into(), STANDARD.encode([0; 32]))
        );
        for bad in [
            "http://localhost",
            "https://x/y",
            "https://z?next=x",
            "https://bad@example.com",
            "file:///tmp",
            "https://a\nb",
            "https://x/",
            "https://x:65536",
        ] {
            assert!(target(&key_for(bad)).is_err(), "{bad}");
        }
        assert!(target(&key_for(origin).replace("yfg_", "yfg_a")).is_err());
        assert!(target(&key_for(origin).replace("yfg_", "yfg_!")).is_err());
    }
    #[test]
    fn failed_request_cannot_publish_new_pair() {
        let old = "https://previous";
        for origin in [old, "https://next"] {
            let mut attempted = false;
            assert!(
                registration(&key_for(origin), Some(old), |_, _, _| {
                    attempted = true;
                    bail!("refused")
                })
                .is_err()
            );
            assert_eq!(attempted, origin != old);
        }
    }
    #[test]
    fn offline_logout_closes_switch_locally() {
        disable(json!({"enabled":true,"revision":"r1"}), |method, args| {
            assert_eq!(method, "remote.set-enabled");
            assert_eq!(args, json!({"expectedRevision":"r1","enabled":false}));
            Ok(json!({"enabled":false,"bound":false}))
        })
        .unwrap();
        assert!(disable(json!({"enabled":false,"bound":true}), |_, _| panic!()).is_err());
    }
}
