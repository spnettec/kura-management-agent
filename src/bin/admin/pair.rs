// SPDX-License-Identifier: EPL-2.0
//! Manual and online enrollments share this staging and verification path.
use super::{common::*, tls};
use zeroize::Zeroizing;
pub const MANUAL: &str = "/var/lib/kura-management-agent-admin/agent-csr";

pub fn initialize() -> Result<()> {
    if !exists(INIT)? {
        invoke("native", &["initialize", "--request-id", &new_id()])?
    }
    check_dir(ADMIN, 0, 0, 0o700)?;
    ensure!(
        !exists(PENDING)?,
        "Finish the original package operation first."
    );
    Ok(())
}
pub fn unclaimed() -> Result<()> {
    for file in fs::read_dir(STATE)? {
        ensure!(
            !file?
                .file_name()
                .as_encoded_bytes()
                .starts_with(b"enrollment"),
            "Another enrollment is present. Preserve its original operation."
        );
    }
    Ok(())
}
pub fn valid_id(id: &str) -> bool {
    (1..=128).contains(&id.len())
        && id
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_-".contains(&c))
}
pub fn request_files(folder: &Path, id: &str) -> Result<()> {
    ensure!(valid_id(id), "Invalid gateway ID");
    if !exists(folder)? {
        let parent = folder.parent().context("missing request parent")?;
        let dir = tempfile::Builder::new()
            .prefix(".csr-")
            .tempdir_in(parent)?;
        let stage = dir.path().join("csr");
        mkdir(&stage)?;
        let key = stage.join("client.key");
        let csr = stage.join("client.csr");
        output(
            cmd("/usr/bin/openssl")
                .args([
                    "req",
                    "-new",
                    "-newkey",
                    "ec",
                    "-pkeyopt",
                    "ec_paramgen_curve:prime256v1",
                    "-nodes",
                    "-subj",
                    &format!("/CN={id}"),
                    "-keyout",
                ])
                .arg(&key)
                .arg("-out")
                .arg(&csr),
        )?;
        for p in [&key, &csr] {
            let f = file(p)?;
            own(&f, 0, 0, 0o600)?;
            f.sync_all()?;
        }
        create(stage.join("id"), id)?;
        fs::rename(&stage, folder)?;
        sync(parent)?;
    }
    check_dir(folder, 0, 0, 0o700)
}
fn request(id: &str) -> Result<()> {
    ensure!(valid_id(id), "Invalid gateway ID");
    ensure!(!exists(PAIR)?, "Agent is already paired");
    initialize()?;
    let folder = Path::new(MANUAL);
    if !exists(folder)? {
        invoke("native", &["check"])?;
        ensure!(
            !exists(PEER)?,
            "Existing peer requires its original enrollment"
        );
    }
    request_files(folder, id)?;
    ensure!(
        private(folder.join("id"))? == id.as_bytes(),
        "Retain the original gateway ID"
    );
    std::io::stdout().write_all(&private(folder.join("client.csr"))?)?;
    Ok(())
}
pub fn rpc(method: &str, params: Json) -> Result<Json> {
    let req = new_id();
    let data = line(
        &json!({"version":1,"kind":"request","requestId":req,"method":method,"params":params}),
    )?;
    let mut s = UnixStream::connect(SOCK)?;
    socket_timeout(&s, 10)?;
    s.write_all(&frame(&data)?)?;
    let response = decode(read_frame(&mut s, 1048576)?)?;
    ensure!(response["requestId"] == req, "unexpected Agent response");
    response
        .get("result")
        .cloned()
        .context("local Agent request failed")
}
fn wait_for_status(
    mut fetch: impl FnMut() -> Result<Json>,
    delay: Duration,
    attempts: usize,
) -> Result<Json> {
    for _ in 1..attempts {
        match fetch() {
            Err(e)
                if e.downcast_ref::<std::io::Error>().is_some_and(|io| {
                    matches!(
                        io.kind(),
                        std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
                    )
                }) =>
            {
                std::thread::sleep(delay)
            }
            result => return result,
        }
    }
    fetch()
}
pub fn local_status() -> Result<Json> {
    // Type=simple can be active before bind(). Retry only the read-only status,
    // never registration, enabling, or any other mutating request.
    wait_for_status(
        || rpc("remote.status", json!({})),
        Duration::from_millis(250),
        61,
    )
}
pub fn status() -> Result<Json> {
    wait_for_status(
        || rpc("remote.status", json!({})),
        Duration::from_millis(100),
        21,
    )
}
pub fn enable() -> Result<()> {
    ensure!(exists(PAIR)?, "No pair to enable");
    system(&["enable", "--now", UNIT])?;
    let status = local_status()?;
    ensure!(
        status["bound"] == true && status["recoveryRequired"] != true,
        "Agent identity unavailable"
    );
    if status["enabled"] == false {
        rpc(
            "remote.set-enabled",
            json!({"expectedRevision":field(&status,"revision")?,"enabled":true}),
        )?;
    }
    for _ in 0..30 {
        let state = rpc("remote.status", json!({}))?;
        if state["connectionState"] == "CONNECTED" {
            let mut units = vec![
                "enable",
                "--now",
                "yofc-agent-bridge.path",
                "yofc-agent-bridge.timer",
            ];
            if has_unit("yofc-agent-bridge-observer.service")? {
                units.push("yofc-agent-bridge-observer.service");
            }
            system(&units)?;
            system(&["--no-block", "start", "yofc-agent-bridge.service"])?;
            println!("{}", json!({"connected":true,"gateway":state["gatewayId"]}));
            return Ok(());
        }
        std::thread::sleep(Duration::from_secs(1));
    }
    bail!(
        "Pair retained. Check enrollment, endpoint and CA. Use status to inspect the original connection."
    )
}
pub fn prepare(endpoint: &str, ca: &Path, cert: &Path, request: &Path, stage: &Path) -> Result<()> {
    tls::authority(endpoint, true)?;
    check_dir(request, 0, 0, 0o700)?;
    let ca = read(ca, 65536)?;
    let cert = read(cert, 65536)?;
    let key = Zeroizing::new(root_bytes(request.join("client.key"), 0o600, 65536)?);
    let id = String::from_utf8(private(request.join("id"))?)?;
    ensure!(valid_id(&id), "Invalid gateway ID");
    let (uid, gid) = user(AGENT)?;
    ensure!(uid > 0 && gid > 0, "invalid Agent account");
    let initial = record(INIT)?;
    let operation = uuid(field(&initial, "operationId")?)?;
    tls::probe(endpoint, &ca, &cert, &key)?;
    let binding = json!({"initializationId":operation,"gateway":id,"endpoint":endpoint,
    "caSha256":sha(&ca),"certSha256":sha(&cert),"keySha256":sha(key.as_slice())});
    directory(stage, 0, gid, 0o750)?;
    publish(stage.join("ca.pem"), ca, 0, 0, 0o644, false)?;
    publish(stage.join("client.pem"), cert, 0, 0, 0o644, false)?;
    publish(
        stage.join("pair.json"),
        serde_json::to_vec(&binding)?,
        0,
        0,
        0o644,
        false,
    )?;
    publish(
        stage.join("client.key"),
        key.as_slice(),
        uid,
        gid,
        0o400,
        false,
    )
}
fn bind(args: &[String]) -> Result<()> {
    let options = Args::parse(args, &["--endpoint", "--ca", "--cert"], &[])?;
    options.exact(0)?;
    let endpoint = options.need("--endpoint")?;
    let ca = Path::new(options.need("--ca")?);
    let cert = Path::new(options.need("--cert")?);
    ensure!(
        !exists(PAIR)?,
        "A pairing exists. Inspect its status instead."
    );
    invoke("native", &["check"])?;
    ensure!(
        !exists(PEER)?,
        "Existing peer requires its original enrollment"
    );
    unclaimed()?;
    let tmp = tempfile::tempdir_in("/etc")?;
    let stage = tmp.path().join("pair");
    prepare(endpoint, ca, cert, Path::new(MANUAL), &stage)?;
    system(&["stop", UNIT])?;
    {
        let _lock = lock(SETUP_LOCK, true)?;
        ensure!(
            !exists(PAIR)? && !exists(PENDING)? && !exists(PEER)?,
            "changed enrollment"
        );
        unclaimed()?;
        fs::rename(stage, PAIR)?;
        sync("/etc")?;
    }
    enable()
}
pub fn main(args: &[String]) -> Result<()> {
    let action = args
        .first()
        .context("Expected request, bind, enable or status")?
        .as_str();
    if action == "status" && args.len() == 1 {
        println!("{}", status()?);
        return Ok(());
    }
    let _guard = lock(JOIN_LOCK, false)?;
    match action {
        "request" if args.len() == 2 => request(&args[1]),
        "bind" => bind(&args[1..]),
        "enable" if args.len() == 1 => enable(),
        _ => bail!(
            "usage: kura-agent-pair request ID | bind --endpoint URL --ca FILE --cert FILE | enable | status"
        ),
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn wait_only_for_absent_or_not_listening_socket() {
        let mut calls = 0;
        let result = wait_for_status(
            || {
                calls += 1;
                if calls < 3 {
                    return Err(std::io::Error::from(if calls == 1 {
                        std::io::ErrorKind::NotFound
                    } else {
                        std::io::ErrorKind::ConnectionRefused
                    })
                    .into());
                }
                Ok(json!("ready"))
            },
            Duration::ZERO,
            3,
        )
        .unwrap();
        assert_eq!(result, "ready");
        assert_eq!(calls, 3);
        let mut denied = 0;
        assert!(
            wait_for_status(
                || {
                    denied += 1;
                    Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied).into())
                },
                Duration::ZERO,
                3
            )
            .is_err()
        );
        assert_eq!(denied, 1);
    }
    #[test]
    fn ids_keep_subject_and_paths_unambiguous() {
        for s in [
            "a/b",
            "a\\b",
            "..",
            "../../x",
            "",
            "a\nb",
            "a+CN=x",
            &"x".repeat(129),
        ] {
            assert!(!valid_id(s))
        }
        assert!(valid_id("yofc-gw_4"));
        assert!(valid_id(&new_id()));
    }
}
