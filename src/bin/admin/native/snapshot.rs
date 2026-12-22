// SPDX-License-Identifier: EPL-2.0
//! Bounded recovery requests to the active native service. A missing reply
//! after submitting a change never implies permission to replay the change.
use super::*;
use std::os::fd::{FromRawFd, OwnedFd};
use zeroize::Zeroizing;
const MAX: usize = 32 << 20;
const CONTROL: &str = "ActiveState,MainPID,InvocationID";

fn pidfd(s: &UnixStream) -> Result<OwnedFd> {
    let mut fd: libc::c_int = -1;
    let mut len = std::mem::size_of_val(&fd) as libc::socklen_t;
    // SO_PEERPIDFD is Linux socket option 77 on arm64 and amd64. Fail closed
    // on kernels without pidfd support, rather than relying on numeric PID reuse.
    let result = unsafe {
        libc::getsockopt(
            s.as_raw_fd(),
            libc::SOL_SOCKET,
            77,
            (&mut fd as *mut libc::c_int).cast(),
            &mut len,
        )
    };
    ensure!(result == 0 && fd >= 0, "native peer pidfd required");
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}
fn alive(fd: &OwnedFd) -> bool {
    let mut entry = libc::pollfd {
        fd: fd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    unsafe { libc::poll(&mut entry, 1, 0) == 0 }
}
fn exchange(
    desc: &Json,
    method: &str,
    params: &Json,
    payload: Option<&[u8]>,
    maximum: usize,
) -> Result<Json> {
    let request = new_id();
    let bytes = encode(
        &json!({"version":1,"kind":"request","requestId":request,"method":method,"params":params}),
    )?;
    let mut s = UnixStream::connect(SOCK)?;
    socket_timeout(&s, 175)?;
    let p = super::super::rights::peer(&s)?;
    let fd = pidfd(&s)?;
    let runtime = host::properties(UNIT, CONTROL)?;
    let inv = host::prop(&runtime, "InvocationID");
    ensure!(
        p.pid > 1
            && desc["uid"] == p.uid
            && desc["gid"] == p.gid
            && host::prop(&runtime, "MainPID") == p.pid.to_string()
            && host::prop(&runtime, "ActiveState") == "active"
            && inv.len() == 32
            && digest(&inv.repeat(2))
            && alive(&fd),
        "original native service required"
    );
    s.write_all(&frame(&bytes)?)?;
    if let Some(data) = payload {
        s.write_all(data)?;
        s.shutdown(std::net::Shutdown::Write)?;
    }
    let result = decode(read_frame(&mut s, maximum)?)?;
    ensure!(
        (payload.is_none() || s.read(&mut [0u8; 1])? == 0)
            && alive(&fd)
            && runtime == host::properties(UNIT, CONTROL)?,
        "service changed during operation"
    );
    ensure!(
        result["version"] == 1
            && result["kind"] == "response"
            && result["requestId"] == request
            && result["method"] == method,
        "different snapshot response"
    );
    Ok(result)
}
fn request(
    desc: &Json,
    method: &str,
    params: &Json,
    payload: Option<&[u8]>,
    maximum: usize,
    mutation: bool,
) -> Result<Json> {
    let restore = params["restoreId"].as_str().unwrap_or("");
    let v = match exchange(desc, method, params, payload, maximum) {
        Ok(v) => v,
        Err(_) if mutation => bail!("UNKNOWN: inspect original recovery {restore}"),
        Err(e) => return Err(e),
    };
    if !v["error"].is_null() {
        let error = field(&v, "error")?;
        ensure!(
            matches!(
                error,
                "INVALID_ARGUMENT"
                    | "FORBIDDEN"
                    | "UNSUPPORTED"
                    | "RESOURCE_EXHAUSTED"
                    | "CONFLICT"
                    | "TIMEOUT"
                    | "INTERNAL"
                    | "UNKNOWN"
                    | "KURA_UNAVAILABLE"
            ),
            "unrecognized snapshot result"
        );
        bail!("Snapshot operation refused: {error} ({restore})")
    }
    Ok(v["result"].clone())
}
fn restore<'a>(args: &Args<'a>) -> Result<&'a str> {
    let id = args.need("--restore-id")?;
    uuid(
        id.strip_prefix("rec-")
            .context("original recovery ID required")?,
    )?;
    Ok(id)
}
fn payload(path: &str, expected: &str) -> Result<Zeroizing<Vec<u8>>> {
    ensure!(digest(expected), "exact SHA-256 required");
    let bytes = Zeroizing::new(read(path, MAX)?);
    ensure!(
        !bytes.is_empty() && sha(bytes.as_slice()) == expected,
        "snapshot does not match expected SHA-256"
    );
    Ok(bytes)
}
fn upload(desc: &Json, args: &[String], stage: bool) -> Result<Json> {
    let mut options = vec!["--input", "--sha256", "--mode", "--password-policy"];
    if stage {
        options.push("--restore-id");
    }
    let args = Args::parse(args, &options, &[])?;
    args.exact(0)?;
    let mode = args.need("--mode")?;
    let policy = args.need("--password-policy")?;
    ensure!(
        matches!(mode, "plain" | "aes-gcm")
            && matches!(policy, "authenticated" | "legacy" | "logical-v1"),
        "unsupported snapshot or password policy"
    );
    let expected = args.need("--sha256")?;
    let data = payload(args.need("--input")?, expected)?;
    let mut params =
        json!({"size":data.len(),"expectedSha256":expected,"mode":mode,"passwordPolicy":policy});
    if stage {
        let id = restore(&args)?;
        params["restoreId"] = json!(id);
        let result = request(
            desc,
            "recovery.snapshot.stage",
            &params,
            Some(&data),
            4096,
            true,
        )?;
        ensure!(
            result["restoreId"] == id
                && result["state"] == "RECOVERY_INPUT_STAGED"
                && result["snapshotSha256"] == expected,
            "UNKNOWN: inspect original recovery input {id}"
        );
        Ok(result)
    } else {
        let result = request(
            desc,
            "recovery.snapshot.validate",
            &params,
            Some(&data),
            4096,
            false,
        )?;
        keys(&result, &["snapshotValidation", "kuraRecoveryVerified"])?;
        ensure!(
            result["kuraRecoveryVerified"] == false
                && result["snapshotValidation"]["artifactSha256"] == expected
                && result["snapshotValidation"]["mode"] == mode,
            "missing validation proof"
        );
        Ok(result)
    }
}
fn snapshot_number(s: &str) -> Result<&str> {
    let number = s.parse::<i64>()?;
    ensure!(
        number >= 0 && number.to_string() == s,
        "exact ordinary snapshot number required"
    );
    Ok(s)
}
fn main_job(desc: &Json, action: &str, args: &[String]) -> Result<Json> {
    let (method, expected) = match action {
        "recovery-input-status" => ("recovery.snapshot.stage-original", None),
        "recovery-main-guarded-release-status" => ("recovery.main.guarded-release-original", None),
        "recovery-main-start" => ("recovery.main.start", Some("MAIN_START_JOB_ACCEPTED")),
        "recovery-main-stop" => ("recovery.main.stop", Some("MAIN_STOPPED")),
        "recovery-main-status" => ("recovery.main.original", None),
        "recovery-main-guarded-start" => (
            "recovery.main.guarded-start",
            Some("GUARDED_MAIN_START_JOB_ACCEPTED"),
        ),
        "recovery-main-guarded-status" => ("recovery.main.guarded-original", None),
        _ => bail!("unsupported recovery command"),
    };
    let mut options = vec!["--restore-id"];
    if expected.is_some() {
        options.push("--sha256");
    }
    if action == "recovery-main-guarded-start" {
        options.push("--snapshot-id");
    }
    let args = Args::parse(args, &options, &[])?;
    args.exact(0)?;
    let id = restore(&args)?;
    let mut params = json!({"restoreId":id});
    if expected.is_some() {
        let hash = args.need("--sha256")?;
        ensure!(digest(hash), "exact receipt SHA-256 required");
        params["expectedSha256"] = json!(hash);
    }
    if action == "recovery-main-guarded-start" {
        params["snapshotId"] = json!(snapshot_number(args.need("--snapshot-id")?)?);
    }
    let result = request(desc, method, &params, None, 4096, expected.is_some())?;
    ensure!(
        result["restoreId"] == id && expected.is_none_or(|v| result["state"] == v),
        "UNKNOWN: inspect original Main command {id}"
    );
    Ok(result)
}
fn health_parameters(action: &str, args: &[String]) -> Result<Json> {
    let receipt = if action == "recovery-main-health" {
        "--cm-sha256"
    } else {
        "--normal-sha256"
    };
    let mut data = json!({"componentPids":[],"checkIds":[],"additionalSelfPids":[]});
    let mut it = args.iter().map(String::as_str);
    while let Some(token) = it.next() {
        let (key, value) = match token.split_once('=') {
            Some(v) => v,
            None => (token, it.next().context("missing option value")?),
        };
        ensure!(
            !value.is_empty() && !value.starts_with("--"),
            "missing option value"
        );
        let field = match key {
            "--component-pid" => "componentPids",
            "--check-id" => "checkIds",
            "--allow-self-pid" => "additionalSelfPids",
            "--restore-id" => "restoreId",
            k if k == receipt => "receiptSha256",
            _ => bail!("unknown option"),
        };
        if let Some(values) = data.get_mut(field).and_then(Json::as_array_mut) {
            values.push(json!(value))
        } else {
            ensure!(!has(&data, field), "duplicate option");
            data[field] = json!(value);
        }
    }
    let id = field(&data, "restoreId")?;
    uuid(
        id.strip_prefix("rec-")
            .context("original recovery ID required")?,
    )?;
    assert_digest(&data, "receiptSha256")?;
    ensure!(
        data["componentPids"][0].is_string() && data["checkIds"][0].is_string(),
        "components and checks are required"
    );
    Ok(data)
}
fn health(desc: &Json, action: &str, args: &[String]) -> Result<Json> {
    let params = health_parameters(action, args)?;
    let method = match action {
        "recovery-main-health" => "recovery.main.health",
        "recovery-main-guarded-health" => "recovery.main.guarded-health",
        "recovery-main-guarded-release" => "recovery.main.guarded-release",
        _ => bail!("unknown health command"),
    };
    let release = action == "recovery-main-guarded-release";
    let result = request(desc, method, &params, None, 65536, release)?;
    let id = field(&params, "restoreId")?;
    if release {
        let proof = &result["release"];
        ensure!(
            proof["restoreId"] == id
                && proof["normalReceiptSha256"] == params["receiptSha256"]
                && proof["state"] == "GUARDED_RELEASE_COMMITTED",
            "UNKNOWN: inspect original release {id}"
        );
    } else {
        let proof = &result["originalApplication"];
        ensure!(
            proof["restoreId"] == id
                && proof["receiptSha256"] == params["receiptSha256"]
                && result["ordinaryWritesReleased"] == false,
            "missing original Main health proof"
        );
    }
    Ok(result)
}
pub fn dispatch(desc: &Json, action: &str, args: &[String]) -> Result<Json> {
    match action {
        "snapshot-inventory" if args.is_empty() => {
            let v = request(
                desc,
                "recovery.snapshot.inventory",
                &json!({}),
                None,
                65536,
                false,
            )?;
            keys(
                &v,
                &[
                    "snapshotInventory",
                    "coreBindingSha256",
                    "kuraRecoveryVerified",
                ],
            )?;
            ensure!(
                v["kuraRecoveryVerified"] == false && v["snapshotInventory"].is_object(),
                "snapshot inventory proof missing"
            );
            Ok(v)
        }
        "validate-snapshot" | "stage-recovery-input" => {
            upload(desc, args, action == "stage-recovery-input")
        }
        "recovery-main-health"
        | "recovery-main-guarded-health"
        | "recovery-main-guarded-release" => health(desc, action, args),
        _ => main_job(desc, action, args),
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn guarded_request_preserves_every_component_and_check() {
        let request = format!(
            "--restore-id rec-{} --normal-sha256={} --check-id c --component-pid a --component-pid=b --allow-self-pid z",
            new_id(),
            sha("proof")
        );
        let args = request
            .split_whitespace()
            .map(String::from)
            .collect::<Vec<_>>();
        let v = health_parameters("recovery-main-guarded-release", &args).unwrap();
        assert_eq!(v["componentPids"], json!(["a", "b"]));
        assert_eq!(v["additionalSelfPids"], json!(["z"]));
        assert!(health_parameters("recovery-main-health", &args).is_err());
        for id in ["-1", "01", "+1", "9223372036854775808", " "] {
            assert!(snapshot_number(id).is_err())
        }
    }
    #[test]
    fn mismatched_or_unbounded_uploads_are_refused() {
        let temp = tempfile::NamedTempFile::new().unwrap();
        let path = temp.path().to_str().unwrap();
        assert!(payload(path, &sha("")).is_err());
        fs::write(path, b"original").unwrap();
        assert!(payload(path, &sha("different")).is_err());
        payload(path, &sha("original")).unwrap();
        temp.as_file().set_len(MAX as u64 + 1).unwrap();
        assert!(payload(path, &sha("original")).is_err());
    }
}
