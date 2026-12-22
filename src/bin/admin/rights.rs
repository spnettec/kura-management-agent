// SPDX-License-Identifier: EPL-2.0
//! The non-root publisher returns ten read-only file descriptors in fixed
//! order. The root relay validates their metadata only, never key contents.
use super::{common::*, grant};
#[path = "../../enrollment/reader/wire.rs"]
mod wire;
use std::{
    collections::BTreeSet,
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::fs::{FileExt, FileTypeExt},
    },
    time::Instant,
};
use wire::{FILES, receive_bytes};
const INPUT: &str = "/run/kura-enrollment-stage-input";
const GRANT: &str = "/run/kura-enrollment-relay-grant.json";

pub fn peer(s: &UnixStream) -> Result<libc::ucred> {
    let mut cred = std::mem::MaybeUninit::<libc::ucred>::uninit();
    let mut size = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: kernel fills the requested fixed-size credentials.
    let code = unsafe {
        libc::getsockopt(
            s.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            cred.as_mut_ptr().cast(),
            &mut size,
        )
    };
    ensure!(
        code == 0 && size as usize == std::mem::size_of::<libc::ucred>(),
        "invalid Unix peer"
    );
    Ok(unsafe { cred.assume_init() })
}
pub fn accepted(seconds: u64) -> Result<UnixStream> {
    // SAFETY: duplicate fd 0 rather than taking ownership of stdin.
    let fd = unsafe { libc::fcntl(0, libc::F_DUPFD_CLOEXEC, 3) };
    ensure!(fd >= 0, "socket-activated service required");
    let stream = unsafe { UnixStream::from_raw_fd(fd) };
    let mut kind: libc::c_int = 0;
    let mut size = std::mem::size_of_val(&kind) as libc::socklen_t;
    ensure!(
        unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_TYPE,
                (&mut kind as *mut libc::c_int).cast(),
                &mut size,
            )
        } == 0
            && kind == libc::SOCK_STREAM,
        "Unix stream required"
    );
    stream.peer_addr()?;
    socket_timeout(&stream, seconds)?;
    Ok(stream)
}
pub fn parents(p: &Path) -> Result<()> {
    for ancestor in p.ancestors().skip(1) {
        let m = fs::symlink_metadata(ancestor)?;
        ensure!(
            m.is_dir() && m.uid() == 0 && m.mode() & 0o022 == 0,
            "unsafe endpoint ancestry"
        );
    }
    Ok(())
}
fn request(s: &UnixStream) -> Result<Json> {
    let mut rights = vec![];
    let mut buf = [0; 4097];
    let mut len = 0;
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let n = receive_bytes(s, &mut buf[len..], &mut rights, deadline)?;
        len += n;
        ensure!(
            n != 0 && len <= 4096 && rights.is_empty(),
            "invalid stage request"
        );
        if buf[..len].contains(&b'\n') {
            break;
        }
    }
    ensure!(
        buf[len - 1] == b'\n' && !buf[..len - 1].contains(&b'\n'),
        "ambiguous request"
    );
    let req = decode(&buf[..len])?;
    keys(&req, &["version", "requestId", "stageSha256"])?;
    uuid(field(&req, "requestId")?)?;
    ensure!(
        req["version"] == 1 && digest(field(&req, "stageSha256")?),
        "invalid request"
    );
    Ok(req)
}
fn send(mut s: &UnixStream, value: &Json, files: &[File]) -> Result<()> {
    let raw = serde_json::to_vec(value)?;
    ensure!(raw.len() <= 4096, "record too large");
    let mut bytes = frame(&raw)?;
    if files.is_empty() {
        s.write_all(&bytes)?;
        return Ok(());
    }
    ensure!(files.len() == FILES.len(), "incomplete descriptor set");
    let rights: Vec<_> = files.iter().map(AsRawFd::as_raw_fd).collect();
    let len = std::mem::size_of_val(rights.as_slice()) as u32;
    let space = unsafe { libc::CMSG_SPACE(len) } as usize;
    let mut control = vec![0usize; space.div_ceil(std::mem::size_of::<usize>())];
    let mut iov = libc::iovec {
        iov_base: bytes.as_mut_ptr().cast(),
        iov_len: bytes.len(),
    };
    // SAFETY: message, payload, control and descriptor owners remain alive
    // through sendmsg. The buffer is CMSG_SPACE-sized and machine-word aligned.
    let n = unsafe {
        let mut m: libc::msghdr = std::mem::zeroed();
        m.msg_iov = &mut iov;
        m.msg_iovlen = 1;
        m.msg_control = control.as_mut_ptr().cast();
        m.msg_controllen = space;
        let h = libc::CMSG_FIRSTHDR(&m);
        ensure!(!h.is_null(), "no rights header");
        (*h).cmsg_len = libc::CMSG_LEN(len) as _;
        (*h).cmsg_level = libc::SOL_SOCKET;
        (*h).cmsg_type = libc::SCM_RIGHTS;
        std::ptr::copy_nonoverlapping(
            rights.as_ptr().cast::<u8>(),
            libc::CMSG_DATA(h),
            len as usize,
        );
        libc::sendmsg(s.as_raw_fd(), &m, libc::MSG_NOSIGNAL)
    };
    ensure!(
        n > 0 && n as usize <= bytes.len(),
        "failed to send descriptors"
    );
    s.write_all(&bytes[n as usize..])?;
    Ok(())
}
fn at(parent: Option<&File>, name: &str, directory: bool) -> Result<File> {
    let flags = libc::O_RDONLY
        | libc::O_CLOEXEC
        | libc::O_NOFOLLOW
        | libc::O_NOATIME
        | if directory {
            libc::O_DIRECTORY
        } else {
            libc::O_NONBLOCK
        };
    let name = std::ffi::CString::new(name)?;
    let fd = unsafe {
        libc::openat(
            parent.map_or(libc::AT_FDCWD, AsRawFd::as_raw_fd),
            name.as_ptr(),
            flags,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}
fn dir(parent: Option<&File>, name: &str, uid: u32, expected: &[&str]) -> Result<File> {
    let f = at(parent, name, true)?;
    let m = f.metadata()?;
    ensure!(m.uid() == uid && m.mode() & 0o7777 == 0o700, "unsafe stage");
    if !expected.is_empty() {
        // Enumerate the opened directory, not a path that may have moved.
        let mut names = BTreeSet::new();
        for entry in fs::read_dir(format!("/proc/self/fd/{}", f.as_raw_fd()))? {
            names.insert(
                entry?
                    .file_name()
                    .into_string()
                    .map_err(|_| anyhow::anyhow!("unknown stage file"))?,
            );
        }
        ensure!(
            names.len() == expected.len() && expected.iter().all(|n| names.contains(*n)),
            "unexpected stage contents"
        );
    }
    Ok(f)
}
fn validate(f: &File, uid: u32, limit: u64) -> Result<fs::Metadata> {
    let m = f.metadata()?;
    let flags = unsafe { libc::fcntl(f.as_raw_fd(), libc::F_GETFL) };
    let fd_flags = unsafe { libc::fcntl(f.as_raw_fd(), libc::F_GETFD) };
    ensure!(
        m.is_file()
            && m.uid() == uid
            && m.mode() & 0o7777 == 0o600
            && m.nlink() == 1
            && m.len() <= limit
            && flags >= 0
            && flags & libc::O_ACCMODE == libc::O_RDONLY
            && flags & libc::O_PATH == 0
            && fd_flags >= 0
            && fd_flags & libc::FD_CLOEXEC != 0,
        "invalid stage descriptor"
    );
    Ok(m)
}
fn file_names() -> Vec<&'static str> {
    FILES.iter().map(|(name, _)| *name).collect()
}
fn publish_stage(root: &str, req: &Json, uid: u32) -> Result<(Json, Vec<File>)> {
    let id = uuid(field(req, "requestId")?)?;
    let digest = field(req, "stageSha256")?;
    let source = dir(None, root, uid, &[])?;
    let stage = dir(
        Some(&source),
        id,
        uid,
        &[
            "private.pk8",
            "public.der",
            "request.pem",
            "gateway.id",
            "complete",
            "certificates",
        ],
    )?;
    let certs = dir(
        Some(&stage),
        "certificates",
        uid,
        &[
            "client-chain.pem",
            "issuer-ca.pem",
            "console-ca.pem",
            "manifest.json",
            "complete",
        ],
    )?;
    let mut files = vec![];
    let mut before = vec![];
    for (name, limit) in FILES {
        let (parent, base) = name
            .split_once('/')
            .map_or((&stage, name), |(_, base)| (&certs, base));
        let f = at(Some(parent), base, false)?;
        let m = validate(&f, uid, limit)?;
        if matches!(
            name,
            "complete" | "certificates/manifest.json" | "certificates/complete"
        ) {
            let mut buffer = vec![0; m.len() as usize];
            f.read_exact_at(&mut buffer, 0)?;
            ensure!(
                match name {
                    "complete" => buffer == b"kura.remote.identity.v1\n",
                    "certificates/complete" => buffer == format!("{digest}\n").as_bytes(),
                    _ => sha(buffer) == digest,
                },
                "uncommitted stage"
            );
        }
        before.push(stamp(&m));
        files.push(f);
    }
    for (f, st) in files.iter().zip(before) {
        ensure!(stamp(&f.metadata()?) == st, "stage changed")
    }
    Ok((
        json!({"version":1,"ok":true,"requestId":id,"stageSha256":digest,"sourceUid":uid,"files":file_names()}),
        files,
    ))
}
fn receive(s: &UnixStream, req: &Json, uid: u32) -> Result<(Json, Vec<File>)> {
    let mut fds: Vec<OwnedFd> = vec![];
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut exact = |mut buf: &mut [u8]| -> Result<()> {
        while !buf.is_empty() {
            let n = receive_bytes(s, buf, &mut fds, deadline)?;
            ensure!(n > 0, "truncated stage");
            buf = &mut buf[n..];
        }
        Ok(())
    };
    let mut len = [0; 4];
    exact(&mut len)?;
    let n = u32::from_be_bytes(len) as usize;
    ensure!((1..=4096).contains(&n), "invalid response size");
    let mut raw = vec![0; n];
    exact(&mut raw)?;
    ensure!(
        receive_bytes(s, &mut [0; 1], &mut fds, deadline)? == 0,
        "trailing stage data"
    );
    let v = decode(raw)?;
    ensure!(
        v == json!({"version":1,"ok":true,"requestId":req["requestId"],"stageSha256":req["stageSha256"],"sourceUid":uid,"files":file_names()})
            && fds.len() == FILES.len(),
        "stage binding mismatch"
    );
    let mut unique = BTreeSet::new();
    let mut files = vec![];
    for (fd, (_, limit)) in fds.into_iter().zip(FILES) {
        let f = File::from(fd);
        let m = validate(&f, uid, limit)?;
        ensure!(unique.insert((m.dev(), m.ino())), "duplicate file");
        files.push(f);
    }
    Ok((v, files))
}
fn relay(s: &UnixStream) -> Result<()> {
    let g = grant::relay(&root_bytes(GRANT, 0o600, 4096)?)?;
    let p = peer(s)?;
    ensure!(
        g["agentUid"] == p.uid && g["agentGid"] == p.gid,
        "relay peer refused"
    );
    let req = request(s)?;
    let path = Path::new(grant::UPSTREAM);
    parents(path)?;
    let m = fs::symlink_metadata(path)?;
    ensure!(
        m.file_type().is_socket()
            && m.uid() == 0
            && m.gid() == 0
            && m.mode() & 0o7777 == 0o600
            && m.nlink() == 1,
        "unexpected publisher"
    );
    let mut upstream = UnixStream::connect(path)?;
    socket_timeout(&upstream, 5)?;
    ensure!(peer(&upstream)?.uid == 0, "unexpected publisher owner");
    upstream.write_all(&line(&req)?)?;
    upstream.shutdown(std::net::Shutdown::Write)?;
    let (v, files) = receive(&upstream, &req, grant::uid(&g, "sourceUid")?)?;
    send(s, &v, &files)
}
fn reader(s: &UnixStream) -> Result<()> {
    let uid = unsafe { libc::geteuid() };
    ensure!(
        uid != 0 && peer(s)?.uid == 0,
        "publisher requires unprivileged user and privileged peer"
    );
    let req = request(s)?;
    let (v, files) = publish_stage(INPUT, &req, uid)?;
    send(s, &v, &files)
}
pub fn serve(is_relay: bool) -> Result<()> {
    let s = accepted(5)?;
    let result = if is_relay { relay(&s) } else { reader(&s) };
    if result.is_err() {
        let _ = send(&s, &json!({"version":1,"ok":false,"code":"REFUSED"}), &[]);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    fn stage() -> (tempfile::TempDir, PathBuf, Json, u32) {
        let temp = tempfile::tempdir().unwrap();
        let uid = unsafe { libc::geteuid() };
        let gid = unsafe { libc::getegid() };
        fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let id = new_id();
        let slot = temp.path().join(&id);
        for p in [&slot, &slot.join("certificates")] {
            directory(p, uid, gid, 0o700).unwrap();
        }
        let digest = sha("manifest");
        for (name, _) in FILES {
            let val = match name {
                "complete" => "kura.remote.identity.v1\n".into(),
                "certificates/manifest.json" => "manifest".into(),
                "certificates/complete" => format!("{digest}\n"),
                _ => "only-in-file".into(),
            };
            publish(slot.join(name), val, uid, gid, 0o600, false).unwrap();
        }
        (
            temp,
            slot,
            json!({"version":1,"requestId":id,"stageSha256":digest}),
            uid,
        )
    }
    #[test]
    fn stage_metadata_and_readonly_rights_round_trip() {
        let (temp, slot, req, uid) = stage();
        let (header, files) = publish_stage(temp.path().to_str().unwrap(), &req, uid).unwrap();
        let (s, t) = UnixStream::pair().unwrap();
        send(&s, &header, &files).unwrap();
        drop(s);
        let (value, mut desc) = receive(&t, &req, uid).unwrap();
        assert_eq!(desc.len(), 10);
        assert!(!value.to_string().contains("only-in-file"));
        for (f, (name, _)) in desc.iter_mut().zip(FILES) {
            let mut buf = vec![];
            f.read_to_end(&mut buf).unwrap();
            assert_eq!(buf, fs::read(slot.join(name)).unwrap());
            assert!(f.write_all(b"damage").is_err());
        }
    }
    #[test]
    fn unexpected_stage_contents_and_permissions_are_refused() {
        let (temp, slot, req, uid) = stage();
        let root = temp.path().to_str().unwrap();
        let refuses = || assert!(publish_stage(root, &req, uid).is_err());
        let key = slot.join("private.pk8");
        let alias = temp.path().join("saved");
        fs::hard_link(&key, &alias).unwrap();
        refuses();
        fs::remove_file(&alias).unwrap();
        fs::rename(&key, &alias).unwrap();
        std::os::unix::fs::symlink(&alias, &key).unwrap();
        refuses();
        fs::remove_file(&key).unwrap();
        fs::rename(&alias, &key).unwrap();
        fs::set_permissions(&key, fs::Permissions::from_mode(0o640)).unwrap();
        refuses();
        fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(slot.join("unknown"), b"x").unwrap();
        refuses();
        fs::remove_file(slot.join("unknown")).unwrap();
        fs::write(&key, vec![0; 16385]).unwrap();
        refuses();
        fs::write(&key, b"ok").unwrap();
        fs::write(slot.join("certificates/complete"), b"uncommitted").unwrap();
        refuses();
        fs::rename(&slot, &alias).unwrap();
        std::os::unix::fs::symlink(&alias, &slot).unwrap();
        refuses();
    }
    #[test]
    fn duplicate_ancillary_and_control_data_are_refused() {
        let (temp, _slot, req, uid) = stage();
        let (hdr, mut files) = publish_stage(temp.path().to_str().unwrap(), &req, uid).unwrap();
        let (s, t) = UnixStream::pair().unwrap();
        files[0] = files[1].try_clone().unwrap();
        send(&s, &hdr, &files).unwrap();
        drop(s);
        assert!(receive(&t, &req, uid).is_err());
        let (s, t) = UnixStream::pair().unwrap();
        send(&s, &req, &files).unwrap();
        drop(s);
        assert!(request(&t).is_err());
        for bytes in [line(&json!({"version":true,"requestId":req["requestId"],"stageSha256":req["stageSha256"]})).unwrap(),
     line(&json!({"version":1,"requestId":"../","stageSha256":req["stageSha256"]})).unwrap(),
     b"{}\n{}\n".to_vec(),vec![b'a';4097],b"{\"version\":1,\"version\":1}\n".to_vec()]{
        let (mut s,t)=UnixStream::pair().unwrap();s.write_all(&bytes).unwrap();drop(s);
        assert!(request(&t).is_err());
    }
    }
}
