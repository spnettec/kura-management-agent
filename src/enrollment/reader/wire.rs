// SPDX-License-Identifier: EPL-2.0
//! Wire constants and Linux ancillary ownership shared by both processes.
//! The relay can validate descriptors without reading private key contents.
pub(crate) const FILES: [(&str, u64); 10] = [
    ("private.pk8", 16384),
    ("public.der", 16384),
    ("request.pem", 16384),
    ("gateway.id", 128),
    ("complete", 64),
    ("certificates/client-chain.pem", 65536),
    ("certificates/issuer-ca.pem", 65536),
    ("certificates/console-ca.pem", 65536),
    ("certificates/manifest.json", 16384),
    ("certificates/complete", 65),
];

#[cfg(target_os = "linux")]
use {
    anyhow::{Result, ensure},
    std::{
        os::{
            fd::{AsRawFd, FromRawFd, OwnedFd},
            unix::net::UnixStream,
        },
        time::Instant,
    },
};

#[cfg(target_os = "linux")]
pub(crate) fn receive_bytes(
    stream: &UnixStream,
    bytes: &mut [u8],
    fds: &mut Vec<OwnedFd>,
    deadline: Instant,
) -> Result<usize> {
    let remaining = deadline
        .checked_duration_since(Instant::now())
        .ok_or_else(|| anyhow::anyhow!("UNAVAILABLE: enrollment response deadline"))?;
    ensure!(
        !remaining.is_zero(),
        "UNAVAILABLE: enrollment response deadline"
    );
    stream.set_read_timeout(Some(remaining))?;
    let size = unsafe { libc::CMSG_SPACE((16 * std::mem::size_of::<libc::c_int>()) as _) } as usize;
    let mut control = vec![0usize; size.div_ceil(std::mem::size_of::<usize>())];
    let mut vector = libc::iovec {
        iov_base: bytes.as_mut_ptr().cast(),
        iov_len: bytes.len(),
    };
    let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
    message.msg_iov = &mut vector;
    message.msg_iovlen = 1;
    message.msg_control = control.as_mut_ptr().cast();
    message.msg_controllen = size as _;
    let received =
        unsafe { libc::recvmsg(stream.as_raw_fd(), &mut message, libc::MSG_CMSG_CLOEXEC) };
    ensure!(
        received >= 0,
        "UNAVAILABLE: enrollment response interrupted"
    );
    let mut unexpected = false;
    unsafe {
        let mut header = libc::CMSG_FIRSTHDR(&message);
        while !header.is_null() {
            let base = libc::CMSG_LEN(0) as usize;
            let length = (*header).cmsg_len as usize;
            if (*header).cmsg_level == libc::SOL_SOCKET
                && (*header).cmsg_type == libc::SCM_RIGHTS
                && length >= base
            {
                let count = (length - base) / std::mem::size_of::<libc::c_int>();
                unexpected |= !(length - base).is_multiple_of(std::mem::size_of::<libc::c_int>());
                for index in 0..count {
                    let raw = std::ptr::read_unaligned(
                        libc::CMSG_DATA(header).cast::<libc::c_int>().add(index),
                    );
                    fds.push(OwnedFd::from_raw_fd(raw));
                }
            } else {
                unexpected = true;
            }
            header = libc::CMSG_NXTHDR(&message, header);
        }
    }
    // Adopt/close delivered rights even when the kernel reports truncation.
    ensure!(
        !unexpected
            && message.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) == 0
            && fds.len() <= FILES.len(),
        "PROTOCOL_MISMATCH: enrollment ancillary data"
    );
    Ok(received as usize)
}
