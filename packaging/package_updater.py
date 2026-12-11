#!/usr/bin/env python3
"""Root-owned systemd socket helper for installing verified YOFC Kura .deb packages.

Protocol over fd 0 (AF_UNIX stream socket):
- Request: single UTF-8 JSON line (<= 4096 bytes)
  {"action": "install-deb", "path": "/var/lib/kura-management-agent-runtime/staged-<uuid>.deb", "sha256": "<64 hex>", "sizeBytes": <int>}
- Response: single UTF-8 JSON line
  {"installed": true, "package": "...", "version": "...", "architecture": "...", "sha256": "..."}
  or {"error": "INVALID_ARGUMENT|FORBIDDEN|NOT_FOUND|RESOURCE_EXHAUSTED|INTERNAL", "detail": "..."}
"""
import hashlib
import json
import os
import pwd
import re
import socket
import stat
import struct
import subprocess
import sys
from pathlib import Path

STAGING_DIR = Path("/var/lib/kura-management-agent-runtime")
MAX_DEB_BYTES = 256 * 1024 * 1024
ALLOWED_PACKAGES = frozenset({
    "kura-core",
    "kura-networking",
    "kura-management-agent",
    "kura-management-ui",
    "kura-deployment",
    "kura-wires",
    "kura-artemis",
    "kura-camel",
    "kura-cloud",
    "kura-container",
    "kura-opcua",
    "kura-position",
    "kura-triton",
    "kura-yofc-runtime",
    "kura-firewall-only",
})
STAGED_NAME_RE = re.compile(r"^staged-[0-9a-f-]{36}\.deb$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


def send_reply(sock: socket.socket, payload: dict) -> None:
    raw = (json.dumps(payload, separators=(",", ":")) + "\n").encode("utf-8")
    sock.sendall(raw)


def verify_peer(sock: socket.socket) -> None:
    cred = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    _pid, uid, _gid = struct.unpack("3i", cred)
    allowed_uids = {0}
    try:
        allowed_uids.add(pwd.getpwnam("kura-management-agent").pw_uid)
    except KeyError:
        pass
    if uid not in allowed_uids:
        raise PermissionError("FORBIDDEN")


def read_request(sock: socket.socket) -> dict:
    buf = bytearray()
    while len(buf) < 4096:
        chunk = sock.recv(4096 - len(buf))
        if not chunk:
            break
        buf.extend(chunk)
        if b"\n" in chunk:
            break
    line = bytes(buf).split(b"\n", 1)[0]
    data = json.loads(line.decode("utf-8"))
    if not isinstance(data, dict):
        raise ValueError("INVALID_ARGUMENT")
    return data


def safe_unlink(path: Path) -> None:
    try:
        path.unlink()
    except OSError:
        pass


def handle_install(req: dict) -> dict:
    if req.get("action") != "install-deb":
        return {"error": "INVALID_ARGUMENT"}
    raw_path = req.get("path")
    expected_sha = req.get("sha256")
    expected_size = req.get("sizeBytes")
    if (
        not isinstance(raw_path, str)
        or not isinstance(expected_sha, str)
        or not SHA256_RE.fullmatch(expected_sha)
        or not isinstance(expected_size, int)
        or isinstance(expected_size, bool)
        or expected_size <= 0
        or expected_size > MAX_DEB_BYTES
    ):
        return {"error": "INVALID_ARGUMENT"}

    candidate = Path(raw_path)
    if candidate.parent != STAGING_DIR or not STAGED_NAME_RE.fullmatch(candidate.name):
        return {"error": "FORBIDDEN"}

    try:
        fd = os.open(str(candidate), os.O_RDONLY | os.O_NOFOLLOW)
    except FileNotFoundError:
        return {"error": "NOT_FOUND"}
    except OSError:
        return {"error": "FORBIDDEN"}

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return {"error": "FORBIDDEN"}
        if st.st_size != expected_size or st.st_size > MAX_DEB_BYTES:
            return {"error": "INVALID_ARGUMENT"}
        hasher = hashlib.sha256()
        first = True
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            while True:
                chunk = fh.read(256 * 1024)
                if not chunk:
                    break
                if first:
                    if len(chunk) < 8 or chunk[:8] != b"!<arch>\n":
                        return {"error": "INVALID_ARGUMENT"}
                    first = False
                hasher.update(chunk)
        actual_sha = hasher.hexdigest()
        if actual_sha != expected_sha:
            return {"error": "INVALID_ARGUMENT"}

        meta = subprocess.run(
            ["/usr/bin/dpkg-deb", "-f", str(candidate), "Package", "Version", "Architecture"],
            check=False,
            capture_output=True,
            text=True,
            timeout=30,
        )
        if meta.returncode != 0:
            return {"error": "INVALID_ARGUMENT"}
        fields = {}
        for line in meta.stdout.splitlines():
            if ":" in line:
                k, v = line.split(":", 1)
                fields[k.strip()] = v.strip()
        pkg = fields.get("Package", "")
        ver = fields.get("Version", "")
        arch = fields.get("Architecture", "")
        if pkg not in ALLOWED_PACKAGES or not ver:
            return {"error": "FORBIDDEN", "detail": f"package not allowed: {pkg}"}

        env = os.environ.copy()
        env["DEBIAN_FRONTEND"] = "noninteractive"
        env["PATH"] = "/usr/sbin:/usr/bin:/sbin:/bin"
        install = subprocess.run(
            ["/usr/bin/dpkg", "--install", "--force-confold", str(candidate)],
            check=False,
            capture_output=True,
            text=True,
            env=env,
            timeout=240,
        )
        if install.returncode != 0:
            return {
                "error": "INTERNAL",
                "detail": (install.stderr or install.stdout or "dpkg failed")[-512:],
            }
        return {
            "installed": True,
            "package": pkg,
            "version": ver,
            "architecture": arch,
            "sha256": actual_sha,
        }
    finally:
        if fd >= 0:
            os.close(fd)
        safe_unlink(candidate)


def main() -> int:
    sock = socket.socket(fileno=0)
    try:
        sock.settimeout(15.0)
        verify_peer(sock)
        req = read_request(sock)
        reply = handle_install(req)
        send_reply(sock, reply)
        return 0
    except PermissionError:
        send_reply(sock, {"error": "FORBIDDEN"})
        return 0
    except Exception:
        try:
            send_reply(sock, {"error": "INVALID_ARGUMENT"})
        except OSError:
            pass
        return 0
    finally:
        try:
            sock.close()
        except OSError:
            pass


if __name__ == "__main__":
    sys.exit(main())
