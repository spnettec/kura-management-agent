#!/usr/bin/env python3
"""Root-owned Kura module management over the Agent's local systemd socket.

Accept one JSON line (at most 4096 bytes). Inventory and removal need no file.
Every explicit change names an allowed module and pins its observed version.
Legacy install-deb is kept for pre-management clients.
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
import tempfile
import fcntl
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


MODULES = ALLOWED_PACKAGES - {'kura-management-agent'}
ENV = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C', 'DEBIAN_FRONTEND': 'noninteractive'}


def run(*args, timeout=15):
    return subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True, text=True,
                          errors='replace', env=ENV, timeout=timeout, check=False)


def inventory():
    query = run('/usr/bin/dpkg-query', '-W', '-f=${Package}\t${Version}\t${db:Status-Status}\n')
    if query.returncode:
        raise RuntimeError('Cannot inspect installed packages')
    items = {}
    for line in query.stdout.splitlines():
        name, version, state = line.split('\t')
        if name in MODULES and state not in ('not-installed', 'config-files'):
            items[name] = {'package': name, 'version': version, 'state': state}
    return items


def checked_copy(req, destination):
    raw, sha, size = req.get('path'), req.get('sha256'), req.get('sizeBytes')
    if (not isinstance(raw, str) or not isinstance(sha, str) or not SHA256_RE.fullmatch(sha)
            or type(size) is not int or not 0 < size <= MAX_DEB_BYTES):
        raise ValueError('Invalid artifact')
    candidate = Path(raw)
    if candidate.parent != STAGING_DIR or not STAGED_NAME_RE.fullmatch(candidate.name):
        raise PermissionError('Invalid staging path')
    # Only dpkg the immutable root-owned copy, never reopen an Agent-controlled path.
    fd = os.open(candidate, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as source, destination.open('xb') as output:
        meta = os.fstat(source.fileno())
        if not stat.S_ISREG(meta.st_mode) or meta.st_nlink != 1 or meta.st_size != size:
            raise ValueError('Invalid artifact layout')
        digest = hashlib.sha256()
        remaining = size
        while remaining:
            chunk = source.read(min(remaining, 262144))
            if not chunk or (remaining == size and not chunk.startswith(b'!<arch>\n')):
                raise ValueError('Invalid artifact')
            remaining -= len(chunk)
            digest.update(chunk)
            output.write(chunk)
        if source.read(1) or digest.hexdigest() != sha:
            raise ValueError('Invalid digest')


def inspect_deb(path):
    meta = run('/usr/bin/dpkg-deb', '-f', str(path), 'Package', 'Version', 'Architecture')
    if meta.returncode:
        raise ValueError('Invalid metadata')
    fields = dict(line.split(': ', 1) for line in meta.stdout.splitlines() if ': ' in line)
    pkg, ver, arch = fields.get('Package'), fields.get('Version'), fields.get('Architecture')
    if pkg not in ALLOWED_PACKAGES or not ver:
        raise PermissionError('Unsupported package')
    if arch not in ('all', run('/usr/bin/dpkg', '--print-architecture').stdout.strip()):
        raise ValueError('Wrong architecture')
    return pkg, ver, arch


def allowed_version(action, installed, target):
    if action == 'install':
        return installed is None
    if action == 'reinstall':
        return installed == target
    if action == 'upgrade':
        return installed and run('/usr/bin/dpkg', '--compare-versions', target, 'gt', installed).returncode == 0
    return action == 'install-deb' and (not installed or
        run('/usr/bin/dpkg', '--compare-versions', target, 'ge', installed).returncode == 0)


def handle_install(req):
    action = req.get('action')
    if action not in ('inventory', 'remove', 'install', 'upgrade', 'reinstall', 'install-deb'):
        return {'error': 'INVALID_ARGUMENT'}
    items = inventory()
    if action == 'inventory':
        return {'packages': list(items.values())}
    pkg = req.get('package')
    if action != 'install-deb':
        if pkg not in MODULES:
            return {'error': 'FORBIDDEN'}
        item = items.get(pkg)
        if (item or {}).get('version', '') != req.get('expectedVersion') or (item and item['state'] != 'installed'):
            return {'error': 'CONFLICT'}
    if action == 'remove':
        if not item:
            return {'error': 'NOT_FOUND'}
        # Never cascade into other packages or purge configuration.
        if run('/usr/bin/dpkg', '--no-act', '--remove', pkg).returncode:
            return {'error': 'CONFLICT'}
        if run('/usr/bin/dpkg', '--remove', pkg, timeout=220).returncode or pkg in inventory():
            return {'error': 'CONFLICT'}
        return {'removed': True, 'package': pkg, 'version': item['version'], 'action': action}
    with tempfile.TemporaryDirectory(prefix='yofc-deb-', dir='/var/tmp') as root:
        path = Path(root) / 'payload.deb'
        checked_copy(req, path)
        name, ver, arch = inspect_deb(path)
        if name == AGENT:
            return {'error': 'FORBIDDEN'}
        if action != 'install-deb' and name != pkg:
            return {'error': 'FORBIDDEN'}
        before = items.get(name, {}).get('version')
        if not allowed_version(action, before, ver):
            return {'error': 'CONFLICT'}
        if before is None and name != 'kura-management-agent':
            # First install resolves missing system dependencies. Never accept removals.
            command = ['/usr/bin/apt-get', '-y', '--no-remove', '--no-install-recommends',
                       '-o', 'Dpkg::Options::=--force-confold', 'install', str(path)]
        else:
            command = ['/usr/bin/dpkg', '--install', '--force-confold', str(path)]
        if run(*command, timeout=225).returncode:
            return {'error': 'INTERNAL'}
        if name != 'kura-management-agent':
            after = inventory().get(name, {})
            if after.get('version') != ver or after.get('state') != 'installed':
                return {'error': 'OUTCOME_UNKNOWN'}
        result = {'installed': True, 'package': name, 'action': action, 'version': ver,
                  'architecture': arch, 'sha256': req['sha256']}
        if name == 'kura-core' and not before:
            result['serviceActive'] = run('/usr/bin/systemctl', 'start', 'kura.service', timeout=30).returncode == 0
        return result



# Self-upgrade runs in the existing socket-activated root helper. Its lifetime
# is independent of the non-root Agent, including while dpkg replaces it.
CONFIG = Path('/etc/yofc-gateway')
PAIR = Path('/etc/yofc-agent-pair')
ADMIN = Path('/var/lib/kura-management-agent-admin')
AGENT = 'kura-management-agent'
UNIT = 'kura-management-agent-v2.service'
CORE = 'kura.service'
PENDING = ADMIN / '.source-update-pending.json'
RECEIPT = CONFIG / 'agent-update.json'
UPDATE_KEY = CONFIG / 'agent-update.pem'


def installed_agent():
    result = run('/usr/bin/dpkg-query', '-W', '-f=${db:Status-Status} ${Version} ${Architecture}', AGENT)
    if result.returncode or not result.stdout.startswith('installed '):
        raise RuntimeError('Agent package not configured')
    _, version, arch = result.stdout.strip().split()
    return version, arch


def agent_info():
    version, arch = installed_agent()
    ready = (UPDATE_KEY.is_file() and (CONFIG / 'origin').is_file() and
             (PAIR / 'pair.json').is_file() and not PENDING.exists())
    return dict(version=version, architecture=arch, ready=ready,
                receipt=json.loads(RECEIPT.read_text()) if RECEIPT.is_file() else None)


def update_record(op, state, error=''):
    data = dict(id=op, state=state, error=error)
    with tempfile.NamedTemporaryFile(dir=CONFIG, mode='w', delete=False) as f:
        json.dump(data, f)
        f.flush()
        os.fsync(f.fileno())
    os.replace(f.name, RECEIPT)
    return data


def same_owner(req):
    pair = json.loads((PAIR / 'pair.json').read_text())
    switch = json.loads((STAGING_DIR / 'remote-management.json').read_text())
    return (pair['gateway'] == req['gateway'] and pair['endpoint'] == req['endpoint']
            and switch['enabled'] is True and switch['revision'] == req['revision'])


def fetch_release(req, folder):
    origin = (CONFIG / 'origin').read_text().strip()
    if not re.fullmatch(r'https://(?:[a-zA-Z0-9.-]+|\[[0-9a-fA-F:]+\])(?::[0-9]+)?', origin):
        raise PermissionError('Untrusted origin')
    deb = folder / 'agent.deb'
    sig = folder / 'agent.sig'
    for path, limit in ((sig, 4096), (deb, 64 * 1024 * 1024)):
        response = run('/usr/bin/curl', '-qfsS', '--proto', '=https', '--noproxy', '*',
                       '--cacert', str(PAIR / 'ca.pem'), '--max-filesize', str(limit),
                       '--connect-timeout', '10', '--max-time', '60', '-o', str(path),
                       origin + '/installer/' + path.name, timeout=65)
        if response.returncode or not 0 < path.stat().st_size <= limit:
            raise RuntimeError('Release unavailable')
        # The native maintenance controller requires root:root 0600,
        # independently of the socket service's umask.
        path.chmod(0o600)
    with deb.open('rb') as f:
        hasher = hashlib.sha256()
        for chunk in iter(lambda: f.read(262144), b''):
            hasher.update(chunk)
        digest = hasher.hexdigest()
    if digest != req['sha256'] or run('/usr/bin/openssl', 'dgst', '-sha256', '-verify',
                                     str(UPDATE_KEY), '-signature', str(sig), str(deb)).returncode:
        raise PermissionError('Invalid release signature or digest')
    name, target, arch = inspect_deb(deb)
    before, native = installed_agent()
    if (name != AGENT or arch != native or target != req['target'] or before != req['expected']
            or not allowed_version('upgrade', before, target)):
        raise PermissionError('Version or architecture mismatch')
    return deb


def checked(*cmd, timeout=30):
    result = run(*cmd, timeout=timeout)
    if result.returncode:
        print(f'{cmd[0]} failed ({result.returncode}): {result.stderr[-500:]}', file=sys.stderr)
        raise RuntimeError('Agent maintenance step failed')


def agent_upgrade(req):
    import uuid
    op = req['id']
    if str(uuid.UUID(op)) != op or not SHA256_RE.fullmatch(req['sha256']):
        raise ValueError('Invalid update')
    if PENDING.exists() or not same_owner(req):
        return {'error': 'CONFLICT'}
    if RECEIPT.exists():
        previous = json.loads(RECEIPT.read_text())
        if previous['id'] == op:
            return previous
    folder = Path(tempfile.mkdtemp(prefix='yofc-agent-update-', dir='/var/lib'))
    reason = 'DOWNLOAD'
    try:
        deb = fetch_release(req, folder)
        reason = 'PREPARE'
        incoming = folder / 'incoming'
        checked('/usr/bin/dpkg-deb', '-x', str(deb), str(incoming))
        setup = incoming / 'usr/lib/kura-management-agent/runtime_setup.py'
        init = json.loads((ADMIN / 'initialization.json').read_text())['operationId']
        command = ('prepare-local-kura-source-update' if Path('/etc/kura-management-runtime/kura-peer.json').exists()
                   else 'prepare-source-update')
        # Do not block local logout/re-registration while fetching. Re-check
        # the binding and local switch under the same lock as yofcgw.
        with open('/run/yofcgw.lock', 'a') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            if not same_owner(req) or installed_agent()[0] != req['expected'] or PENDING.exists():
                return {'error': 'CONFLICT'}
            active = run('/usr/bin/systemctl', 'is-active', CORE).stdout.strip()
            if active not in ('active', 'inactive', 'failed', 'unknown'):
                return {'error': 'CONFLICT'}
            checked('/usr/bin/systemctl', 'is-active', '--quiet', UNIT)
            update_record(op, 'RUNNING')
            try:
                if active == 'active':
                    checked('/usr/bin/systemctl', 'stop', CORE, timeout=60)
                checked('/usr/bin/systemctl', 'stop', UNIT, timeout=30)
                checked('/usr/bin/python3', '-IB', str(setup), command, '--paired-agent',
                        '--initialization-id', init, '--request-id', op,
                        '--package', str(deb), '--sha256', req['sha256'])
                reason = 'INSTALL'
                checked('/usr/bin/dpkg', '-i', str(deb), timeout=95)
                checked('/usr/sbin/kura-agent-setup', 'check')
                if installed_agent()[0] != req['target']:
                    raise RuntimeError('Package version mismatch')
            finally:
                if not PENDING.exists():
                    checked('/usr/bin/systemctl', 'start', UNIT, timeout=40)
                    if active == 'active':
                        checked('/usr/bin/systemctl', 'start', CORE, timeout=60)
            return update_record(op, 'SUCCEEDED')
    except PermissionError:
        return update_record(op, 'FAILED', 'VERIFICATION')
    except BlockingIOError:
        return update_record(op, 'FAILED', 'CONFLICT')
    except Exception:
        return update_record(op, 'UNKNOWN' if PENDING.exists() else 'FAILED', reason)
    finally:
        if not PENDING.exists():
            import shutil
            shutil.rmtree(folder)


def main():
    with socket.socket(fileno=0) as sock:
        try:
            sock.settimeout(15)
            verify_peer(sock)
            req = read_request(sock)
            with open('/run/yofc-package-update.lock', 'a') as lock:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                if req.get('action') == 'agent-info':
                    reply = agent_info()
                elif req.get('action') == 'agent-upgrade':
                    reply = agent_upgrade(req)
                else:
                    reply = handle_install(req)
        except PermissionError:
            reply = {'error': 'FORBIDDEN'}
        except BlockingIOError:
            reply = {'error': 'CONFLICT'}
        except (ValueError, TypeError):
            reply = {'error': 'INVALID_ARGUMENT'}
        except Exception:
            reply = {'error': 'OUTCOME_UNKNOWN'}
        try:
            send_reply(sock, reply)
        except (BrokenPipeError, ConnectionResetError):
            # Expected when replacing the client process.
            pass


if __name__ == '__main__':
    main()
