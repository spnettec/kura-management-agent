#!/usr/bin/python3
"""Bind only the local Core peer of a manually CSR-paired native Agent.

Run by a fixed oneshot unit, outside apt and outside the package task. The
installed native controller owns all peer validation, grants and receipts.
No private keys, enrollment, remote switch or configuration writes are issued.
"""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import time
import uuid
from contextlib import contextmanager

PAIR = Path('/etc/yofc-agent-pair')
ADMIN = Path('/var/lib/yofc-agent-bridge')
OWNER = ADMIN / 'owner.json'
RESUME = ADMIN / 'resume.json'
UNIT = 'kura-management-agent-v2.service'
CORE = 'kura.service'
LOCK = '/run/lock/kura-management-agent-setup.lock'


def require(ok, reason):
    if not ok:
        raise RuntimeError(reason)


def run(*args):
    return subprocess.run(args, check=True, text=True, stdout=subprocess.PIPE,
                          timeout=150).stdout.strip()


def system(*args):
    return run('/usr/bin/systemctl', *args)


def installed():
    p = subprocess.run(['/usr/bin/dpkg-query', '-W', '-f=${db:Status-Status}', 'kura-core'],
                       capture_output=True, text=True, timeout=8)
    if p.returncode == 1 and 'no packages found matching' in p.stderr:
        return False
    require(p.returncode == 0 and p.stdout in ('installed', 'not-installed', 'config-files'),
            'Core package transition in progress')
    return p.stdout == 'installed'


def plan(has_core, current, owner):
    if not owner:
        return 'grant' if has_core and not current else None
    if current and current != owner:
        raise RuntimeError('Different authority; preserve original peer')
    if not has_core:
        return 'retire'
    return None if current else 'grant'


def fixed_file(path, uid, gid, mode):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC), 'rb') as f:
        st = os.fstat(f.fileno())
        require(stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and st.st_uid == uid
                and st.st_gid == gid and stat.S_IMODE(st.st_mode) == mode
                and 0 < st.st_size <= 65536, 'Unexpected paired file identity')
        data = f.read(65537)
        require(len(data) == st.st_size, 'Paired file changed')
        return data


def check_pair(identity, initialization):
    st = PAIR.lstat()
    require(stat.S_ISDIR(st.st_mode) and st.st_uid == 0 and st.st_gid == identity['readerGid']
            and stat.S_IMODE(st.st_mode) == 0o750, 'Invalid Agent pairing directory')
    raw = fixed_file(PAIR / 'pair.json', 0, 0, 0o644)
    pair = json.loads(raw)
    require(pair['initializationId'] == initialization and pair['endpoint'].startswith('https://')
            and pair['gateway'], 'Pair belongs to a different initialization')
    for name, field in [('ca.pem', 'caSha256'), ('client.pem', 'certSha256'), ('client.key', 'keySha256')]:
        owner = (identity['uid'], identity['readerGid'], 0o400) if name == 'client.key' else (0, 0, 0o644)
        data = fixed_file(PAIR / name, *owner)
        require(hashlib.sha256(data).hexdigest() == pair[field], 'Pair material differs')
    return hashlib.sha256(raw).hexdigest()


def inventory(report):
    info = report['inventory']
    require(info['unresolvedExecutions'] == 0, 'Running or unknown task; no change')
    return info['logicalSha256']


def controller(native, legacy):
    class PairedSource(native.SourceUpdate):
        # Only for the local peer transaction. The stock unpaired-authority
        # path refuses nonempty task databases. Inspect a stable copy including
        # its WAL as the Agent uid, using the installed, pinned inspector.
        def inspect_pair(self):
            identity = self.profile.descriptor()
            init = self.json(native.V2_ADMIN + '/initialization.json')['operationId']
            fingerprint = check_pair(identity, init)
            report = native.RetainedBusiness(self).inspect(None, None, identity, init)
            return {'pair': fingerprint, 'tasks': inventory(report)}

        def initial_snapshot(self):
            self.profile.stopped(CORE)
            self.profile.stopped(UNIT)
            identity = self.profile.descriptor()
            with self.runtime_locks(identity):
                result = self.inspect_pair()
                for path in (native.V2_IDENTITY, native.V2_CONTINUITY, native.V2_ADMIN + '/initialization.json',
                             native.V2_CONFIG + '/agent.env'):
                    result[path] = self.digest(self.raw(path, 0o644 if path.startswith(native.V2_PUBLIC + '/') else 0o600))
                # Compare the retained switch and execution files byte for byte
                # on both sides of group publication; never initialize new state.
                inspector = native.RetainedBusiness(self)
                base = Path(native.V2_STATE)
                for name in ['.native-profile-v1', 'results.sqlite', 'results.sqlite-wal',
                             'results.sqlite.plan-key', 'remote-management.json']:
                    if name == 'results.sqlite-wal' and not os.path.lexists(base / name):
                        continue
                    result[name] = inspector.fingerprint(base / name, identity)
                return result

    profile = native.RuntimeSetup(legacy.Setup())
    peer = native.KuraPeer(profile)
    peer.source = PairedSource(profile)
    return peer


@contextmanager
def locked():
    fd = os.open(LOCK, os.O_RDWR | os.O_CREAT | os.O_CLOEXEC | os.O_NOFOLLOW, 0o600)
    try:
        st = os.fstat(fd)
        require(stat.S_ISREG(st.st_mode) and st.st_uid == 0 and st.st_nlink == 1
                and not st.st_mode & 0o077, 'Invalid controller lock')
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)


def sync(path):
    fd = os.open(path, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def retire(native, peer, owner, *, check_only=False):
    """Withdraw only our exact, unchanged local grant. Keep original receipts."""
    src = peer.source
    op = src.uuid(owner['requestId'])
    archive = ADMIN / op
    record = Path(peer.RECORDS) / op
    public, current = Path(peer.PUBLIC), Path(peer.CURRENT)
    env = src.raw(peer.ENV)
    if not archive.exists():
        result, digest = peer.original()
        effective = src.optional(peer.PUBLIC, 0o644)
        if (isinstance(effective, dict) and 'nativeIdentitySha256' in effective
                and effective != result['peer']
                and effective == {**result['peer'], 'nativeIdentitySha256': effective['nativeIdentitySha256']}
                and src.optional(src.CURRENT)):
            # A proven Agent upgrade changes only the native identity pin.
            effective = src.current_peer(result['peer'], digest)
        require(result['requestId'] == op and isinstance(effective, dict)
                and effective == {**result['peer'], 'nativeIdentitySha256': effective.get('nativeIdentitySha256')}
                and result['envSha256'] == src.digest(env) and peer.members() == ['kurad']
                and not any(os.path.lexists(path) for path in
                    (native.KuraRemoteSwitch.PUBLIC, native.KuraMaterial.PUBLIC, native.CONFIGURATION_WRITE,
                     native.NativeTransport.PUBLIC, peer.PENDING))
                and set(Path(peer.RECORDS).iterdir()) == {record}, 'Grant changed; original maintenance required')
        require(src.digest(src.raw(native.V2_IDENTITY, 0o644)) == effective['nativeIdentitySha256'],
                'Agent identity changed')
    folder = record if record.exists() else archive / 'records' / op
    ticket = src.json(str(folder / 'intent.json'))
    old = src.raw(str(folder / 'previous.env'))
    require(ticket['requestId'] == op and src.digest(old) == ticket['previousEnvSha256']
            and src.digest(env) in (ticket['incomingEnvSha256'], ticket['previousEnvSha256']),
            'Original grant changed')
    if check_only:
        return
    if not archive.exists():
        archive.mkdir(mode=0o700)
        sync(ADMIN)
    if peer.members() == ['kurad']:
        require(not (archive / 'withdraw.json').exists(), 'Uncertain group removal; inspect the original operation')
        src.immutable(str(archive / 'withdraw.json'), peer.profile.encode(owner))
        run('/usr/bin/gpasswd', '--delete', 'kurad', 'kura-management')
    require(peer.members() == [] and (archive / 'withdraw.json').exists(), 'Control group changed')
    src.replace(peer.ENV, old, 0o600)
    for path, name in [(public, 'peer.json'), (current, 'current.json'), (Path(peer.RECORDS), 'records')]:
        dst = archive / name
        if not dst.exists():
            path.rename(dst)
            sync(path.parent)
            sync(archive)
        require(not os.path.lexists(path), 'Concurrent Kura peer change')
    peer.profile.check()
    OWNER.rename(archive / 'owner.json')
    sync(archive)
    sync(ADMIN)


def action_for(peer):
    source = peer.source
    owner = source.optional(str(OWNER))
    current = source.optional(peer.CURRENT)
    if os.path.lexists(peer.PENDING):
        require(owner and source.json(peer.PENDING)['requestId'] == owner['requestId'],
                'Pending grant belongs to another controller')
        return 'grant'
    if owner and (ADMIN / source.uuid(owner['requestId'])).exists():
        require(not installed(), 'Finish the original withdrawal before reinstalling Core')
        return 'retire'
    return plan(installed(), current and current['requestId'], owner and owner['requestId'])


def idle():
    return not system('list-units', '--no-legend', '--plain', '--state=activating,active,deactivating',
                      'kura-management-package-updater@*.service')


def resume(peer):
    intent = peer.source.optional(str(RESUME))
    if not intent:
        return
    for unit in (UNIT, CORE):
        if unit in intent['active'] and (unit != CORE or installed()):
            system('start', unit)
    RESUME.unlink()
    sync(ADMIN)


def reconcile(native, peer, check_only):
    src = peer.source
    with locked():
        action = action_for(peer)
        if not action:
            if not RESUME.exists():
                return
            peer.profile.check()
        else:
            require(idle(), 'Package task is active')
            with src.package_locks():
                if action == 'grant' and not os.path.lexists(peer.PENDING):
                    peer.profile.check()
                    require(peer.check() is None and not peer.members(), 'Existing authority requires maintenance')
                    peer.core()
                proof = src.inspect_pair()
                owner = src.optional(str(OWNER))
                if owner:
                    require(owner['pair'] == proof['pair'], 'Paired identity changed')
                if action == 'retire':
                    retire(native, peer, owner, check_only=True)
            print('Local bridge action:', action, flush=True)
    if check_only:
        return
    if not action:
        resume(peer)
        return
    # Wait until the package helper has exited and its RPC has returned.
    time.sleep(5)
    with locked():
        require(action_for(peer) == action and idle(), 'Package state changed; defer')
        with src.package_locks():
            require(proof == src.inspect_pair(), 'Task or paired identity changed; defer')
            if not RESUME.exists():
                active = []
                for unit in (UNIT, CORE):
                    state = system('show', '--property=ActiveState', '--value', unit)
                    require(state in ('active', 'inactive', 'failed'), 'Service transition in progress')
                    if state == 'active':
                        active.append(unit)
                src.immutable(str(RESUME), peer.profile.encode({'active': active}))
    try:
        if action == 'grant':
            system('stop', CORE)
        system('stop', UNIT)
        with locked():
            require(action_for(peer) == action and idle(), 'Package operation started')
            peer.stopped()
            require(proof == src.inspect_pair(), 'Pending or changed task state')
            if action == 'grant':
                owner = src.optional(str(OWNER))
                if not owner:
                    owner = {'requestId': str(uuid.uuid4()), 'pair': proof['pair']}
                    src.immutable(str(OWNER), peer.profile.encode(owner))
                if os.path.lexists(peer.PENDING):
                    status = peer.complete(owner['requestId'])
                else:
                    status = peer.authorize(owner['requestId'])
                require(status['currentReadiness'] == 'READY', 'Original peer is not ready')
            else:
                with src.package_locks():
                    require(not installed(), 'Core reinstall in progress')
                    retire(native, peer, owner)
            require(proof == src.inspect_pair(), 'Retained authority or tasks changed')
            print('Local bridge', action, 'complete; pairing and task inventory unchanged', flush=True)
    finally:
        if not os.path.lexists(peer.PENDING) and not (owner and (ADMIN / owner['requestId']).exists() and OWNER.exists()):
            resume(peer)


def main():
    require(os.geteuid() == 0, 'Run as administrator')
    os.umask(0o077)
    os.environ.update(PATH='/usr/sbin:/usr/bin:/sbin:/bin', LC_ALL='C')
    sys.path.insert(0, '/usr/lib/kura-management-agent')
    import runtime_setup as native
    import setup as legacy
    require(sys.argv[1:] in ([], ['--check']), 'Unexpected arguments')
    if not (PAIR / 'pair.json').exists():
        return
    peer = controller(native, legacy)
    peer.profile.directory(str(ADMIN), 0, 0, 0o700, True)
    # A single apt transaction writes dpkg/status many times. Coalesce
    # notifications without holding any setup or package locks while waiting.
    if not sys.argv[1:]:
        for _ in range(25):
            if idle():
                try:
                    with peer.source.package_locks():
                        break
                except RuntimeError as error:
                    if 'Package manager is busy' not in str(error):
                        raise
            time.sleep(2)
        else:
            print('Package operation still running; defer to next timer')
            return
    reconcile(native, peer, bool(sys.argv[1:]))


if __name__ == '__main__':
    main()
