#!/usr/bin/python3 -I
"""Local enrollment control. Only the gateway selects its management center."""
import argparse
import base64
import fcntl
import getpass
import hashlib
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import ssl
import subprocess
import sys
import tempfile
from urllib.parse import urlsplit
import uuid

CONFIG = Path('/etc/yofc-gateway')
PAIR = Path('/etc/yofc-agent-pair')
ADMIN = Path('/var/lib/kura-management-agent-admin')
PENDING = ADMIN / 'pending-join'
OUTBOX = CONFIG / 'outbox'
OWNER = Path('/var/lib/yofc-agent-bridge/owner.json')
TOOL = '/usr/sbin/kura-agent-pair'
UNIT = 'kura-management-agent-v2.service'


def require(condition, message):
    if not condition:
        raise SystemExit(message)


def run(*args, **kw):
    return subprocess.run(args, check=True, stdout=subprocess.PIPE, **kw).stdout


def replace(path, text):
    with tempfile.NamedTemporaryFile(mode='w', dir=path.parent, delete=False) as stage:
        stage.write(text)
        stage.flush()
        os.fsync(stage.fileno())
    os.replace(stage.name, path)
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def target(key):
    require(len(key) <= 1024 and re.fullmatch(r'yfg_[0-9a-f]{64}\.[A-Za-z0-9_-]+', key),
            'Invalid authorization key format.')
    payload = key.split('.')[1]
    origin, pin = base64.urlsafe_b64decode(payload + '=' * (-len(payload) % 4)).decode('ascii').split('\n')
    require(re.fullmatch(r'https://(?:[a-zA-Z0-9.-]+|\[[0-9a-f:]+\])(?::[0-9]+)?', origin)
            and len(base64.b64decode(pin, validate=True)) == 32, 'Invalid center or server pin.')
    return origin, pin


def post(origin, ca, path, data, timeout):
    u = urlsplit(origin)
    require(u.scheme == 'https' and u.hostname and not u.username and not u.path, 'Invalid origin')
    conn = http.client.HTTPSConnection(u.hostname, u.port or 443, context=ssl.create_default_context(cadata=ca),
                                       timeout=timeout)
    try:
        conn.connect()
        if path == 'redeem':
            data['ip'] = str(ipaddress.ip_address(conn.sock.getsockname()[0]))
        conn.request('POST', '/api/v1/join/' + path, json.dumps(data), {'Content-Type': 'application/json'})
        reply = conn.getresponse()
        if reply.status != 200:
            if path == 'leave':
                raise OSError('Notification deferred')
            raise SystemExit({403: 'Invalid, disabled, expired or used authorization key.',
                              409: 'Retry the original registration key.',
                              429: 'Center busy. Retry the same key.'}.get(reply.status,
                               'Registration failed (HTTP %d). Retry the original operation.' % reply.status))
        return json.loads(reply.read(65537))
    finally:
        conn.close()


def stage_request(key, origin, pin):
    # Bootstrap only the public CA against the SPKI from the new key. The
    # registration credential is never sent during the unauthenticated GET.
    ca = run('curl', '-q', '--proto', '=https', '--max-time', '15', '--max-filesize', '65536',
             '--noproxy', '*', '-kfsS', '--pinnedpubkey', 'sha256//' + pin,
             origin + '/installer/server-ca.pem').decode('ascii')
    if not (ADMIN / 'initialization.json').exists():
        run('/usr/bin/python3', '-I', '/usr/lib/kura-management-agent/runtime_setup.py',
            'initialize', '--request-id', str(uuid.uuid4()))
    require(not (ADMIN / '.source-update-pending.json').exists(), 'Finish the original package operation first.')
    require(not any(Path('/var/lib/kura-management-agent-runtime').glob('enrollment*')),
            'Another local enrollment is present. Preserve its original operation.')
    # One CSR per key. A lost HTTP reply must not consume a second enrollment.
    folder = PENDING / hashlib.sha256(key.encode()).hexdigest()
    PENDING.mkdir(mode=0o700, exist_ok=True)
    if not folder.exists():
        with tempfile.TemporaryDirectory(dir=PENDING) as tmp:
            csr = Path(tmp) / 'csr'
            csr.mkdir()
            run('openssl', 'req', '-new', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1',
                '-nodes', '-subj', '/CN=online-pending', '-keyout', csr / 'client.key', '-out', csr / 'client.csr')
            csr.rename(folder)
    data = post(origin, ca, 'redeem', dict(authKey=key, csr=(folder / 'client.csr').read_text()), 20)
    require(str(uuid.UUID(data['id'], version=4)) == data['id'], 'Invalid gateway UUID')
    require(data['endpoint'].startswith('https://'), 'Invalid gateway endpoint')
    replace(folder / 'id', data['id'])
    replace(folder / 'client.pem', data['certificatePem'])
    replace(folder / 'ca.pem', ca)
    return folder, argparse.Namespace(ca=folder / 'ca.pem', cert=folder / 'client.pem', endpoint=data['endpoint'])


def notice():
    old = json.loads((PAIR / 'pair.json').read_text())
    cert = (PAIR / 'client.pem').read_text()
    fp = hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert)).hexdigest()
    msg = 'YOFC-GATEWAY-LEAVE-v1\n%s\n%s' % (old['gateway'], fp)
    sig = run('openssl', 'dgst', '-sha256', '-sign', PAIR / 'client.key', input=msg.encode())
    # Legacy installations did not store an HTTPS URL. The local disconnect
    # is independent of the presence of the new notification endpoint.
    if (CONFIG / 'origin').exists():
        origin = (CONFIG / 'origin').read_text().strip()
    else:
        u = urlsplit(old['endpoint'])
        require(u.port == 18444, 'Unknown former center HTTPS port')
        origin = 'https://' + u.netloc.rsplit(':', 1)[0] + ':18443'
    return dict(origin=origin, ca=(PAIR / 'ca.pem').read_text(), data=dict(
        id=old['gateway'], certificatePem=cert, signature=base64.b64encode(sig).decode()))


def notify():
    if not OUTBOX.exists():
        return
    for file in sorted(OUTBOX.glob('*.json'))[:4]:
        try:
            job = json.loads(file.read_text())
            if post(job['origin'], job['ca'], 'leave', job['data'], 3).get('received') is True:
                file.unlink()
        except (OSError, ValueError, KeyError, http.client.HTTPException):
            print('Former center unavailable. Local disconnection remains effective.', file=sys.stderr)
    # Do not race a new offline logout publishing its notice.
    with open('/run/yofcgw.lock', 'a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if not any(OUTBOX.iterdir()):
            OUTBOX.rmdir()


def publish(stage, origin=None):
    # No communication with the previous center until its pair is gone.
    # Never roll back to a potentially compromised authority.
    run('systemctl', 'stop', UNIT)
    with open('/run/lock/kura-management-agent-setup.lock', 'a') as lock, tempfile.TemporaryDirectory(dir='/etc') as tmp:
        fcntl.flock(lock, fcntl.LOCK_EX)
        previous = None
        if PAIR.exists():
            old = hashlib.sha256((PAIR / 'pair.json').read_bytes()).hexdigest()
            try:
                previous = notice()
            except (OSError, ValueError, KeyError, subprocess.CalledProcessError, SystemExit):
                print('Former center cannot be notified. Continuing local disconnect.', file=sys.stderr)
            PAIR.rename(Path(tmp) / 'old')
            if OWNER.exists():
                owner = json.loads(OWNER.read_text())
                require(owner['pair'] == old, 'Local bridge ownership changed. Check its original grant.')
                replace(CONFIG / 'prior-bridge', old)
            if previous:
                OUTBOX.mkdir(mode=0o700, exist_ok=True)
                replace(OUTBOX / (str(uuid.uuid4()) + '.json'), json.dumps(previous))
            # Retire only the duplicate private key of an old manually paired identity.
            manual = ADMIN / 'agent-csr'
            if (manual / 'client.key').is_file() and (manual / 'client.key').read_bytes() == (Path(tmp) / 'old/client.key').read_bytes():
                (manual / 'client.key').unlink()
        if stage:
            if OWNER.exists():
                owner = json.loads(OWNER.read_text())
                require(owner['pair'] == (CONFIG / 'prior-bridge').read_text(), 'Local bridge owner changed.')
                owner['pair'] = hashlib.sha256((stage / 'pair.json').read_bytes()).hexdigest()
                replace(OWNER, json.dumps(owner))
            replace(CONFIG / 'origin', origin)
            replace(CONFIG / 'server-ca.pem', (stage / 'ca.pem').read_text())
            stage.rename(PAIR)
            (CONFIG / 'prior-bridge').unlink(missing_ok=True)
        if PENDING.exists():
            shutil.rmtree(PENDING)
        for directory in (PAIR.parent, CONFIG):
            fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)


def start(options):
    if PAIR.exists() and not options.auth_key and not options.auth_key_stdin:
        runpy.run_path(TOOL)['enable']()
        run('systemctl', 'start', 'yofc-agent-logs.service')
        return
    key = options.auth_key
    if options.auth_key_stdin and not sys.stdin.isatty():
        key = sys.stdin.readline(1026).strip()
    elif key is None:
        key = getpass.getpass('Auth key: ').strip()
    origin, pin = target(key)
    if PAIR.exists() and (CONFIG / 'origin').exists():
        require((CONFIG / 'origin').read_text().strip() != origin, 'Already registered here. Reconnect without a key.')
    request, args = stage_request(key, origin, pin)
    helper = runpy.run_path(TOOL)
    with tempfile.TemporaryDirectory(dir='/etc') as tmp:
        stage = Path(tmp) / 'pair'
        helper['prepare_pair'](args, request, stage)
        publish(stage, origin)
    helper['enable']()
    if Path('/usr/lib/systemd/system/yofc-agent-logs.service').exists():
        run('systemctl', 'enable', '--now', 'yofc-agent-logs.service')


def logout():
    if PAIR.exists():
        publish(None)
    if (ADMIN / 'initialization.json').exists():
        run('systemctl', 'start', UNIT)
        helper = runpy.run_path(TOOL)
        status = helper['local_status']()
        # Also close the durable local switch. A previous installation
        # without a file pair may be using another enrollment mechanism.
        if status['enabled']:
            status = helper['rpc']('remote.set-enabled', dict(
                expectedRevision=status['revision'], enabled=False))
        require(not status['enabled'] and not status['bound'],
                'Check local enrollment recovery. This is not an online Agent pair.')
    print('Unregistered. Remote management disconnected.', flush=True)


def main():
    os.umask(0o077)
    os.environ['PATH'] = '/usr/sbin:/usr/bin:/sbin:/bin'
    parser = argparse.ArgumentParser(prog='yofcgw')
    actions = parser.add_subparsers(dest='action', required=True)
    keys = actions.add_parser('start').add_mutually_exclusive_group()
    keys.add_argument('--auth-key', help='Register using the key from the new center')
    keys.add_argument('--auth-key-stdin', action='store_true')
    actions.add_parser('status')
    actions.add_parser('logout', aliases=['unregister'])
    actions.add_parser('notify', help='Retry pending disconnection notices')
    args = parser.parse_args()
    require(os.geteuid() == 0, 'Use sudo yofcgw')
    if args.action == 'status':
        if PAIR.exists():
            print('Gateway ID:', json.loads((PAIR / 'pair.json').read_text())['gateway'], flush=True)
            subprocess.run([TOOL, 'status'], check=True)
        else:
            print('Not registered. Run sudo yofcgw start')
        return
    CONFIG.mkdir(mode=0o700, exist_ok=True)
    if args.action == 'notify':
        with open('/run/yofcgw-notify.lock', 'a') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            notify()
        return
    with open('/run/yofcgw.lock', 'a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if args.action == 'start':
            start(args)
        else:
            logout()
    if OUTBOX.exists():
        # Never block local administrative actions on a former center.
        subprocess.run(['systemctl', '--no-block', 'start', 'yofc-agent-bridge.service'], check=False)


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError, http.client.HTTPException) as error:
        sys.exit('Operation failed (%s). Check sudo yofcgw status.' % type(error).__name__)
