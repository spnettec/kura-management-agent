#!/usr/bin/python3 -I
"""Create a local CSR, then explicitly bind an unpaired native Agent to one TLS center."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import shutil
import socket
import ssl
import struct
import subprocess
import tempfile
import time
from urllib.parse import urlsplit
import uuid

ADMIN = Path('/var/lib/kura-management-agent-admin')
PAIR = Path('/etc/yofc-agent-pair')
SETUP = '/usr/lib/kura-management-agent/runtime_setup.py'
UNIT = 'kura-management-agent-v2.service'
REQUEST = ADMIN / 'agent-csr'
SOCK = '/run/kura-management-agent-runtime/control.sock'


def run(*args):
    return subprocess.run(args, check=True, stdout=subprocess.PIPE).stdout


def require(condition, reason):
    if not condition:
        raise SystemExit(reason)


def request(gateway):
    require(re.fullmatch('[a-zA-Z0-9_-]{1,128}', gateway), 'Invalid gateway ID')
    require(not PAIR.exists(), 'Agent is already paired')
    if not (ADMIN / 'initialization.json').exists():
        run('/usr/bin/python3', '-I', SETUP, 'initialize', '--request-id', str(uuid.uuid4()))
    if not REQUEST.exists():
        run('/usr/bin/python3', '-I', SETUP, 'check')
        require(not Path('/etc/kura-management-runtime/kura-peer.json').exists(), 'Existing peer requires its original enrollment')
        with tempfile.TemporaryDirectory(dir=ADMIN) as tmp:
            stage = Path(tmp) / 'csr'
            stage.mkdir()
            run('openssl', 'req', '-new', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1',
                '-nodes', '-subj', '/CN=' + gateway, '-keyout', stage / 'client.key', '-out', stage / 'client.csr')
            (stage / 'id').write_text(gateway)
            stage.rename(REQUEST)
    require((REQUEST / 'id').read_text() == gateway, 'Retain the original gateway ID')
    print((REQUEST / 'client.csr').read_text(), end='')


def rpc(method, params):
    data = json.dumps(dict(version=1, kind='request', requestId=str(uuid.uuid4()),
                           method=method, params=params)).encode() + b'\n'
    with socket.socket(socket.AF_UNIX) as client:
        client.settimeout(10)
        client.connect(SOCK)
        client.sendall(struct.pack('!I', len(data)) + data)
        with client.makefile('rb') as stream:
            length, = struct.unpack('!I', stream.read(4))
            require(length <= 1048576, 'Invalid response length')
            response = json.loads(stream.read(length))
            require('result' in response, 'Local request failed: ' + str(response.get('error')))
            return response['result']


def local_status():
    for _ in range(30):
        if Path(SOCK).is_socket():
            break
        time.sleep(0.5)
    return rpc('remote.status', {})


def enable():
    run('systemctl', 'enable', '--now', UNIT)
    status = local_status()
    require(status.get('bound') and not status.get('recoveryRequired'), 'Agent identity unavailable')
    if not status['enabled']:
        rpc('remote.set-enabled', dict(expectedRevision=status['revision'], enabled=True))
    for _ in range(30):
        state = rpc('remote.status', {})
        if state.get('connectionState') == 'CONNECTED':
            # Run as a separate unit, never inside an Agent RPC or dpkg lock.
            units = ['yofc-agent-bridge.path', 'yofc-agent-bridge.timer']
            if Path('/usr/lib/systemd/system/yofc-agent-bridge-observer.service').exists():
                units.append('yofc-agent-bridge-observer.service')
            run('systemctl', 'enable', '--now', *units)
            run('systemctl', '--no-block', 'start', 'yofc-agent-bridge.service')
            print(json.dumps(dict(connected=True, gateway=state['gatewayId'])))
            return
        time.sleep(1)
    raise SystemExit('Pair retained. Check enrollment, endpoint and CA. Use status to inspect the original connection.')


def prepare_pair(options, request_dir, stage):
    endpoint = urlsplit(options.endpoint)
    require(endpoint.scheme == 'https' and endpoint.hostname and endpoint.port
            and not endpoint.username and not endpoint.password and not endpoint.query
            and not endpoint.fragment and endpoint.path in ('', '/') and '@' not in endpoint.netloc,
            'Expected https://host:port')
    key = request_dir / 'client.key'
    ca, cert = options.ca.read_bytes(), options.cert.read_bytes()
    require(0 < len(ca) <= 65536 and 0 < len(cert) <= 65536, 'Invalid certificate size')
    user = pwd.getpwnam('kura-management-agent')
    initial = json.loads((ADMIN / 'initialization.json').read_text())
    stage.mkdir()
    (stage / 'ca.pem').write_bytes(ca)
    (stage / 'client.pem').write_bytes(cert)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.load_verify_locations(cafile=str(stage / 'ca.pem'))
    ctx.load_cert_chain(stage / 'client.pem', key)
    ctx.set_alpn_protocols(['h2'])
    with socket.create_connection((endpoint.hostname, endpoint.port), timeout=10) as tcp:
        with ctx.wrap_socket(tcp, server_hostname=endpoint.hostname) as tls:
            require(tls.selected_alpn_protocol() == 'h2', 'Expected a gRPC center')
    digest = lambda raw: hashlib.sha256(raw).hexdigest()
    record = dict(initializationId=initial['operationId'], gateway=(request_dir / 'id').read_text(),
                  endpoint=options.endpoint, caSha256=digest(ca), certSha256=digest(cert),
                  keySha256=digest(key.read_bytes()))
    (stage / 'pair.json').write_text(json.dumps(record))
    for name in ('ca.pem', 'client.pem', 'pair.json'):
        (stage / name).chmod(0o644)
    shutil.copyfile(key, stage / 'client.key')
    os.chown(stage / 'client.key', user.pw_uid, user.pw_gid)
    (stage / 'client.key').chmod(0o400)
    os.chown(stage, 0, user.pw_gid)
    stage.chmod(0o750)


def bind(options):
    require(not PAIR.exists(), 'A pairing exists. Inspect its status instead.')
    run('/usr/bin/python3', '-I', SETUP, 'check')
    require(not Path('/etc/kura-management-runtime/kura-peer.json').exists(), 'Existing peer requires its original enrollment')
    require(not any(Path('/var/lib/kura-management-agent-runtime').glob('enrollment*')), 'Retained identity')
    with tempfile.TemporaryDirectory(dir='/etc') as tmp:
        stage = Path(tmp) / 'pair'
        prepare_pair(options, REQUEST, stage)
        run('systemctl', 'stop', UNIT)
        stage.rename(PAIR)
    enable()


def main():
    require(os.geteuid() == 0, 'Local administrator required')
    os.umask(0o077)
    os.environ['PATH'] = '/usr/sbin:/usr/bin:/sbin:/bin'
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='action', required=True)
    commands.add_parser('request').add_argument('gateway')
    pair = commands.add_parser('bind')
    pair.add_argument('--endpoint', required=True)
    pair.add_argument('--ca', type=Path, required=True)
    pair.add_argument('--cert', type=Path, required=True)
    commands.add_parser('status')
    commands.add_parser('enable')
    args = parser.parse_args()
    if args.action == 'request':
        request(args.gateway)
    elif args.action == 'bind':
        bind(args)
    elif args.action == 'enable':
        require(PAIR.exists(), 'No pair to enable')
        enable()
    else:
        print(json.dumps(rpc('remote.status', {})))


if __name__ == '__main__':
    main()
