#!/usr/bin/env python3
"""Stage self-contained Rust sources, or package the ELF with its Kura Java adapter."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import tarfile
import tomllib
import xml.etree.ElementTree as ET
import zipfile

ROOT = Path(__file__).resolve().parents[1]
PACKAGING = ROOT / 'packaging'
ADMIN = '/usr/lib/kura-management-agent/yofc-agent-admin'
READER_FILES = {
    '/usr/lib/systemd/system/kura-management-enrollment-reader.socket': 'kura-management-enrollment-reader.socket',
    '/usr/lib/systemd/system/kura-management-enrollment-reader@.service': 'kura-management-enrollment-reader@.service',
}
FIREWALL_BOOT_UNIT = 'kura-management-firewall-boot.service'
FIREWALL_BOOT_META = 'usr/share/kura-management-agent/firewall-boot.json'
ROOT_FENCE_UNIT = 'kura-management-nm-fence@.service'
ROOT_FENCE_META = 'usr/share/kura-management-agent/root-fence.json'
FENCE_READER_FILES = {
    'socketSha256': ('kura-management-nm-fence-reader.socket', 'usr/lib/systemd/system/kura-management-nm-fence-reader.socket'),
    'unitSha256': ('kura-management-nm-fence-reader@.service', 'usr/lib/systemd/system/kura-management-nm-fence-reader@.service'),
}
FENCE_READER_META = 'usr/share/kura-management-agent/root-fence-reader.json'

NATIVE_FILES = {
    '/usr/lib/systemd/system/kura-management-agent-v2.service': 'kura-management-agent-v2.service',
    '/usr/lib/systemd/system/kura-management-agent-enrollment.socket': 'kura-management-agent-enrollment.socket',
    '/usr/lib/systemd/system/kura-management-agent-enrollment@.service': 'kura-management-agent-enrollment@.service',
}


def native_profile(admin_sha256):
    files = {**READER_FILES, **NATIVE_FILES}
    return {'schemaVersion': 1, 'profile': 'native-nonroot-v1',
            'files': {ADMIN: admin_sha256, **{path: sha(PACKAGING / name) for path, name in files.items()}}}


def normalize_deb_modes(root):
    """Keep the archive root and control data independent of the builder's umask."""
    root.chmod(0o755)
    for path in root.rglob('*'):
        if path.is_symlink():
            raise RuntimeError('Unexpected symlink in package tree')
        if path.is_dir():
            path.chmod(0o755)
        elif path.is_file():
            path.chmod(0o755 if path.stat().st_mode & 0o111 else 0o644)
        else:
            raise RuntimeError('Unexpected special file in package tree')


def nm_observer_deb(version, destination, source_manifest):
    if not re.fullmatch(r'[0-9][A-Za-z0-9.+:~\-]*', version):
        raise RuntimeError('Invalid native Agent package version')
    verify_source_manifest(json.loads(source_manifest.read_text()))
    destination.mkdir(parents=True)
    root = destination / 'root'
    files = {
        'usr/lib/systemd/system/kura-management-nm-observer.socket': 'kura-management-nm-observer.socket',
        'usr/lib/systemd/system/kura-management-nm-observer@.service': 'kura-management-nm-observer@.service',
        'usr/lib/systemd/system/kura-management-nm-writer.socket': 'kura-management-nm-writer.socket',
        'usr/lib/systemd/system/kura-management-nm-writer@.service': 'kura-management-nm-writer@.service',
        'usr/lib/systemd/system/kura-management-nm-firewall-boot.service': 'kura-management-nm-firewall-boot.service',
        'usr/lib/systemd/system/kura-management-nm-core-boot.socket': 'kura-management-nm-core-boot.socket',
        'usr/lib/systemd/system/kura-management-nm-core-boot@.service': 'kura-management-nm-core-boot@.service',
        'usr/share/doc/kura-management-nm-observer/config.json.example': 'nm-observer.json.example',
    }
    for name, source in files.items():
        target = root / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(PACKAGING / source, target)
        target.chmod(0o644)
    control = root / 'DEBIAN'
    control.mkdir()
    (control / 'control').write_text(f'''Package: kura-management-nm-observer
Version: {version}
Architecture: all
Section: admin
Priority: optional
Maintainer: YOFC Kura maintainers
Depends: kura-management-agent (= {version}), systemd, nftables, util-linux
Description: NetworkManager brokers for the native Kura Agent
 Observation and the native writer are enabled separately.
''')
    for script, command in {
        'postinst': 'if test -d /run/systemd/system; then systemctl daemon-reload; fi',
        'prerm': 'case "$1" in remove|deconfigure)\n'
                 f'  exec {ADMIN} nm-deactivate\n'
                 'esac',
        'postrm': 'if test -d /run/systemd/system; then systemctl daemon-reload; fi',
    }.items():
        path = control / script
        path.write_text('#!/bin/sh\nset -eu\n' + command + '\n')
        path.chmod(0o755)
    normalize_deb_modes(root)
    package = destination / f'kura-management-nm-observer_{version}_all.deb'
    subprocess.run(['dpkg-deb', '--root-owner-group', '--build', str(root), str(package)], check=True)
    receipt = {'package': str(package), 'version': version, 'sha256': sha(package),
               'sourceManifestSha256': sha(source_manifest),
               'files': {name: sha(root / name) for name in files}}
    (destination / 'package.json').write_text(json.dumps(receipt, indent=2) + '\n')
    return receipt


def hook_bytes(image, *, script, profile, version, loader, pair, expected):
    """Only structured data follows the ELF. The same bytes must survive postrm."""
    if len(image) > 48 * 1024 * 1024 - 8192 or hashlib.sha256(image).hexdigest() != expected:
        raise RuntimeError('Administrative executable changed or is too large')
    meta = {'schemaVersion': 1, 'script': script, 'profile': profile, 'version': version,
            'coreLoaderSha256': loader, 'pair': pair, 'adminSha256': expected}
    data = (json.dumps(meta, sort_keys=True, separators=(',', ':')) + '\n').encode()
    if len(data) > 4096:
        raise RuntimeError('Oversized Debian hook record')
    return image + data + struct.pack('>I', len(data)) + b'YOFC-DEB-HOOK-v1\n'


def entry_point(root, path, action):
    wrapper = root / path
    wrapper.parent.mkdir(parents=True, exist_ok=True)
    wrapper.write_text(f'#!/bin/sh\nexec {ADMIN} {action} "$@"\n')
    wrapper.chmod(0o755)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def enrollment_reader(admin_sha256):
    return {'schemaVersion': 1, 'protocolVersion': 1, 'user': 'kurad',
            'socket': '/run/kura-management-enrollment-reader.sock',
            'sourceRoot': '/opt/eclipse/kura/data/management-enrollment',
            'files': {ADMIN: admin_sha256, **{path: sha(PACKAGING / name) for path, name in READER_FILES.items()}}}


def source_files():
    sources = [ROOT / name for name in ('Cargo.toml', 'Cargo.lock', 'rust-toolchain.toml')]
    for directory in (ROOT / 'src', ROOT / 'packaging', ROOT / 'crates'):
        if directory.is_symlink() or not directory.is_dir():
            raise RuntimeError('Source symlinks or missing source directory')
        tree = sorted(directory.rglob('*'))
        if any(path.is_symlink() for path in tree):
            raise RuntimeError('Source symlinks are not release inputs')
        sources += [path for path in tree if path.is_file() and not any(
            part in {'__pycache__', 'target', '.git', '.DS_Store'} for part in path.relative_to(ROOT).parts)]
    return sources


def verify_source_manifest(provenance):
    if provenance.get('schemaVersion') != 2 or provenance.get('siblingSourceRequired') is not False:
        raise RuntimeError('Complete release source provenance required')
    protocol = provenance.get('protocol', {})
    digest = protocol.get('sha256', '')
    if (not re.fullmatch('[0-9a-f]{64}', digest) or protocol.get('version') != '0.1.0'
            or protocol.get('sourcePath') != 'vendor/' + digest + '/yofc-management-protocol-0.1.0'):
        raise RuntimeError('Invalid checksummed protocol source path')
    rows = provenance.get('sourceFiles', [])
    records = {row['path']: row['sha256'] for row in rows}
    expected = {str(path.relative_to(ROOT)): path for path in source_files()}
    if len(records) != len(rows) or set(records) != set(expected) | {'Cargo.toml.staged'}:
        raise RuntimeError('Release source manifest does not cover the exact source set')
    for name, path in expected.items():
        accepted = {records[name]}
        if name == 'Cargo.toml':
            accepted.add(records['Cargo.toml.staged'])
        if path.is_symlink() or not path.is_file() or sha(path) not in accepted:
            raise RuntimeError('Release source differs from staged provenance: ' + name)
    # A self-contained export uses the staged Cargo mapping and must retain its
    # exact extracted protocol tree. Development checkouts bind the crate at stage.
    if sha(ROOT / 'Cargo.toml') == records['Cargo.toml.staged']:
        directory = ROOT / protocol['sourcePath']
        if directory.is_symlink() or any(path.is_symlink() for path in directory.rglob('*')):
            raise RuntimeError('Unsafe vendored protocol source')
        actual = {str(path.relative_to(directory)): sha(path)
                  for path in directory.rglob('*') if path.is_file()}
        if actual != protocol['sourceFiles']:
            raise RuntimeError('Vendored protocol differs from staged artifact')
        if 'consoleRevision' in protocol:
            with (directory / '.cargo_vcs_info.json').open() as stream:
                verify_protocol_revision(json.load(stream), protocol['consoleRevision'])


def verify_protocol_revision(vcs, revision):
    if not re.fullmatch('[0-9a-f]{40}', revision) or vcs != {
            'git': {'sha1': revision}, 'path_in_vcs': 'crates/management-protocol'}:
        raise RuntimeError('Protocol crate does not match the reviewed console Git revision')


def stage_release(protocol, receipt_path, destination):
    with receipt_path.open() as stream:
        receipt = json.load(stream)
    if (receipt.get('schemaVersion') != 1 or receipt.get('name') != 'yofc-management-protocol'
            or receipt.get('version') != '0.1.0' or receipt.get('file') != protocol.name
            or receipt.get('archiveSize') != protocol.stat().st_size
            or not isinstance(receipt.get('consoleRevision'), str) or not isinstance(receipt.get('sha256'), str)):
        raise RuntimeError('Invalid console protocol release receipt')
    return stage(protocol, receipt['sha256'], destination, receipt['consoleRevision'])


def stage(protocol, expected, destination, revision=None):
    if sha(protocol) != expected or not re.fullmatch('[0-9a-f]{64}', expected):
        raise RuntimeError('Protocol artifact digest mismatch')
    if destination.exists():
        raise RuntimeError('Keep prior staged source; select a new destination')
    # Only regular files/directories under the declared crate prefix; no symlink or path traversal.
    prefix = 'yofc-management-protocol-0.1.0'
    with tarfile.open(protocol) as archive:
        entries = archive.getmembers()
        for member in entries:
            path = Path(member.name)
            if (path.is_absolute() or '..' in path.parts or not path.parts or path.parts[0] != prefix
                    or not (member.isdir() or member.isfile()) or member.size > 8 * 1024 * 1024):
                raise RuntimeError('Unsafe protocol archive')
        if sum(member.size for member in entries) > 32 * 1024 * 1024:
            raise RuntimeError('Oversized protocol archive')
        if revision is not None:
            with archive.extractfile(f'{prefix}/.cargo_vcs_info.json') as stream:
                verify_protocol_revision(json.load(stream), revision)
        destination.mkdir(parents=True)
        # Crate archives normalize mtimes. A fixed path/version can make Cargo
        # reuse generated wire types from an older artifact in a warm target.
        # Bind path dependency identity to the reviewed archive digest as well.
        vendor = destination / 'vendor' / expected
        vendor.mkdir(parents=True)
        # Python 3.11 builds do not all support tar extraction filters.
        # Write only the regular entries admitted above, without restoring
        # executable modes, owners or duplicate paths from a source archive.
        for member in entries:
            target = vendor / member.name
            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
            else:
                target.parent.mkdir(parents=True, exist_ok=True)
                with archive.extractfile(member) as source, target.open('xb') as output:
                    shutil.copyfileobj(source, output)
    manifest = tomllib.loads((vendor / prefix / 'Cargo.toml').read_text())
    if manifest['package']['name'] != 'yofc-management-protocol' or manifest['package']['version'] != '0.1.0':
        raise RuntimeError('Protocol crate identity mismatch')
    # Runtime resources and privileged packaging code belong to the same source
    # cohort as Rust. The exported directory can build its own package.
    sources = source_files()
    records = []
    for source in sources:
        if source.is_symlink():
            raise RuntimeError('Source symlinks are not release inputs')
        relative = source.relative_to(ROOT)
        target = destination / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, target)
        records.append({'path': str(relative), 'sha256': sha(source)})
    cargo = destination / 'Cargo.toml'
    text = cargo.read_text()
    old = 'path = "../kura-management-console/crates/management-protocol"'
    if text.count(old) != 1:
        raise RuntimeError('Agent development protocol mapping changed; inspect before packaging')
    protocol_path = str((vendor / prefix).relative_to(destination))
    cargo.write_text(text.replace(old, 'path = "' + protocol_path + '"'))
    records.append({'path': 'Cargo.toml.staged', 'sha256': sha(cargo)})
    protocol_files = {str(path.relative_to(vendor / prefix)): sha(path)
                      for path in (vendor / prefix).rglob('*') if path.is_file()}
    result = {'schemaVersion': 2, 'protocol': {'file': protocol.name, 'sha256': expected, 'version': '0.1.0',
              'sourcePath': protocol_path, 'sourceFiles': protocol_files},
              'sourceFiles': records, 'siblingSourceRequired': False}
    if revision is not None:
        result['protocol']['consoleRevision'] = revision
    (destination / 'source-manifest.json').write_text(json.dumps(result, indent=2) + '\n')
    return result


def java_bridge(bundle, expected):
    """Validate the reviewed OSGi adapter; installing Rust alone cannot connect Kura."""
    if bundle.is_symlink() or not bundle.is_file() or not re.fullmatch('[0-9a-f]{64}', expected) or sha(bundle) != expected:
        raise RuntimeError('Java bridge artifact digest mismatch')
    try:
        with zipfile.ZipFile(bundle) as archive:
            headers = {}
            key = None
            for line in archive.read('META-INF/MANIFEST.MF').decode('utf-8').splitlines():
                if not line:
                    break
                if line.startswith(' ') and key:
                    headers[key] += line[1:]
                else:
                    key, value = line.split(': ', 1)
                    key = key.lower()
                    if key in headers:
                        raise ValueError('duplicate manifest header')
                    headers[key] = value
            name = headers['bundle-symbolicname'].split(';', 1)[0]
            version = headers['bundle-version']
            if name != 'org.eclipse.kura.management.bridge' or not re.fullmatch(r'\d+\.\d+\.\d+(?:\.[A-Za-z0-9_-]+)?', version):
                raise ValueError('unexpected adapter identity')
            descriptor = 'OSGI-INF/management-bridge.xml'
            if descriptor not in [value.strip() for value in headers.get('service-component', '').split(',')]:
                raise ValueError('adapter component is not declared')
            component = ET.fromstring(archive.read(descriptor))
            implementation = next(x for x in component if x.tag.rsplit('}', 1)[-1] == 'implementation')
            entry = implementation.attrib['class'].replace('.', '/') + '.class'
            if entry not in archive.namelist():
                raise ValueError('adapter implementation is missing')
    except (KeyError, ValueError, StopIteration, zipfile.BadZipFile, ET.ParseError) as error:
        raise RuntimeError('Invalid Java bridge OSGi artifact') from error
    return {'symbolicName': name, 'version': version, 'sha256': expected,
            'path': '/usr/share/kura-management-agent/java/org.eclipse.kura.management.bridge.jar'}


def verify_binary(binary, expected, architecture, version):
    if not re.fullmatch(r'[0-9][A-Za-z0-9.+:~\-]*', version):
        raise RuntimeError('Invalid package version')
    if sha(binary) != expected:
        raise RuntimeError('Binary digest mismatch')
    with binary.open('rb') as source:
        header = source.read(20)
    if len(header) != 20 or header[:6] != b'\x7fELF\x02\x01' or struct.unpack('<H', header[18:20])[0] != {'arm64': 183, 'amd64': 62}[architecture]:
        raise RuntimeError('Expected a matching Linux ELF64 binary')
    versions = subprocess.check_output(['readelf', '--version-info', str(binary)], text=True)
    required = {(int(a), int(b)) for a, b in re.findall(r'GLIBC_(\d+)\.(\d+)', versions)}
    if not required or max(required) > (2, 39):
        raise RuntimeError('Binary does not satisfy the Ubuntu 24.04 glibc floor')
    return max(required)


def bridge_files(reporter=None):
    files = {}
    for ext in ['service', 'timer', 'path']:
        unit = 'yofc-agent-bridge.' + ext
        files['usr/lib/systemd/system/' + unit] = PACKAGING / unit
    if reporter:
        files['usr/lib/yofc-agent-bridge/yofc-agent-bridge'] = reporter
        files['usr/lib/systemd/system/yofc-agent-bridge-observer.service'] = PACKAGING / 'yofc-agent-bridge-observer.service'
    return files


STANDALONE_ADMIN = '/usr/lib/yofc-agent-bridge/yofc-agent-admin'


def standalone_service():
    # Earlier paired gateways have neither the new host tool nor a Rust
    # yofcgw wrapper. Never fall back to a predecessor's interpreter.
    text = (PACKAGING / 'yofc-agent-bridge.service').read_text()
    for before, after in (
            (f'ExecStart={ADMIN} auto-bridge', f'ExecStart={STANDALONE_ADMIN} auto-bridge'),
            ('ExecStartPost=-/usr/bin/yofcgw notify', f'ExecStartPost=-{STANDALONE_ADMIN} gateway notify')):
        if text.splitlines().count(before) != 1:
            raise RuntimeError('Review the standalone bridge service entry points')
        text = text.replace(before + '\n', after + '\n')
    return text.encode()


def bridge_deb(binary, expected, architecture, version, destination, source_manifest, *,
               admin_binary, admin_sha256):
    if not admin_binary or not admin_sha256 or admin_sha256 == expected:
        raise RuntimeError('Standalone bridge needs its own reviewed administrator')
    verify_binary(admin_binary, admin_sha256, architecture, version)
    files = bridge_files(binary)
    files[STANDALONE_ADMIN.lstrip('/')] = admin_binary
    files['usr/lib/systemd/system/yofc-agent-bridge.service'] = standalone_service()
    files['usr/share/yofc-agent-bridge/source-manifest.json'] = source_manifest
    watch = 'yofc-agent-bridge.path yofc-agent-bridge.timer'
    observer = 'yofc-agent-bridge-observer.service'
    # Enabling the observer must not activate an intentionally stopped Agent,
    # or depend on an Agent waiting for its old grant to be retired.
    actions = {
        'preinst': '''case "$1" in install|upgrade)
    test -f /usr/share/kura-management-agent/package-v2 || {
      echo 'Standalone bridge requires a native Agent' >&2
      exit 1
    }
  esac''',
        'postinst': f'''systemctl daemon-reload
  systemctl enable --now {watch}
  systemctl enable {observer}
  if systemctl is-active --quiet kura-management-agent-v2.service; then
    systemctl restart {observer}
  fi
  systemctl --no-block start yofc-agent-bridge.service''',
        'prerm': f'case "$1" in remove|deconfigure) systemctl disable --now {watch} {observer} ;; esac',
        'postrm': 'systemctl daemon-reload',
    }
    return companion_deb(binary, expected, architecture, version, destination, source_manifest,
                         'bridge', files, actions, 'Automatic local Kura bridge for CSR-paired management Agents')


def logs_deb(binary, expected, architecture, version, destination, source_manifest):
    files = {'usr/lib/yofc-agent-logs/yofc-agent-logs': binary,
             'usr/share/yofc-agent-logs/source-manifest.json': source_manifest}
    for unit in ['yofc-agent-logs.service', 'yofc-agent-journal.socket', 'yofc-agent-journal@.service',
                 'yofc-agent-kura-log.socket', 'yofc-agent-kura-log@.service']:
        files['usr/lib/systemd/system/' + unit] = PACKAGING / unit
    actions = {
        'postinst': 'systemctl daemon-reload',
        'prerm': 'case "$1" in remove|deconfigure) systemctl disable --now yofc-agent-logs.service ;; esac',
        'postrm': 'systemctl daemon-reload',
    }
    return companion_deb(binary, expected, architecture, version, destination, source_manifest,
                         'logs', files, actions, 'Optional log reader for the paired native management Agent')


def companion_deb(binary, expected, architecture, version, destination, source_manifest,
                  component, files, actions, description):
    verify_binary(binary, expected, architecture, version)
    verify_source_manifest(json.loads(source_manifest.read_text()))
    root = destination / 'root'
    destination.mkdir(parents=True)
    for name, source in files.items():
        target = root / name
        target.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(source, bytes):
            target.write_bytes(source)
        else:
            shutil.copyfile(source, target)
        target.chmod(0o755 if source == binary or name == STANDALONE_ADMIN.lstrip('/') else 0o644)
    control = root / 'DEBIAN'
    control.mkdir()
    (control / 'control').write_text(f'''Package: kura-management-agent-{component}
Version: {version}
Architecture: {architecture}
Section: admin
Priority: optional
Maintainer: YOFC Kura maintainers
Depends: kura-management-agent, systemd, libc6 (>= 2.39), libgcc-s1
Description: {description}
''')
    for script, action in actions.items():
        path = control / script
        path.write_text('#!/bin/sh\nset -eu\nif test -d /run/systemd/system; then\n  ' + action + '\nfi\n')
        path.chmod(0o755)
    normalize_deb_modes(root)
    package = destination / f'kura-management-agent-{component}_{version}_{architecture}.deb'
    subprocess.run(['dpkg-deb', '--root-owner-group', '--build', str(root), str(package)], check=True)
    receipt = {'package': str(package), 'version': version, 'sha256': sha(package),
               'binarySha256': expected, 'sourceManifestSha256': sha(source_manifest),
               'files': {name: sha(root / name) for name in files}}
    (destination / 'package.json').write_text(json.dumps(receipt, indent=2) + '\n')
    return receipt


def deb(binary, expected, architecture, version, destination, source_manifest, bridge_bundle, bridge_expected,
        core_loader_sha256=None, runtime_profile='legacy-root-v1', bridge_reporter=None, reporter_sha256=None,
        *, admin_binary=None, admin_sha256=None):
    if runtime_profile not in ['legacy-root-v1', 'native-nonroot-v1']:
        raise RuntimeError('Explicit supported runtime profile required')
    maximum_glibc = verify_binary(binary, expected, architecture, version)
    if not admin_binary or not admin_sha256 or admin_sha256 == expected:
        raise RuntimeError('A separately reviewed yofc-agent-admin binary and checksum are required')
    maximum_glibc = max(maximum_glibc, verify_binary(admin_binary, admin_sha256, architecture, version))
    provenance = json.loads(source_manifest.read_text())
    verify_source_manifest(provenance)
    if not re.fullmatch('[0-9a-f]{64}', provenance['protocol']['sha256']):
        raise RuntimeError('Checksummed protocol/source provenance required')
    bridge = java_bridge(bridge_bundle, bridge_expected)
    native = runtime_profile == 'native-nonroot-v1'
    if native:
        with zipfile.ZipFile(bridge_bundle) as archive:
            if 'org/eclipse/kura/management/bridge/AgentPeerPolicy.class' not in archive.namelist():
                raise RuntimeError('Native package requires the reviewed exact native Java peer policy')
    if not isinstance(core_loader_sha256, str) or not re.fullmatch('[0-9a-f]{64}', core_loader_sha256):
        raise RuntimeError('Reviewed Core optional-adapter loader checksum required')
    bridge.update(coreLoaderProtocol=1, coreLoaderSha256=core_loader_sha256)
    if destination.exists():
        raise RuntimeError('Keep prior package output; select a new destination')
    destination.mkdir(parents=True)
    root = destination / 'root'
    entries = [
        (binary, 'usr/bin/yofc-management-agent', 0o755),
        (admin_binary, ADMIN.lstrip('/'), 0o755),
        (PACKAGING / 'kura-management-package-updater.socket', 'usr/lib/systemd/system/kura-management-package-updater.socket', 0o644),
        (PACKAGING / 'kura-management-package-updater@.service', 'usr/lib/systemd/system/kura-management-package-updater@.service', 0o644),
        (PACKAGING / 'kura-management-agent.service', 'usr/lib/systemd/system/kura-management-agent.service', 0o644),
        (PACKAGING / 'agent.env.example', 'usr/share/doc/kura-management-agent/agent.env.example', 0o644),
        (PACKAGING / 'system-control.json.example', 'usr/share/doc/kura-management-agent/system-control.json.example', 0o644),
        (PACKAGING / 'recovery.conf.example', 'usr/share/doc/kura-management-agent/recovery.conf.example', 0o644),
        (PACKAGING / 'core-snapshot-validator.json.example', 'usr/share/doc/kura-management-agent/core-snapshot-validator.json.example', 0o644),
        (PACKAGING / 'network.conf.example', 'usr/share/doc/kura-management-agent/network.conf.example', 0o644),
        (source_manifest, 'usr/share/kura-management-agent/source-manifest.json', 0o644),
        (bridge_bundle, bridge['path'].lstrip('/'), 0o644),
        *((PACKAGING / name, path.lstrip('/'), 0o644) for path, name in READER_FILES.items()),
        *((PACKAGING / name, path.lstrip('/'), 0o644) for path, name in NATIVE_FILES.items() if native),
    ]
    if native:
        if bridge_reporter:
            maximum_glibc = max(maximum_glibc, verify_binary(bridge_reporter, reporter_sha256, architecture, version))
        entries.extend((source, path, 0o755 if source == bridge_reporter else 0o644)
                       for path, source in bridge_files(bridge_reporter).items())
        entries.append((PACKAGING / 'yofc-jvm-observer@.service', 'usr/lib/systemd/system/yofc-jvm-observer@.service', 0o644))
        entries.append((PACKAGING / 'kura-nm-startup.conf', 'usr/share/kura-management-agent/kura-nm-startup.conf', 0o644))
    if not native:
        unit_path = 'usr/lib/systemd/system/' + FIREWALL_BOOT_UNIT
        unit = PACKAGING / FIREWALL_BOOT_UNIT
        entries.append((unit, unit_path, 0o644))
        firewall_boot = {'schemaVersion': 1, 'runtimeProfile': runtime_profile,
                         'unitPath': '/' + unit_path, 'unitSha256': sha(unit)}
        publisher = PACKAGING / ROOT_FENCE_UNIT
        publisher_path = 'usr/lib/systemd/system/' + ROOT_FENCE_UNIT
        entries.append((publisher, publisher_path, 0o644))
        root_fence = {'schemaVersion': 1, 'unitPath': '/' + publisher_path, 'unitSha256': sha(publisher),
                      'binarySha256': expected, 'sourceManifestSha256': sha(source_manifest),
                      'setupSha256': admin_sha256, 'coreLoaderSha256': core_loader_sha256,
                      'bridgeSha256': bridge_expected}
        entries.extend((PACKAGING / name, path, 0o644) for name, path in FENCE_READER_FILES.values())
        fence_reader = {'schemaVersion': 1, 'coreLoaderSha256': core_loader_sha256, 'bridgeSha256': bridge_expected,
                        'scriptSha256': admin_sha256,
                        **{field: sha(PACKAGING / name) for field, (name, _) in FENCE_READER_FILES.items()}}
    for source, path, mode in entries:
        target = root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, target)
        target.chmod(mode)
    if not native:
        (root / FIREWALL_BOOT_META).write_text(json.dumps(firewall_boot, indent=2) + '\n')
        (root / ROOT_FENCE_META).write_text(json.dumps(root_fence, indent=2) + '\n')
        (root / FENCE_READER_META).write_text(json.dumps(fence_reader, indent=2) + '\n')
    marker = root / 'usr/share/kura-management-agent/package-v1'
    marker.write_text('kura-management-agent-v1\n')
    if native:
        marker.unlink()
        (root / 'usr/share/kura-management-agent/package-v2').write_text('kura-management-agent-v2\n')
        (root / 'usr/share/kura-management-agent/native-profile.json').write_text(json.dumps(native_profile(admin_sha256), indent=2) + '\n')
    (root / 'usr/share/kura-management-agent/java-bridge.json').write_text(json.dumps(bridge, indent=2) + '\n')
    reader = enrollment_reader(admin_sha256)
    (root / 'usr/share/kura-management-agent/enrollment-reader.json').write_text(json.dumps(reader, indent=2) + '\n')
    entry_point(root, 'usr/sbin/kura-agent-setup', 'native' if native else 'legacy')
    if native:
        entry_point(root, 'usr/sbin/kura-agent-pair', 'pair')
        entry_point(root, 'usr/bin/yofcgw', 'gateway')
    control = root / 'DEBIAN'
    control.mkdir()
    optional_dependencies = 'Conflicts: kura-management-agent-bridge\nReplaces: kura-management-agent-bridge\n' if native else 'Suggests: nftables\n'
    (control / 'control').write_text(f'''Package: kura-management-agent
Version: {version}
Architecture: {architecture}
Section: admin
Priority: optional
Maintainer: YOFC Kura maintainers
Pre-Depends: libc6 (>= 2.39), libgcc-s1
Depends: openssl, systemd, passwd, iproute2, util-linux, apt{', curl' if native else ', netplan.io'}
{optional_dependencies}Description: Independent YOFC Rust gateway management agent
 Explicit registered mTLS identity and OS UID authorization. No automatic network takeover.
''')
    pair = ({'sourceManifestSha256': sha(source_manifest), 'binarySha256': expected,
             'unitSha256': sha(PACKAGING / 'kura-management-agent-v2.service')}
            if native else {'version': version, 'binarySha256': expected, 'bridgeSha256': bridge_expected})
    image = (root / ADMIN.lstrip('/')).read_bytes()
    for name in ['preinst', 'postinst', 'prerm', 'postrm']:
        script = control / name
        script.write_bytes(hook_bytes(image, script=name, profile=runtime_profile, version=version,
                                      loader=core_loader_sha256, pair=pair, expected=admin_sha256))
        script.chmod(0o755)
    normalize_deb_modes(root)
    package = destination / f'kura-management-agent_{version}_{architecture}.deb'
    # Each control hook has to work with the payload absent. Keep the four
    # role-bound trailers and make xz reuse the shared ELF across them.
    # A single stream avoids independent blocks at worker boundaries.
    subprocess.run(['dpkg-deb', '--root-owner-group', '-Zxz', '-z7', '--threads-max=1',
                    '--build', str(root), str(package)], check=True)
    receipt = {'package': str(package), 'sha256': sha(package), 'binarySha256': expected,
               'architecture': architecture, 'maximumGlibc': '.'.join(map(str, maximum_glibc)),
               'sourceManifestSha256': sha(source_manifest), 'javaBridge': bridge, 'enrollmentReader': reader}
    if package.stat().st_size > 64 * 1024 * 1024:
        raise RuntimeError('Agent release exceeds the reviewed 64 MiB delivery limit')
    receipt['runtimeProfile'] = runtime_profile
    receipt['adminSha256'] = admin_sha256
    if not native:
        receipt['firewallBoot'] = firewall_boot
        receipt['rootFence'] = root_fence
        receipt['rootFenceReader'] = fence_reader
    if native:
        receipt['nativeProfile'] = native_profile(admin_sha256)
    (destination / 'package.json').write_text(json.dumps(receipt, indent=2) + '\n')
    return receipt


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='action', required=True)
    source = sub.add_parser('source')
    source.add_argument('--protocol', type=Path, required=True)
    protocol_review = source.add_mutually_exclusive_group(required=True)
    protocol_review.add_argument('--sha256')
    protocol_review.add_argument('--protocol-release', type=Path)
    source.add_argument('--destination', type=Path, required=True)
    for component in ['logs-deb', 'bridge-deb']:
        companion = sub.add_parser(component)
        companion.add_argument('--binary', type=Path, required=True)
        companion.add_argument('--sha256', required=True)
        companion.add_argument('--architecture', choices=['arm64', 'amd64'], required=True)
        companion.add_argument('--version', required=True)
        companion.add_argument('--destination', type=Path, required=True)
        companion.add_argument('--source-manifest', type=Path, required=True)
        if component == 'bridge-deb':
            companion.add_argument('--admin-binary', type=Path, required=True)
            companion.add_argument('--admin-sha256', required=True)
    package = sub.add_parser('deb')
    package.add_argument('--binary', type=Path, required=True)
    package.add_argument('--admin-binary', type=Path, required=True)
    package.add_argument('--admin-sha256', required=True)
    package.add_argument('--sha256', required=True)
    package.add_argument('--architecture', choices=['arm64', 'amd64'], required=True)
    package.add_argument('--version', required=True)
    package.add_argument('--destination', type=Path, required=True)
    package.add_argument('--source-manifest', type=Path, required=True)
    package.add_argument('--bridge-reporter', type=Path)
    package.add_argument('--reporter-sha256')
    package.add_argument('--bridge-bundle', type=Path, required=True)
    package.add_argument('--bridge-sha256', required=True)
    package.add_argument('--core-loader-sha256', required=True)
    package.add_argument('--runtime-profile', choices=['legacy-root-v1', 'native-nonroot-v1'], required=True)
    observer = sub.add_parser('nm-observer-deb')
    observer.add_argument('--version', required=True)
    observer.add_argument('--destination', type=Path, required=True)
    observer.add_argument('--source-manifest', type=Path, required=True)
    args = parser.parse_args()
    if args.action == 'source':
        if args.protocol_release is None:
            result = stage(args.protocol, args.sha256, args.destination)
        else:
            result = stage_release(args.protocol, args.protocol_release, args.destination)
    elif args.action == 'bridge-deb':
        result = bridge_deb(args.binary, args.sha256, args.architecture, args.version, args.destination,
                            args.source_manifest, admin_binary=args.admin_binary, admin_sha256=args.admin_sha256)
    elif args.action == 'logs-deb':
        result = logs_deb(args.binary, args.sha256, args.architecture, args.version, args.destination, args.source_manifest)
    elif args.action == 'nm-observer-deb':
        result = nm_observer_deb(args.version, args.destination, args.source_manifest)
    else:
        result = deb(args.binary, args.sha256, args.architecture, args.version, args.destination, args.source_manifest,
                     args.bridge_bundle, args.bridge_sha256, args.core_loader_sha256, args.runtime_profile, args.bridge_reporter, args.reporter_sha256,
                     admin_binary=args.admin_binary, admin_sha256=args.admin_sha256)
    print(json.dumps(result, indent=2))
