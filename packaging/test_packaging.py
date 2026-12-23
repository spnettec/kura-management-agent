# SPDX-License-Identifier: EPL-2.0
"""Build-time tests. Runtime and maintainer behavior is tested in Rust."""
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import tarfile
import tempfile
import unittest
import zipfile
from unittest.mock import patch


def load(name):
    spec = importlib.util.spec_from_file_location('agent_package_' + name, Path(__file__).parent / (name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


build = load('build')


class SourceArtifactTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)

    def test_archive_root_control_and_payload_modes_ignore_build_umask(self):
        root = self.root / 'root'
        control = root / 'DEBIAN'
        control.mkdir(parents=True)
        hook = control / 'preinst'
        hook.touch()
        hook.chmod(0o755)
        data = control / 'control'
        data.touch()
        for mask in (0, 0o077):
            root.chmod(0o777 & ~mask)
            control.chmod(0o777 & ~mask)
            data.chmod(0o666 & ~mask)
            build.normalize_deb_modes(root)
            self.assertEqual([p.stat().st_mode & 0o7777 for p in (root, control, hook, data)],
                             [0o755, 0o755, 0o755, 0o644])
        (root / 'escape').symlink_to(self.root)
        with self.assertRaisesRegex(RuntimeError, 'symlink'):
            build.normalize_deb_modes(root)

    def artifact(self, unsafe=False, marker='', revision=None):
        path = self.root / 'protocol.crate'
        with tarfile.open(path, 'w:gz') as archive:
            content = ('[package]\nname="yofc-management-protocol"\nversion="0.1.0"\n# ' + marker + '\n').encode()
            item = tarfile.TarInfo('yofc-management-protocol-0.1.0/Cargo.toml')
            item.size = len(content)
            archive.addfile(item, io.BytesIO(content))
            if revision is not None:
                content = json.dumps({'git': {'sha1': revision}, 'path_in_vcs': 'crates/management-protocol'}).encode()
                item = tarfile.TarInfo('yofc-management-protocol-0.1.0/.cargo_vcs_info.json')
                item.size = len(content)
                archive.addfile(item, io.BytesIO(content))
            if unsafe:
                item = tarfile.TarInfo('yofc-management-protocol-0.1.0/../../escape')
                archive.addfile(item, io.BytesIO())
        return path

    def test_protocol_release_receipt_binds_the_archive_to_its_console_revision(self):
        revision = '1' * 40
        artifact = self.artifact(revision=revision)
        receipt = self.root / 'protocol-release.json'
        release = {'schemaVersion': 1, 'name': 'yofc-management-protocol', 'version': '0.1.0',
                   'file': artifact.name, 'archiveSize': artifact.stat().st_size,
                   'sha256': build.sha(artifact), 'consoleRevision': revision}
        receipt.write_text(json.dumps(release))
        destination = self.root / 'staged'
        manifest = build.stage_release(artifact, receipt, destination)
        self.assertEqual(manifest['protocol']['consoleRevision'], revision)
        with patch.object(build, 'ROOT', destination):
            build.verify_source_manifest(manifest)
        receipt.write_text(json.dumps({**release, 'consoleRevision': '2' * 40}))
        rejected = self.root / 'rejected'
        with self.assertRaisesRegex(RuntimeError, 'reviewed console Git revision'):
            build.stage_release(artifact, receipt, rejected)
        self.assertFalse(rejected.exists())

    def test_artifact_stage_is_self_contained_and_checksum_bound(self):
        artifact = self.artifact()
        destination = self.root / 'source'
        result = build.stage(artifact, build.sha(artifact), destination)
        self.assertFalse(result['siblingSourceRequired'])
        cargo = (destination / 'Cargo.toml').read_text()
        self.assertNotIn('path = "../', cargo)
        self.assertIn('path = "' + result['protocol']['sourcePath'] + '"', cargo)
        self.assertTrue((destination / result['protocol']['sourcePath'] / 'Cargo.toml').is_file())
        with self.assertRaises(RuntimeError):
            build.stage(artifact, '0' * 64, self.root / 'other')

    def test_same_version_different_protocol_content_has_a_distinct_cargo_identity(self):
        artifact = self.artifact(marker='old wire contract')
        old = build.stage(artifact, build.sha(artifact), self.root / 'old')
        old_bytes = (self.root / 'old/Cargo.toml').read_bytes()
        artifact = self.artifact(marker='new wire contract')
        new = build.stage(artifact, build.sha(artifact), self.root / 'new')
        self.assertEqual(old['protocol']['version'], new['protocol']['version'])
        self.assertNotEqual(old['protocol']['sourcePath'], new['protocol']['sourcePath'])
        self.assertEqual(old_bytes, (self.root / 'old/Cargo.toml').read_bytes())

    def test_package_code_and_service_are_exported_and_verified_with_rust(self):
        artifact = self.artifact()
        destination = self.root / 'source'
        result = build.stage(artifact, build.sha(artifact), destination)
        records = {row['path']: row['sha256'] for row in result['sourceFiles']}
        for name in ('build.py', 'kura-management-agent-v2.service', 'kura-management-agent.service', build.FIREWALL_BOOT_UNIT):
            relative = 'packaging/' + name
            self.assertEqual(build.sha(build.ROOT / relative), records[relative])
            self.assertEqual(records[relative], build.sha(destination / relative))
        with patch.object(build, 'ROOT', destination):
            build.verify_source_manifest(result)
            for relative in ('src/bin/yofc-agent-admin.rs', 'src/bin/admin/native/lifecycle.rs', 'src/main.rs', 'packaging/kura-management-agent.service',
                             'crates/firewall-policy/Cargo.toml', 'crates/firewall-policy/src/netlink.rs',
                             'crates/firewall-policy/src/witness.rs', 'crates/firewall-policy/src/witness/compat.rs'):
                path = destination / relative
                original = path.read_bytes()
                path.write_bytes(original + b'\n# source cohort drift\n')
                with self.assertRaisesRegex(RuntimeError, 'differs from staged'):
                    build.verify_source_manifest(result)
                path.write_bytes(original)

    def test_vendored_protocol_and_complete_source_set_are_rechecked(self):
        artifact = self.artifact()
        destination = self.root / 'source'
        result = build.stage(artifact, build.sha(artifact), destination)
        with patch.object(build, 'ROOT', destination):
            build.verify_source_manifest(result)
            protocol = destination / result['protocol']['sourcePath'] / 'Cargo.toml'
            protocol.write_text(protocol.read_text() + '\n# changed vendor\n')
            with self.assertRaisesRegex(RuntimeError, 'Vendored protocol differs'):
                build.verify_source_manifest(result)
        incomplete = {**result, 'sourceFiles': result['sourceFiles'][1:]}
        with self.assertRaisesRegex(RuntimeError, 'exact source set'):
            build.verify_source_manifest(incomplete)

    def test_unsafe_protocol_source_path_and_old_manifest_are_rejected(self):
        artifact = self.artifact()
        result = build.stage(artifact, build.sha(artifact), self.root / 'source')
        with self.assertRaises(RuntimeError):
            build.verify_source_manifest({**result, 'schemaVersion': 1})
        with self.assertRaisesRegex(RuntimeError, 'protocol source path'):
            build.verify_source_manifest({**result, 'protocol': {**result['protocol'], 'sourcePath': '../../outside'}})

    def test_compile_time_firewall_templates_are_exported_and_checksum_bound(self):
        artifact = self.artifact()
        destination = self.root / 'source'
        result = build.stage(artifact, build.sha(artifact), destination)
        records = {row['path']: row['sha256'] for row in result['sourceFiles']}
        for name in ['ip-icmp-on.save', 'ip-icmp-off.save', 'ip6-icmp-on.save', 'ip6-icmp-off.save']:
            relative = Path('src/firewall/original/templates') / name
            self.assertEqual((build.ROOT / relative).read_bytes(), (destination / relative).read_bytes())
            self.assertEqual(records[str(relative)], build.sha(destination / relative))

    def test_non_rust_resource_symlinks_cannot_enter_the_source_artifact(self):
        artifact = self.artifact()
        source = self.root / 'crate'
        (source / 'src').mkdir(parents=True)
        for name in ['Cargo.toml', 'Cargo.lock', 'rust-toolchain.toml']:
            (source / name).write_bytes((build.ROOT / name).read_bytes())
        outside = self.root / 'outside.save'
        outside.write_text('not a source input')
        (source / 'src/template.save').symlink_to(outside)
        with patch.object(build, 'ROOT', source), self.assertRaisesRegex(RuntimeError, 'Source symlinks'):
            build.stage(artifact, build.sha(artifact), self.root / 'source')

    def test_protocol_archive_cannot_escape_or_replace_staging(self):
        artifact = self.artifact(unsafe=True)
        with self.assertRaises(RuntimeError):
            build.stage(artifact, build.sha(artifact), self.root / 'source')
        self.assertFalse((self.root / 'source').exists())

    def test_non_linux_binary_is_rejected_before_packaging(self):
        binary = self.root / 'agent'
        binary.write_bytes(b'not a Linux ELF64')
        with self.assertRaisesRegex(RuntimeError, 'ELF64'):
            build.deb(binary, build.sha(binary), 'arm64', '0.1.0~test1', self.root / 'deb', self.root / 'manifest.json',
                      self.root / 'bridge.jar', '0' * 64)


class JavaBridgeArtifactTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)

    def bundle(self, name='org.eclipse.kura.management.bridge', implementation=True):
        """Metadata-only test JAR; actual runtime acceptance uses a compiled bundle."""
        path = self.root / 'bridge.jar'
        with zipfile.ZipFile(path, 'w') as archive:
            archive.writestr('META-INF/MANIFEST.MF',
                             'Manifest-Version: 1.0\r\nBundle-SymbolicName: ' + name +
                             ';singleton:=true\r\nBundle-Version: 1.0.0.test\r\n'
                             'Service-Component: OSGI-INF/other.xml,\r\n OSGI-INF/management-bridge.xml\r\n\r\n')
            archive.writestr('OSGI-INF/management-bridge.xml',
                             '<component><implementation class="org.eclipse.kura.management.bridge.Bridge"/></component>')
            if implementation:
                archive.writestr('org/eclipse/kura/management/bridge/Bridge.class', b'metadata-only-fixture')
        return path

    def test_reviewed_adapter_metadata_is_bound_to_actual_archive_bytes(self):
        path = self.bundle()
        metadata = build.java_bridge(path, build.sha(path))
        self.assertEqual(metadata['sha256'], build.sha(path))
        self.assertEqual(metadata['symbolicName'], 'org.eclipse.kura.management.bridge')
        with self.assertRaisesRegex(RuntimeError, 'digest mismatch'):
            build.java_bridge(path, '0' * 64)

    def test_matching_digest_cannot_substitute_an_unrelated_bundle(self):
        path = self.bundle(name='unrelated.bundle')
        with self.assertRaisesRegex(RuntimeError, 'Invalid Java bridge'):
            build.java_bridge(path, build.sha(path))

    def test_missing_adapter_implementation_is_rejected(self):
        path = self.bundle(implementation=False)
        with self.assertRaisesRegex(RuntimeError, 'Invalid Java bridge'):
            build.java_bridge(path, build.sha(path))


class RustPackageTests(unittest.TestCase):
    def test_every_service_has_a_native_entrypoint(self):
        for path in build.PACKAGING.glob('*.service'):
            unit = path.read_text()
            with self.subTest(path.name):
                self.assertNotIn('python', unit.lower())
                self.assertNotIn('.py', unit)
        required = {
            'kura-management-agent-v2.service': 'native check --publish-snapshot-validation-peer',
            'kura-management-agent.service': 'legacy check',
            'kura-management-agent-enrollment@.service': 'stage-relay',
            'kura-management-enrollment-reader@.service': 'stage-reader',
            'kura-management-package-updater@.service': 'packages',
            'kura-management-nm-fence-reader@.service': 'fence-reader %n',
            'kura-management-nm-fence@.service': 'legacy publish-nm-fence --operation-id %i',
            'yofc-agent-bridge.service': 'auto-bridge',
        }
        for name, operation in required.items():
            with self.subTest(name):
                self.assertIn(build.ADMIN + ' ' + operation + '\n', (build.PACKAGING / name).read_text())

    def test_standalone_bridge_is_self_contained_on_predecessors(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            admin = base / 'admin'
            observer = base / 'observer'
            manifest = base / 'manifest.json'
            manifest.write_text('{}')
            admin.write_bytes(b'controller fixture')
            observer.write_bytes(b'observer fixture')
            out = base / 'output'
            with patch.object(build, 'verify_binary') as verify, patch.object(build, 'verify_source_manifest'), \
                    patch.object(build.subprocess, 'run', side_effect=lambda argv, **_: Path(argv[-1]).touch()):
                receipt = build.bridge_deb(observer, build.sha(observer), 'arm64', '1.2-3', out, manifest,
                                           admin_binary=admin, admin_sha256=build.sha(admin))
                self.assertEqual(verify.call_count, 2)
                verify.assert_any_call(admin, build.sha(admin), 'arm64', '1.2-3')
            root = out / 'root'
            path = build.STANDALONE_ADMIN.lstrip('/')
            self.assertEqual(build.sha(root / path), build.sha(admin))
            self.assertEqual(receipt['files'][path], build.sha(admin))
            self.assertEqual((root / path).stat().st_mode & 0o777, 0o755)
            unit = (root / 'usr/lib/systemd/system/yofc-agent-bridge.service').read_text()
            self.assertIn('ExecStart=/' + path + ' auto-bridge\n', unit)
            self.assertIn('ExecStartPost=-/' + path + ' gateway notify\n', unit)
            self.assertNotIn(build.ADMIN, unit)
            self.assertNotIn('/usr/bin/yofcgw', unit)
            self.assertIn('package-v2', (root / 'DEBIAN/preinst').read_text())
            self.assertNotIn('kura-management-agent (=', (root / 'DEBIAN/control').read_text())

    def test_reader_and_profile_pin_the_identical_executable(self):
        digest = hashlib.sha256(b'compiled controller').hexdigest()
        reader = build.enrollment_reader(digest)['files']
        native = build.native_profile(digest)['files']
        self.assertEqual(native[build.ADMIN], digest)
        self.assertEqual(len(reader), 3)
        self.assertEqual(len(native), 6)
        self.assertEqual(reader, {path: native[path] for path in reader})
        self.assertFalse(any(path.endswith('.py') for path in native))

    def test_hook_contains_only_the_pinned_executable_and_canonical_metadata(self):
        image = b'\x7fELF\x02\x01' + bytes(33)
        digest = hashlib.sha256(image).hexdigest()
        for profile in ('legacy-root-v1', 'native-nonroot-v1'):
            for hook in ('preinst', 'postinst', 'prerm', 'postrm'):
                blob = build.hook_bytes(image, script=hook, profile=profile, version='0.1.0-1',
                                        loader='0'*64, pair={'sample':True}, expected=digest)
                marker = b'YOFC-DEB-HOOK-v1\n'
                self.assertTrue(blob.endswith(marker))
                rest = blob[:-len(marker)]
                size = int.from_bytes(rest[-4:], 'big')
                self.assertEqual(rest[:-4-size], image)
                encoded = rest[-4-size:-4]
                data = json.loads(encoded)
                self.assertEqual(data['adminSha256'], digest)
                self.assertEqual(data['profile'], profile)
                self.assertEqual(data['script'], hook)
                self.assertEqual(encoded, (json.dumps(data, sort_keys=True, separators=(',', ':'))+'\n').encode())

    def test_wrong_digest_and_oversized_receipt_are_rejected(self):
        image = b'\x7fELF'
        opts = dict(script='preinst', profile='native-nonroot-v1', version='1', loader='0'*64)
        with self.assertRaises(RuntimeError):
            build.hook_bytes(image, expected='0'*64, pair={}, **opts)
        with self.assertRaises(RuntimeError):
            build.hook_bytes(image, expected=hashlib.sha256(image).hexdigest(), pair={'bad':'X'*4096}, **opts)

    def test_no_interpreted_admin_is_exported(self):
        programs = {p.relative_to(build.ROOT).as_posix() for p in build.source_files() if p.suffix=='.py'}
        self.assertEqual(programs, {'packaging/build.py','packaging/test_packaging.py'})
        with tempfile.TemporaryDirectory() as d:
            for role in ('native','legacy','gateway','pair'):
                build.entry_point(Path(d), 'usr/bin/tool', role)
                script = Path(d)/'usr/bin/tool'
                self.assertEqual(script.stat().st_mode & 0o777, 0o755)
                self.assertEqual(script.read_text(), '#!/bin/sh\nexec '+build.ADMIN+' '+role+' "$@"\n')


if __name__ == '__main__':
    unittest.main()
