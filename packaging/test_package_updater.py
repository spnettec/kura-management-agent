"""Exercise the root helper without running dpkg or requiring elevated privileges."""
from pathlib import Path
import hashlib
import os
import tempfile
import unittest
from unittest.mock import patch, Mock
import uuid

import package_updater as updater


class PackageUpdaterTest(unittest.TestCase):
    def setUp(self):
        self.item = dict(package="kura-wires", version="1.0-1", state="installed")
        self.req = dict(action="remove", package="kura-wires", expectedVersion="1.0-1")
        self.rows = {"kura-wires": self.item}

    def test_inventory_filters_unrelated_and_removed_packages(self):
        raw = ("libc6\t4\tinstalled\nkura-core\t5\tconfig-files\n"
               "kura-management-agent\t2\tinstalled\nkura-wires\t1.0-1\tinstalled\n")
        with patch.object(updater, "run", return_value=Mock(stdout=raw, returncode=0)):
            self.assertEqual(updater.handle_install(dict(action="inventory")),
                             dict(packages=[self.item]))

    def test_removal_requires_known_installed_module_and_current_version(self):
        with patch.object(updater, "inventory", return_value=self.rows), patch.object(updater, "run") as run:
            for change, error in [
                ({"action": "purge"}, "INVALID_ARGUMENT"),
                ({"package": "kura-management-agent"}, "FORBIDDEN"),
                ({"package": "openssh-server"}, "FORBIDDEN"),
                ({"expectedVersion": "0.1"}, "CONFLICT"),
                ({"package": "kura-core", "expectedVersion": ""}, "NOT_FOUND"),
            ]:
                self.assertEqual(updater.handle_install(self.req | change), {"error": error})
            self.item["state"] = "unpacked"
            self.assertEqual(updater.handle_install(self.req), {"error": "CONFLICT"})
            run.assert_not_called()

    def test_dependency_conflict_stops_at_dry_run(self):
        with patch.object(updater, "inventory", return_value=self.rows), \
             patch.object(updater, "run", return_value=Mock(returncode=1)) as run:
            self.assertEqual(updater.handle_install(self.req), {"error": "CONFLICT"})
            run.assert_called_once_with("/usr/bin/dpkg", "--no-act", "--remove", "kura-wires")

    def test_removal_never_purges_or_cascades(self):
        with patch.object(updater, "inventory", side_effect=[self.rows, {}]), \
             patch.object(updater, "run", return_value=Mock(returncode=0)) as run:
            self.assertTrue(updater.handle_install(self.req)["removed"])
            self.assertEqual(run.call_args.args, ("/usr/bin/dpkg", "--remove", "kura-wires"))

    def test_version_rules_delegate_ordering_to_dpkg(self):
        self.assertTrue(updater.allowed_version("install", None, "1"))
        self.assertFalse(updater.allowed_version("install", "1", "1"))
        self.assertTrue(updater.allowed_version("reinstall", "1", "1"))
        self.assertFalse(updater.allowed_version("reinstall", "1", "2"))
        with patch.object(updater, "run", return_value=Mock(returncode=1)) as run:
            self.assertFalse(updater.allowed_version("upgrade", "2", "1"))
            run.assert_called_once_with("/usr/bin/dpkg", "--compare-versions", "1", "gt", "2")

    def test_artifact_pinned_before_inspection(self):
        with tempfile.TemporaryDirectory() as temp, patch.object(updater, "STAGING_DIR", Path(temp)):
            path = Path(temp) / f"staged-{uuid.uuid4()}.deb"
            binary = b"!<arch>\ncontent"
            path.write_bytes(binary)
            request = dict(path=str(path), sizeBytes=len(binary), sha256=hashlib.sha256(binary).hexdigest())
            dst = Path(temp) / "isolated.deb"
            updater.checked_copy(request, dst)
            path.write_bytes(b"!<arch>\nchanged")
            self.assertEqual(dst.read_bytes(), binary)
            with self.assertRaises(ValueError):
                updater.checked_copy(request, dst.with_suffix(".changed"))
            path.unlink()
            path.symlink_to(dst)
            with self.assertRaises(OSError):
                updater.checked_copy(request, dst.with_suffix(".link"))
            path.unlink()
            os.link(dst, path)
            with self.assertRaises(ValueError):
                updater.checked_copy(request, dst.with_suffix(".hardlink"))

    def test_rejects_valid_artifact_for_a_different_target(self):
        with patch.object(updater, "inventory", return_value=self.rows), \
             patch.object(updater, "checked_copy"), patch.object(updater, "run") as run, \
             patch.object(updater, "inspect_deb", return_value=("kura-core", "4", "all")):
            self.assertEqual(updater.handle_install(self.req | {"action": "upgrade"}), {"error": "FORBIDDEN"})
            run.assert_not_called()



class AgentUpgradeTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)
        self.patches = patch.multiple(updater, CONFIG=self.folder, PAIR=self.folder,
            STAGING_DIR=self.folder, PENDING=self.folder / 'pending',
            RECEIPT=self.folder / 'receipt', UPDATE_KEY=self.folder / 'agent-update.pem')
        self.patches.start()
        self.addCleanup(self.patches.stop)
        (self.folder / 'origin').write_text('https://gateway.example:18443')
        (self.folder / 'pair.json').write_text('{"gateway":"g","endpoint":"https://gateway.example:18444"}')
        self.switch = self.folder / 'remote-management.json'
        self.switch.write_text('{"revision":"one","enabled":true}')
        self.req = dict(gateway='g', endpoint='https://gateway.example:18444', revision='one',
                        expected='1-1', target='1-2', id=str(uuid.uuid4()),
                        sha256=hashlib.sha256(b'agent').hexdigest())

    def test_only_full_version_and_trusted_paired_installation_can_update(self):
        with patch.object(updater, 'installed_agent', return_value=('1-1', 'arm64')):
            self.assertEqual(updater.agent_info()['version'], '1-1')
            self.assertFalse(updater.agent_info()['ready'])
            updater.UPDATE_KEY.write_text('public')
            self.assertTrue(updater.agent_info()['ready'])
            updater.PENDING.touch()
            self.assertFalse(updater.agent_info()['ready'])

    def test_local_switch_binding_and_receipt_fence(self):
        with patch.object(updater, 'fetch_release') as fetch:
            self.assertTrue(updater.same_owner(self.req))
            for field in ('gateway', 'endpoint', 'revision'):
                self.assertEqual(updater.agent_upgrade(self.req | {field:'other'}), {'error':'CONFLICT'})
            result = updater.update_record(self.req['id'], 'SUCCEEDED')
            self.assertEqual(updater.agent_upgrade(self.req), result)
            self.switch.write_text('{"revision":"one","enabled":false}')
            self.assertEqual(updater.agent_upgrade(self.req), {'error':'CONFLICT'})
            fetch.assert_not_called()

    def test_agent_cannot_bypass_release_verification_as_module(self):
        with patch.object(updater, 'inventory', return_value={}), patch.object(updater, 'checked_copy'), \
             patch.object(updater, 'inspect_deb', return_value=(updater.AGENT, '1-2', 'arm64')), \
             patch.object(updater, 'run') as run:
            self.assertEqual(updater.handle_install(dict(action='install-deb')), {'error':'FORBIDDEN'})
            run.assert_not_called()

    def test_only_local_origin_with_matching_digest_signature_and_version(self):
        def run(*args, **kwargs):
            if args[0] == '/usr/bin/curl':
                dest = Path(args[args.index('-o') + 1])
                self.assertEqual(args[-1], 'https://gateway.example:18443/installer/' + dest.name)
                dest.write_bytes(b'agent')
            elif args[0] == '/usr/bin/openssl':
                self.assertIn(str(updater.UPDATE_KEY), args)
                return Mock(returncode=signature_status)
            return Mock(returncode=0)
        with patch.object(updater, 'run', side_effect=run), \
             patch.object(updater, 'installed_agent', return_value=('1-1','arm64')), \
             patch.object(updater, 'inspect_deb') as inspect:
            signature_status = 1
            with self.assertRaises(PermissionError):
                updater.fetch_release(self.req, self.folder)
            signature_status = 0
            with self.assertRaises(PermissionError):
                updater.fetch_release(self.req | {'sha256':'1'*64}, self.folder)
            inspect.assert_not_called()
            for invalid in [('kura-core','1-2','arm64'),(updater.AGENT,'1-3','arm64'),
                            (updater.AGENT,'1-2','amd64')]:
                inspect.return_value = invalid
                with self.assertRaises(PermissionError):
                    updater.fetch_release(self.req, self.folder)
            inspect.return_value = (updater.AGENT,'1-2','arm64')
            self.assertEqual(updater.fetch_release(self.req, self.folder), self.folder / 'agent.deb')
            self.assertEqual((self.folder / 'agent.deb').stat().st_mode & 0o777, 0o600)


if __name__ == "__main__":
    unittest.main()
