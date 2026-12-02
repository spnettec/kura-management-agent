"""Keep unavailable execution inventories distinct from empty ones."""
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import runtime_setup as native
from setup import Setup


@unittest.skipUnless(hasattr(os, 'O_NOATIME'), 'Linux file review required')
class NativeMaintenanceReviewTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.setup = Setup(Path(temp.name))
        self.state = self.setup.path(native.V2_STATE)
        self.state.mkdir(mode=0o700, parents=True)
        profile = native.RuntimeSetup(self.setup)
        self.review = native.MaintenanceReview(profile)
        self.initialization = '813fd9dc-38ef-43fd-bce9-dc8542967100'
        descriptor = {'uid': os.getuid(), 'gid': os.getgid()}
        namespace = patch.object(profile, 'namespace', return_value=(descriptor, {'operationId': self.initialization}))
        namespace.start()
        self.addCleanup(namespace.stop)
        nm = patch.object(self.review, 'nm_state',
                          return_value={'networkManager': 'ABSENT', 'nmOwnership': 'ABSENT'})
        self.nm = nm.start()
        self.addCleanup(nm.stop)

    def record(self, path, value):
        target = self.state / path
        target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        target.write_text(json.dumps(value))
        target.chmod(0o600)
        return target

    def test_review_projects_only_public_identity_counts_and_states(self):
        self.record('enrollment/identity.json', {'bindingGeneration': 2**63 - 1,
                    'material': {'gatewayId': 'gateway-review', 'clientCertificateSha256': 'a' * 64,
                                 'secretTestField': 'never project'}})
        self.record('remote-management.json', {'enabled': False})
        self.record('network/transaction.json', {'state': 'RECOVERY_REQUIRED', 'token': 'never project'})
        self.record('enrollment/renewal-pending.json', {'requestId': 'never project'})
        counts = {'RUNNING': 1, 'UNKNOWN': 2}
        with patch.object(native.RetainedBusiness, 'inspect',
                          return_value={'inventory': {'executionStates': counts}}):
            value = self.review.inspect()
        self.assertEqual(value['initializationId'], self.initialization)
        self.assertEqual(value['identity'], {'gatewayId': 'gateway-review', 'bindingGeneration': str(2**63 - 1),
                                             'certificateSha256': 'a' * 64})
        self.assertIs(value['remoteEnabled'], False)
        self.assertEqual(value['executions'], counts)
        self.assertEqual(value['transactions']['network'], 'RECOVERY_REQUIRED')
        self.assertEqual(value['transactions']['renewal'], 'PENDING')
        self.assertEqual(value['transactions']['firewall'], 'ABSENT')
        self.assertNotIn('never project', json.dumps(value))

    def test_original_nm_blockers_are_in_the_public_review(self):
        self.nm.return_value = {'networkManager': 'PENDING', 'nmOwnership': 'UNVERIFIED'}
        with patch.object(native.RetainedBusiness, 'inspect',
                          return_value={'inventory': {'executionStates': {}}}):
            value = self.review.inspect()
        self.assertEqual(value['transactions']['networkManager'], 'PENDING')
        self.assertEqual(value['transactions']['nmOwnership'], 'UNVERIFIED')
        self.assertEqual(value['transactions']['network'], 'ABSENT')

    def test_writer_journal_is_checked_even_when_native_journal_is_clear(self):
        writer = self.setup.path('/var/lib/kura-management-nm-writer')
        business = native.RetainedBusiness(native.SourceUpdate(self.review.profile))
        native_state = {'networkManager': 'ABSENT', 'nmOwnership': 'SETTLED'}
        writer_state = {'networkManager': 'PENDING', 'nmOwnership': 'ABSENT'}
        with (patch.object(business, 'image', return_value=b'paired') as image,
              patch.object(business, 'execute_reader', return_value=native_state),
              patch.object(business, 'inspect_writer', return_value=writer_state) as inspect):
            self.assertEqual(native.MaintenanceReview.nm_state(business, {}), native_state)
            inspect.assert_not_called()
            writer.mkdir(mode=0o700)
            self.assertEqual(native.MaintenanceReview.nm_state(business, {}),
                             {'networkManager': 'PENDING', 'nmOwnership': 'SETTLED'})
            inspect.assert_called_once_with(b'paired', {})
            image.assert_called_with(None, None, {})
            inspect.return_value = {}
            self.assertEqual(native.MaintenanceReview.nm_state(business, {}),
                             {'networkManager': 'UNVERIFIED', 'nmOwnership': 'UNVERIFIED'})

    @unittest.skipUnless(os.geteuid() == 0, 'Root-owned native writer fixture required')
    def test_writer_uses_its_original_lock_group_and_refuses_replacement(self):
        writer = self.setup.path('/var/lib/kura-management-nm-writer')
        writer.mkdir(mode=0o700)
        lock = writer / 'system-change.lock'
        lock.touch(mode=0o600)
        os.chown(lock, 0, 918)
        business = native.RetainedBusiness(native.SourceUpdate(self.review.profile))
        identity = {'gid': 918}
        with patch.object(business, 'execute_inspector', return_value={'nmOwnership': 'SETTLED'}) as run:
            self.assertEqual(business.inspect_writer(b'paired', identity), {'nmOwnership': 'SETTLED'})
            run.assert_called_once_with(b'paired', ['--regid=918', '--clear-groups'],
                                        'inspect-native-nm-writer-maintenance')
            with self.assertRaisesRegex(RuntimeError, 'Unsafe original NM writer'):
                business.inspect_writer(b'paired', {'gid': 919})
            def replace(*args):
                lock.rename(writer / 'original.lock')
                lock.touch(mode=0o600)
                os.chown(lock, 0, 918)
                return {}
            run.side_effect = replace
            with self.assertRaisesRegex(RuntimeError, 'lock changed'):
                business.inspect_writer(b'paired', identity)

    def test_unverified_execution_database_cannot_look_empty(self):
        with patch.object(native.RetainedBusiness, 'inspect', side_effect=RuntimeError('copy changed')):
            value = self.review.inspect()
        self.assertIsNone(value['executions'])
        self.assertIsNone(value['identity'])
        self.assertIsNone(value['remoteEnabled'])

    def test_review_cannot_hide_a_transaction_created_during_database_inspection(self):
        def inspect(*args):
            self.record('network/transaction.json', {'state': 'PREPARED'})
            return {'inventory': {'executionStates': {}}}
        with patch.object(native.RetainedBusiness, 'inspect', side_effect=inspect):
            with self.assertRaisesRegex(RuntimeError, 'changed during review'):
                self.review.inspect()

    def test_hardlinked_record_and_symlinked_subdirectory_fail_before_database_read(self):
        target = self.record('network/transaction.json', {'state': 'PREPARED'})
        with patch.object(native.RetainedBusiness, 'inspect') as inspect:
            alias = self.state / 'alias'
            alias.hardlink_to(target)
            with self.assertRaisesRegex(RuntimeError, 'Unsafe gateway maintenance record'):
                self.review.inspect()
            alias.unlink()
            (self.state / 'firewall').symlink_to(target.parent, target_is_directory=True)
            with self.assertRaises(OSError):
                self.review.inspect()
            inspect.assert_not_called()
