"""Exercise the paired bridge scheduler without touching a live service."""
import os
from contextlib import nullcontext
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, create_autospec, patch
import uuid

import auto_bridge as bridge
import runtime_setup as native


class BridgeTests(unittest.TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.id = str(uuid.uuid4())
        self.peer = Mock(CURRENT='current', PENDING=str(self.root / 'pending'))
        self.src = self.peer.source
        self.src.optional.return_value = None
        self.src.uuid.side_effect = str
        self.src.package_locks.side_effect = nullcontext
        self.peer.check.return_value = None
        self.peer.members.return_value = []
        opts = patch.multiple(bridge, ADMIN=self.root, OWNER=self.root / 'owner',
                              RESUME=self.root / 'resume', locked=nullcontext)
        opts.start()
        self.addCleanup(opts.stop)
        self.system = self.mock('system')
        self.mock('idle').return_value = True
        self.mock('installed').return_value = True
        delay = patch.object(bridge.time, 'sleep')
        delay.start()
        self.addCleanup(delay.stop)

    def mock(self, attr):
        p = patch.object(bridge, attr)
        self.addCleanup(p.stop)
        return p.start()

    def test_lifecycle(self):
        self.assertIsNone(bridge.plan(False, None, None))
        self.assertEqual(bridge.plan(True, None, None), 'grant')
        self.assertIsNone(bridge.plan(True, self.id, self.id))
        self.assertEqual(bridge.plan(False, self.id, self.id), 'retire')
        for installed in (True, False):
            self.assertIsNone(bridge.plan(installed, self.id, None))
            with self.assertRaisesRegex(RuntimeError, 'Different authority'):
                bridge.plan(installed, 'another', self.id)

    def test_check_does_not_stop_or_grant(self):
        bridge.reconcile(None, self.peer, True)
        self.src.inspect_pair.assert_called_once()
        self.system.assert_not_called()
        self.peer.authorize.assert_not_called()

    def test_same_grant_is_a_no_op(self):
        self.src.optional.return_value = {'requestId': self.id}
        bridge.reconcile(None, self.peer, False)
        self.system.assert_not_called()
        self.src.inspect_pair.assert_not_called()

    def test_pending_approval_is_only_resumed_by_owner(self):
        Path(self.peer.PENDING).touch()
        self.src.json.return_value = {'requestId': self.id}
        with self.assertRaisesRegex(RuntimeError, 'another controller'):
            bridge.action_for(self.peer)
        self.src.optional.return_value = {'requestId': self.id}
        self.assertEqual(bridge.action_for(self.peer), 'grant')

    def test_changed_pair_is_not_copied(self):
        self.src.optional.side_effect = lambda p: (
            {'requestId': self.id, 'pair': 'old'} if p == str(bridge.OWNER) else None)
        self.src.inspect_pair.return_value = {'pair': 'new'}
        with self.assertRaisesRegex(RuntimeError, 'identity changed'):
            bridge.reconcile(None, self.peer, False)
        self.system.assert_not_called()

    def test_busy_or_changed_database_does_not_stop_services(self):
        with self.assertRaisesRegex(RuntimeError, 'unknown task'):
            bridge.inventory({'inventory': {'unresolvedExecutions': 1}})
        self.src.inspect_pair.side_effect = [{'tasks': 'a'}, {'tasks': 'b'}]
        with self.assertRaisesRegex(RuntimeError, 'Task or paired identity changed'):
            bridge.reconcile(None, self.peer, False)
        self.system.assert_not_called()
        self.src.immutable.assert_not_called()

    def test_withdrawal_checks_public_record_before_stopping(self):
        src = self.peer.source = create_autospec(native.SourceUpdate, instance=True)
        src.uuid.side_effect = str
        self.peer.RECORDS = str(self.root / 'records')
        self.peer.PUBLIC = str(self.root / 'public')
        self.peer.CURRENT = str(self.root / 'current')
        self.peer.ENV = str(self.root / 'environment')
        self.peer.original.return_value = ({'requestId': self.id, 'peer': {'kuraUid': 994}}, '')
        src.optional.return_value = {'kuraUid': 777}
        with self.assertRaisesRegex(RuntimeError, 'Grant changed'):
            bridge.retire(native, self.peer, {'requestId': self.id}, check_only=True)
        src.optional.assert_called_once_with(self.peer.PUBLIC, 0o644)
        src.replace.assert_not_called()
        self.assertFalse((self.root / self.id).exists())

    def test_resume_only_previously_active_services(self):
        bridge.RESUME.touch()
        self.src.optional.return_value = {'active': [bridge.UNIT]}
        bridge.resume(self.peer)
        self.system.assert_called_once_with('start', bridge.UNIT)
        self.assertFalse(bridge.RESUME.exists())

    def test_reject_redirected_or_writable_pair_material(self):
        path = self.root / 'pair.json'
        path.write_bytes(b'{}')
        path.chmod(0o644)
        args = os.getuid(), os.getgid(), 0o644
        self.assertEqual(bridge.fixed_file(path, *args), b'{}')
        link = self.root / 'alias'
        link.symlink_to(path)
        with self.assertRaises(OSError):
            bridge.fixed_file(link, *args)
        path.chmod(0o664)
        with self.assertRaises(RuntimeError):
            bridge.fixed_file(path, *args)


if __name__ == '__main__':
    unittest.main()
