"""Local enrollment must be decided by the gateway independently of its former center."""
import argparse
import base64
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch
import yofcgw as gw


def key_for(origin):
    pin = base64.b64encode(bytes(32)).decode()
    target = base64.urlsafe_b64encode((origin + '\n' + pin).encode()).rstrip(b'=').decode()
    return 'yfg_' + 'a' * 64 + '.' + target


class EnrollmentTests(unittest.TestCase):
    def test_pinned_https_target(self):
        origin = 'https://192.0.2.50:18443'
        self.assertEqual(gw.target(key_for(origin)), (origin, base64.b64encode(bytes(32)).decode()))
        for invalid in ['http://localhost', 'https://x/y', 'https://z?next=x',
                        'https://bad@example.com', 'file:///tmp', 'https://a\nb']:
            with self.assertRaises((SystemExit, ValueError)):
                gw.target(key_for(invalid))

    def test_new_key_failure_cannot_replace_current_pair(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(gw, 'PAIR', Path(tmp)), \
                patch.object(gw, 'CONFIG', Path(tmp)), patch.object(gw, 'publish') as publish, \
                patch.object(gw, 'stage_request', side_effect=SystemExit('invalid')):
            (Path(tmp) / 'origin').write_text('https://previous')
            for origin in ['https://previous', 'https://next']:
                opts = argparse.Namespace(auth_key=key_for(origin), auth_key_stdin=False)
                with self.assertRaises(SystemExit):
                    gw.start(opts)
            publish.assert_not_called()

    def test_logout_needs_no_http_and_disables_local_switch(self):
        rpc = Mock(return_value=dict(bound=False, enabled=False))
        helper = {'local_status': lambda: dict(enabled=True, revision='r1'), 'rpc': rpc}
        with tempfile.TemporaryDirectory() as tmp, patch.object(gw, 'PAIR', Path(tmp)), \
                patch.object(gw, 'ADMIN', Path(tmp)), patch.object(gw, 'publish') as publish, \
                patch.object(gw, 'run'), patch.object(gw.runpy, 'run_path', return_value=helper), \
                patch.object(gw, 'post', side_effect=AssertionError('network access')):
            (Path(tmp) / 'initialization.json').touch()
            gw.logout()
            publish.assert_called_once_with(None)
            rpc.assert_called_once_with('remote.set-enabled', dict(expectedRevision='r1', enabled=False))
