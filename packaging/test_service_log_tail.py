import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import service_log_tail as logs


class ServiceLogs(unittest.TestCase):
    def test_stopped_application_retains_original_lines(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / 'kura.log'
            with patch.object(logs, 'APPLICATION', path):
                with self.assertRaises(FileNotFoundError):
                    logs.response('application', b'L')
                path.write_text(''.join(f'{i} 故障\n' for i in range(100)) + 'token=sample <script>原文</script>\n')
                result = logs.response('application', b'L')
                self.assertEqual(100, len(result['lines']))
                self.assertTrue(result['next_cursor'])
                self.assertEqual('token=sample <script>原文</script>', result['lines'][-1])
                path.write_bytes(b'A' * 200000)
                self.assertEqual(8192, len(logs.response('application', b'L')['lines'][0]))
                path.rename(path.with_suffix('.old'))
                path.symlink_to(path.with_suffix('.old'))
                with self.assertRaises(OSError):
                    logs.response('application', b'L')

    def test_only_fixed_units_and_file(self):
        for mode, code in [('journal', b'L'), ('application', b'K'), ('application', b'../'),
                           ('journal', b'AK'), ('journal', b''), ('journal', b'other.service')]:
            with self.assertRaises(ValueError):
                logs.response(mode, code)
        self.assertEqual(set(logs.UNITS.values()), {'kura-management-agent-v2.service', 'kura.service'})

    def test_older_pages_are_stable_after_append_and_rotation(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / 'kura.log'
            lines = [f'line {i} 中文' for i in range(247)]
            with patch.object(logs, 'APPLICATION', path):
                path.write_bytes('\r\n'.join(lines).encode())
                first = logs.response('application', b'L')
                self.assertEqual(first['lines'], lines[-100:])
                with path.open('a') as out:
                    out.write('\nnewer\n')
                second = logs.response('application', b'L' + first['next_cursor'].encode())
                self.assertEqual(second['lines'], lines[-200:-100])
                third = logs.response('application', b'L' + second['next_cursor'].encode())
                self.assertEqual(third['lines'], lines[:-200])
                self.assertFalse(third['next_cursor'])
                path.rename(path.with_suffix('.old'))
                path.write_text('xxxx\n' * 800)
                self.assertTrue(logs.response('application', b'L' + first['next_cursor'].encode())['expired'])

    def test_empty_file_single_line_and_chunk_limit(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / 'kura.log'
            with patch.object(logs, 'APPLICATION', path):
                path.touch()
                self.assertEqual(logs.application(''), ([], '', False))
                data = ['中文' * 600 + str(i) for i in range(350)]
                path.write_text('\n'.join(data) + '\n')
                result, cursor = [], ''
                while True:
                    batch, cursor, _ = logs.application(cursor)
                    result.extend(batch)
                    if not cursor:
                        break
                self.assertEqual(result, data[::-1])
