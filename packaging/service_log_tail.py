"""Read older pages from fixed sources without accepting paths, commands or filters."""
from datetime import datetime, timezone
import hashlib
import json
import os
import re
import stat
import subprocess
import sys

MAX_BYTES = 128 * 1024
MAX_LINES = 100
MAX_LINE = 8192
APPLICATION = '/var/log/kura.log'
UNITS = {b'A': 'kura-management-agent-v2.service', b'K': 'kura.service'}


class Expired(ValueError):
    """An earlier page belonged to a different file or a vacuumed journal."""


def position(fd, st, end):
    data = os.pread(fd, min(end, 256), max(0, end - 256))
    return f'L:{st.st_dev}:{st.st_ino}:{end}:' + hashlib.sha256(data).hexdigest()


def limited(line, budget):
    data = line.encode()
    if len(data) > MAX_LINE:
        data = data[:MAX_LINE]
        budget['truncated'] = True
    if len(data) > budget['left']:
        return None
    budget['left'] -= len(data)
    return data.decode(errors='ignore')


def application(cursor):
    fd = os.open(APPLICATION, os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC | os.O_RDONLY)
    with os.fdopen(fd, 'rb'):
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or st.st_nlink != 1:
            raise ValueError('Unexpected Kura file')
        end = st.st_size
        if cursor:
            match = re.fullmatch(r'L:[0-9]+:[0-9]+:([0-9]{1,20}):[0-9a-f]{64}', cursor)
            if not match:
                raise Expired()
            end = int(match[1])
            if end > st.st_size or position(fd, st, end) != cursor:
                raise Expired()
        # Reading one extra byte distinguishes a partial line at the start.
        start = max(0, end - MAX_BYTES)
        raw = os.pread(fd, end - max(0, start - 1), max(0, start - 1))
        if len(raw) != end - max(0, start - 1):
            raise Expired()
        if start:
            newline = raw.find(b'\n')
            if newline < 0 or newline == len(raw) - 1:
                # An exceptionally long line must still advance the cursor.
                raw = raw[1:]
            else:
                raw = raw[newline + 1:]
        parts = raw.split(b'\n')
        ended = raw.endswith(b'\n')
        if ended:
            parts.pop()
        lines = []
        budget = {'left': MAX_BYTES, 'truncated': False}
        for i, line in enumerate(reversed(parts)):
            if not end or len(lines) == MAX_LINES:
                break
            text = limited(line.removesuffix(b'\r').decode(errors='replace'), budget)
            if text is None:
                break
            lines.append(text)
            end -= len(line) + int(ended or i > 0)
        return lines, position(fd, st, end) if end else '', budget['truncated']


def journal_line(row):
    ts = datetime.fromtimestamp(int(row['__REALTIME_TIMESTAMP']) / 1_000_000, timezone.utc)
    ident = row.get('SYSLOG_IDENTIFIER') or row.get('_COMM') or 'systemd'
    pid = f"[{row['_PID']}]" if '_PID' in row else ''
    message = row['MESSAGE']
    if isinstance(message, list):
        message = bytes(message).decode(errors='replace')
    return f"{ts.isoformat(timespec='microseconds')} {row.get('_HOSTNAME', '')} {ident}{pid}: {message}"


def journal(code, cursor):
    flags = ['/usr/bin/journalctl', '--no-pager', '--quiet', '--utc', '--reverse', '--output=json',
             '--output-fields=MESSAGE,_HOSTNAME,SYSLOG_IDENTIFIER,_COMM,_PID', '--lines=102',
             '--unit=' + UNITS[code]]
    if cursor:
        if not cursor.startswith(code.decode() + ':') or not re.fullmatch(r'[a-zA-Z0-9;=_-]{1,510}', cursor[2:]):
            raise ValueError("Invalid journal cursor")
        # Seek inclusively and verify the anchor. journalctl can seek to a
        # nearby entry when an old cursor has been vacuumed.
        flags.append('--cursor=' + cursor[2:])
    lines, next_cursor = [], ''
    budget = {'left': MAX_BYTES, 'truncated': False}
    with subprocess.Popen(flags, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, env={'LANG': 'C.UTF-8', 'SYSTEMD_COLORS': '0'}) as process:
        try:
            if cursor:
                anchor = process.stdout.readline(MAX_BYTES)
                if not anchor or json.loads(anchor)['__CURSOR'] != cursor[2:]:
                    raise Expired()
            last = None
            while raw := process.stdout.readline(MAX_BYTES):
                if not raw.endswith(b'\n'):
                    raise ValueError('Invalid journal entry')
                row = json.loads(raw)
                if len(lines) == MAX_LINES:
                    next_cursor = last
                    break
                if row.get('MESSAGE') is None:
                    budget['truncated'] = True
                    row['MESSAGE'] = '[journal entry exceeds the output limit]'
                text = limited(journal_line(row), budget)
                if text is None:
                    next_cursor = last
                    break
                lines.append(text)
                last = code.decode() + ':' + row['__CURSOR']
            if not next_cursor and process.wait(timeout=2):
                raise ValueError('Journal unavailable')
        finally:
            if process.poll() is None:
                process.kill()
    return lines, next_cursor, budget['truncated']


def response(mode, request):
    if not 1 <= len(request) <= 513:
        raise ValueError('Invalid length')
    code, cursor = request[:1], request[1:].decode('ascii')
    try:
        if mode == 'application' and code == b'L':
            lines, more, truncated = application(cursor)
        elif mode == 'journal' and code in UNITS:
            lines, more, truncated = journal(code, cursor)
        else:
            raise ValueError('Unknown log source')
    except Expired:
        return {'lines': [], 'truncated': False, 'expired': True}
    # Preserve the wire format of the first release. The UI renders newest first.
    return {'lines': lines[::-1], 'next_cursor': more, 'truncated': truncated}


if __name__ == '__main__':
    try:
        answer = response(sys.argv[1], sys.stdin.buffer.read(514))
        sys.stdout.buffer.write(json.dumps(answer, ensure_ascii=False).encode())
    except (ValueError, OSError, subprocess.SubprocessError):
        sys.exit(1)
