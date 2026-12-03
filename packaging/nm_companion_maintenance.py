#!/usr/bin/python3
# Copyright (c) 2026 YOFC. SPDX-License-Identifier: EPL-2.0
"""Hold the gateway's original setup and writer locks while retiring broker units."""
from contextlib import ExitStack, contextmanager
import fcntl
import grp
import os
from pathlib import Path
import pwd
import stat
import subprocess
import sys

UNITS = ('kura-management-nm-observer.socket', 'kura-management-nm-writer.socket',
         'kura-management-nm-firewall-boot.service')
CORE_BOOT_SOCKET = 'kura-management-nm-core-boot.socket'
STATE = Path('/var/lib')
ROOTS = {'runtime': 'kura-management-agent-runtime', 'writer': 'kura-management-nm-writer',
         'legacy': 'kura-management-agent'}


def exists(path):
    try:
        path.lstat()
        return True
    except FileNotFoundError:
        return False


def require_no_fences():
    for directory in (Path('/etc/kura'), Path('/opt/eclipse/kura/framework')):
        for name in ('network-owner-agent', 'firewall-owner-agent'):
            if exists(directory / name):
                raise RuntimeError('Original Kura ownership fence requires the NM companion')


def pin(path, fd):
    if not os.path.samestat(path.lstat(), os.fstat(fd)):
        raise RuntimeError('Original maintenance object changed')


@contextmanager
def shared_writer(scope, path):
    # The shared lock excludes existing writers and remains held through both
    # systemctl calls. A pristine provisioned Root may have no first lock yet.
    directory = os.open(path, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        info = os.fstat(directory)
        if scope == 'runtime':
            user = pwd.getpwnam('kura-management-agent')
            uid, gid = user.pw_uid, grp.getgrnam('kura-management').gr_gid
            if uid == 0 or gid == 0:
                raise RuntimeError('Expected ordinary Agent identity')
        else:
            uid = gid = 0
        if (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) != (uid, gid, 0o700):
            raise RuntimeError('Unexpected original NM state Root')
        lock = path / 'system-change.lock'
        flags = os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
        try:
            fd = os.open(lock.name, os.O_RDONLY | flags, dir_fd=directory)
        except FileNotFoundError:
            if any(exists(path / name) for name in ('nm', 'nm-ownership', 'nm-template', 'firewall')):
                raise RuntimeError(f'Missing original {scope} NM maintenance lock')
            if scope == 'writer':
                gid = grp.getgrnam('kura-management').gr_gid
            # Open as the actual writer, so a concurrent first writer can
            # never observe a temporary, incorrectly owned lock.
            os.setegid(gid)
            try:
                os.seteuid(uid)
                try:
                    fd = os.open(lock.name, os.O_RDWR | os.O_CREAT | flags, 0o600, dir_fd=directory)
                finally:
                    os.seteuid(0)
            finally:
                os.setegid(0)
        try:
            m = os.fstat(fd)
            groups = {0, grp.getgrnam('kura-management').gr_gid} if scope == 'writer' else {gid}
            if (not stat.S_ISREG(m.st_mode) or stat.S_IMODE(m.st_mode) != 0o600 or m.st_uid != uid
                    or m.st_gid not in groups or m.st_nlink != 1 or m.st_size != 0):
                raise RuntimeError('Invalid original NM maintenance lock')
            try:
                fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
            except BlockingIOError as error:
                raise RuntimeError(f'Original {scope} NM writer is busy') from error
            pin(path, directory)
            pin(lock, fd)
            subprocess.run(['/usr/bin/setpriv', '--no-new-privs', '--clear-groups',
                            '--reuid=' + str(uid), '--regid=' + str(m.st_gid),
                            '/usr/bin/yofc-management-agent', 'check-nm-companion-removal', scope], check=True)
            yield
            pin(path, directory)
            pin(lock, fd)
        finally:
            os.close(fd)
    finally:
        os.close(directory)


def deactivate():
    if (os.geteuid() != 0 or os.environ.get('DPKG_ROOT', '') not in ('', '/')
            or os.environ.get('DPKG_ADMINDIR', '/var/lib/dpkg') != '/var/lib/dpkg'):
        raise RuntimeError('Expected the original Debian package Root')
    lock = Path('/run/lock/kura-management-agent-setup.lock')
    fd = os.open(lock, os.O_RDWR | os.O_CREAT | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    with os.fdopen(fd, 'rb') as setup, ExitStack() as held:
        m = os.fstat(setup.fileno())
        if not stat.S_ISREG(m.st_mode) or m.st_uid != 0 or m.st_nlink != 1 or stat.S_IMODE(m.st_mode) != 0o600:
            raise RuntimeError('Unsafe gateway setup lock')
        fcntl.flock(setup, fcntl.LOCK_EX | fcntl.LOCK_NB)
        pin(lock, fd)
        require_no_fences()
        for scope, name in ROOTS.items():
            path = STATE / name
            if exists(path):
                held.enter_context(shared_writer(scope, path))
        require_no_fences()
        if Path('/run/systemd/system').is_dir():
            subprocess.run(['/usr/bin/systemctl', 'stop', *UNITS, CORE_BOOT_SOCKET], check=True)
            subprocess.run(['/usr/bin/systemctl', 'disable', *UNITS], check=True)


if __name__ == '__main__':
    try:
        deactivate()
    except (OSError, KeyError, RuntimeError, subprocess.SubprocessError) as error:
        sys.exit(f'Cannot deactivate NetworkManager companion: {error}')
