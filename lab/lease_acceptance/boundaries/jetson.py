"""The Jetson, reached over the USB-C SSH link.

Connection details come from the site file. A password, if the board uses one,
is read from the environment variable named by ``jetson.password_env`` and
passed to ``sshpass -e``; it is never placed on a command line or in a file.
Commands run as the unprivileged user. Nothing here uses sudo.
"""
from __future__ import annotations

import os
import shlex
import time
from typing import Sequence

from . import Check
from .shell import Result, Shell


class Jetson:
    def __init__(self, site, shell: Shell):
        self.host = site.require('jetson.ssh_host')
        self.user = site.require('jetson.ssh_user')
        self.password_env = site.get('jetson.password_env')
        self.max_clock_skew = float(site.get('jetson.max_clock_skew_seconds', 2.0))
        self.release_dir = site.get('jetson.release_dir')
        self.run_dir = site.get('jetson.run_dir')
        # Bootloader slot whose secure OS carries the attestation PTA (slot A = 0 on this board;
        # slot B holds the stock secure OS, where attestation fails with 0xffff0008).
        self.boot_slot = site.get('jetson.expected_boot_slot')
        self.shell = shell

    def _argv(self, remote: str) -> list[str]:
        ssh = ['ssh', '-o', 'StrictHostKeyChecking=accept-new', '-o', 'ConnectTimeout=5',
               '-o', 'ServerAliveInterval=10', f'{self.user}@{self.host}', remote]
        if self.password_env and os.environ.get(self.password_env):
            return ['sshpass', '-e', *ssh]
        return [ssh[0], '-o', 'BatchMode=yes', *ssh[1:]]

    def _env(self):
        if self.password_env and os.environ.get(self.password_env):
            return {**os.environ, 'SSHPASS': os.environ[self.password_env]}
        return None

    def run(self, remote: str | Sequence[str], *, timeout: float = 30, input: str | None = None) -> Result:
        """Run a command on the Jetson. A sequence is shell-quoted; a string is passed as is."""
        cmd = remote if isinstance(remote, str) else shlex.join(remote)
        return self.shell.run(self._argv(cmd), timeout=timeout, env=self._env(), input=input)

    def copy_to(self, local: str, remote: str, *, timeout: float = 60) -> Result:
        scp = ['scp', '-o', 'StrictHostKeyChecking=accept-new', '-o', 'ConnectTimeout=5',
               '-p', local, f'{self.user}@{self.host}:{remote}']
        argv = ['sshpass', '-e', *scp] if self._env() else [scp[0], '-o', 'BatchMode=yes', *scp[1:]]
        return self.shell.run(argv, timeout=timeout, env=self._env())

    def copy_from(self, remote: str, local: str, *, timeout: float = 60) -> Result:
        scp = ['scp', '-o', 'StrictHostKeyChecking=accept-new', '-o', 'ConnectTimeout=5',
               '-p', f'{self.user}@{self.host}:{remote}', local]
        argv = ['sshpass', '-e', *scp] if self._env() else [scp[0], '-o', 'BatchMode=yes', *scp[1:]]
        return self.shell.run(argv, timeout=timeout, env=self._env())

    def clock_skew(self) -> tuple[float, float]:
        """Return (skew seconds, round trip seconds); positive skew means the Jetson is ahead."""
        before = time.time()
        r = self.run('date +%s.%N', timeout=10)
        after = time.time()
        if not r.ok:
            raise RuntimeError(r.stderr.strip() or 'date failed')
        remote = float(r.stdout.strip())
        return remote - (before + after) / 2, after - before

    def checks(self) -> list[Check]:
        r = self.run('uname -m; hostname; cat /proc/sys/kernel/random/boot_id', timeout=15)
        if not r.ok:
            return [Check('jetson', 'ssh reachable', False,
                          f'{self.user}@{self.host}: {r.stderr.strip()[:200]}')]
        arch, hostname, boot_id = (r.stdout.split() + ['', '', ''])[:3]
        out = [Check('jetson', 'ssh reachable', True, f'{self.user}@{self.host} {hostname}',
                     data={'boot_id': boot_id}),
               Check('jetson', 'architecture', arch == 'aarch64', arch)]
        skew, rtt = self.clock_skew()
        out.append(Check('jetson', 'clock skew', abs(skew) <= self.max_clock_skew,
                         f'{skew:+.3f}s (rtt {rtt:.3f}s, limit {self.max_clock_skew}s; '
                         'attestation freshness depends on it)', data={'skew': skew}))
        if self.boot_slot is not None:
            r = self.run('nvbootctrl get-current-slot 2>/dev/null', timeout=10)
            slot = r.stdout.strip().splitlines()[0] if r.ok and r.stdout.strip() else '?'
            out.append(Check('jetson', 'boot slot', slot == str(self.boot_slot),
                             f'current bootloader slot {slot} (expected {self.boot_slot}; attestation needs its secure OS)'))
        for label, path in (('release directory', self.release_dir), ('run directory', self.run_dir)):
            if path:
                r = self.run(['test', '-d', path], timeout=10)
                out.append(Check('jetson', label, r.ok, path))
        return out
