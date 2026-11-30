"""Subprocess execution with one seam for tests.

Tests replace the runner with a fake that records commands and returns canned
results, so boundaries can be tested without machines.
"""
from __future__ import annotations

import os
import signal
import subprocess
from dataclasses import dataclass
from typing import Callable, Mapping, Sequence


@dataclass(frozen=True)
class Result:
    argv: tuple[str, ...]
    returncode: int
    stdout: str
    stderr: str
    timed_out: bool = False

    @property
    def ok(self) -> bool:
        return self.returncode == 0


Runner = Callable[..., Result]


def _kill_group(p: subprocess.Popen, grace: float = 10) -> None:
    """Stop the whole process group: SIGTERM (lets traps clean up and docker proxy the
    signal into its container), then SIGKILL whatever is left."""
    for sig, wait in ((signal.SIGTERM, grace), (signal.SIGKILL, 5)):
        try:
            os.killpg(p.pid, sig)
        except ProcessLookupError:
            return
        try:
            p.wait(timeout=wait)
            try:
                os.killpg(p.pid, 0)
            except ProcessLookupError:
                return
        except subprocess.TimeoutExpired:
            continue


def _subprocess_runner(argv: Sequence[str], *, timeout: float, env: Mapping[str, str] | None,
                       input: str | None, cwd: str | None) -> Result:
    """Run in a new session so a timeout stops every child, not only the first process."""
    try:
        p = subprocess.Popen(list(argv), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                             env=dict(env) if env is not None else None, cwd=cwd, start_new_session=True,
                             stdin=subprocess.PIPE if input is not None else subprocess.DEVNULL)
    except FileNotFoundError as e:
        return Result(tuple(argv), 127, '', str(e))
    try:
        out, err = p.communicate(input=input, timeout=timeout)
    except subprocess.TimeoutExpired:
        _kill_group(p)
        out, err = p.communicate()
        return Result(tuple(argv), 124, out or '', (err or '') + f'\ntimed out after {timeout}s', timed_out=True)
    return Result(tuple(argv), p.returncode, out, err)


class Shell:
    def __init__(self, runner: Runner | None = None):
        self._runner = runner or _subprocess_runner

    def run(self, argv: Sequence[str], *, timeout: float = 30, env: Mapping[str, str] | None = None,
            input: str | None = None, cwd: str | None = None) -> Result:
        return self._runner(tuple(argv), timeout=timeout, env=env, input=input, cwd=cwd)
