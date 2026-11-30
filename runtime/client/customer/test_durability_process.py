"""Crash and process-lock checks using local child processes, never Docker."""
import fcntl
import os
import select
import signal
import subprocess
import sys
import time

from .store import CustomerStore


def test_actions_survive_500_kills_at_uncommitted_boundary(tmp_path):
    # Each child commits an acknowledged action, starts another transaction,
    # and is killed before committing it. Reopening verifies every boundary.
    root = tmp_path / 'customer'
    with CustomerStore(root) as store:
        store.create_lease('ab', 'run')
    for index in range(500):
        read_fd, write_fd = os.pipe()
        pid = os.fork()
        if pid == 0:
            os.close(read_fd)
            try:
                with CustomerStore(root) as store:
                    store.append('ab', action_id=f'committed-{index}', step='test',
                                 kind='intent', input_digest='d', evidence={'index': index})
                    os.write(write_fd, b'c')
                    store.db.execute('BEGIN IMMEDIATE')
                    store.db.execute('INSERT INTO actions VALUES(?,?,?,?,?,?,?)',
                                     ('ab', index + 2, f'uncommitted-{index}', 'test',
                                      'intent', 'd', '{}'))
                    os.write(write_fd, b'u')
                    signal.pause()
            except BaseException:
                os._exit(2)
            os._exit(0)
        os.close(write_fd)
        try:
            assert os.read(read_fd, 1) == b'c'
            assert os.read(read_fd, 1) == b'u'
        finally:
            os.close(read_fd)
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            _, status = os.waitpid(pid, 0)
        assert os.WIFSIGNALED(status) and os.WTERMSIG(status) == signal.SIGKILL
        with CustomerStore(root) as store:
            records = store.records('ab')
            assert len(records) == index + 1
            assert records[-1]['action_id'] == f'committed-{index}'
            assert records[-1]['evidence'] == {'index': index}
            if index % 100 == 99:
                assert store.db.execute('PRAGMA integrity_check').fetchone()[0] == 'ok'


def _try_lock(path):
    fd = os.open(path, os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        os.close(fd)
        return None
    return fd


def test_wallet_lock_outlives_killed_fake_launcher(tmp_path):
    # This models launcher/actor process lifetime using flock. It does not
    # assert container behavior; that needs the live deployment acceptance.
    lock = tmp_path / '.wallet.lock'
    ready = tmp_path / 'ready'
    release = tmp_path / 'release'
    actor_pid = tmp_path / 'pid'
    actor = '''import fcntl, os, pathlib, sys, time
lock, ready, release, pidfile = map(pathlib.Path, sys.argv[1:])
fd = os.open(lock, os.O_CREAT | os.O_RDWR, 0o600)
fcntl.flock(fd, fcntl.LOCK_EX)
pidfile.write_text(str(os.getpid()))
ready.write_text('locked')
deadline = time.monotonic() + 15
while not release.exists() and time.monotonic() < deadline:
    time.sleep(.01)
'''
    launcher = '''import subprocess, sys, time
subprocess.Popen([sys.executable, '-c', sys.argv[1], *sys.argv[2:]],
                 stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
time.sleep(15)
'''
    released = False
    proc = subprocess.Popen([sys.executable, '-c', launcher, actor, str(lock), str(ready),
                             str(release), str(actor_pid)])
    try:
        deadline = time.monotonic() + 5
        while not ready.exists() and time.monotonic() < deadline:
            time.sleep(.01)
        assert ready.exists()
        assert _try_lock(lock) is None
        proc.kill()
        proc.wait(timeout=5)
        assert _try_lock(lock) is None
        release.touch()
        deadline = time.monotonic() + 5
        fd = None
        while fd is None and time.monotonic() < deadline:
            fd = _try_lock(lock)
            if fd is None:
                time.sleep(.01)
        assert fd is not None
        os.close(fd)
        released = True
    finally:
        release.touch()
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)
        if not released and actor_pid.exists():
            try:
                os.kill(int(actor_pid.read_text()), signal.SIGTERM)
            except ProcessLookupError:
                pass


def test_two_fake_wallet_actors_serialize(tmp_path):
    lock = tmp_path / '.wallet.lock'
    actor = """import fcntl, os, sys
fd = os.open(sys.argv[1], os.O_CREAT | os.O_RDWR, 0o600)
fcntl.flock(fd, fcntl.LOCK_EX)
print('acquired', flush=True)
sys.stdin.readline()
"""
    first = subprocess.Popen([sys.executable, '-c', actor, str(lock)],
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    second = None
    try:
        assert select.select([first.stdout], [], [], 5)[0]
        assert first.stdout.readline().strip() == 'acquired'
        second = subprocess.Popen([sys.executable, '-c', actor, str(lock)],
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        assert not select.select([second.stdout], [], [], .1)[0]
        first.stdin.write('release\n')
        first.stdin.flush()
        assert first.wait(timeout=5) == 0
        assert select.select([second.stdout], [], [], 5)[0]
        assert second.stdout.readline().strip() == 'acquired'
        second.stdin.write('release\n')
        second.stdin.flush()
        assert second.wait(timeout=5) == 0
    finally:
        for proc in (first, second):
            if proc is not None and proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)


def test_actions_kill_at_each_transaction_boundary(tmp_path):
    # Journal + lease state act as an atomic two-part transaction; the parent
    # kills only after the child signals each exact boundary.
    for stage in range(5):
        root = tmp_path / f'boundary-{stage}'
        with CustomerStore(root) as store:
            store.create_lease('ab', 'run')
        read_fd, write_fd = os.pipe()
        pid = os.fork()
        if pid == 0:
            os.close(read_fd)
            try:
                with CustomerStore(root) as store:
                    def stop_here(point):
                        if stage == point:
                            os.write(write_fd, b'x')
                            signal.pause()
                    stop_here(0)
                    store.db.execute('BEGIN IMMEDIATE')
                    store.db.execute('INSERT INTO actions VALUES(?,?,?,?,?,?,?)',
                                     ('ab', 1, 'x', 'work', 'intent', 'd', '{}'))
                    stop_here(1)
                    store.db.execute("UPDATE leases SET state='committed' WHERE lease_id='ab'")
                    stop_here(2)
                    store.db.commit()
                    stop_here(3)
                    # Caller sees success at this next checkpoint.
                    stop_here(4)
            except BaseException:
                os._exit(2)
            os._exit(0)
        os.close(write_fd)
        try:
            assert os.read(read_fd, 1) == b'x'
        finally:
            os.close(read_fd)
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            _, status = os.waitpid(pid, 0)
        assert os.WIFSIGNALED(status) and os.WTERMSIG(status) == signal.SIGKILL
        with CustomerStore(root) as store:
            assert len(store.records('ab')) == (1 if stage >= 3 else 0)
            state = store.db.execute("SELECT state FROM leases WHERE lease_id='ab'").fetchone()[0]
            assert state == ('committed' if stage >= 3 else 'new')


# A child that stops answering must fail the test, never hang the suite.
PIPE_TIMEOUT = 30


def _await_byte(read_fd, expected, what):
    """One byte from the child within PIPE_TIMEOUT; EOF (the child died) or a timeout fails.
    The caller's ``finally`` kills and reaps the child."""
    ready, _, _ = select.select([read_fd], [], [], PIPE_TIMEOUT)
    data = os.read(read_fd, 1) if ready else None
    assert data == expected, (f'{what}: expected {expected!r} from the child within {PIPE_TIMEOUT}s, got '
                              + ('a timeout' if data is None else repr(data)))


def _pair_transaction(store, index):
    """The mixed transaction both tests kill: two journal rows and the projection, uncommitted."""
    store.db.execute('BEGIN IMMEDIATE')
    seq = store.db.execute("SELECT COALESCE(MAX(sequence),0)+1 FROM actions WHERE lease_id='ab'").fetchone()[0]
    store.db.execute('INSERT INTO actions VALUES(?,?,?,?,?,?,?)',
                     ('ab', seq, f'pair-{index}', 'mixed', 'intent', 'd', '{}'))
    store.db.execute('INSERT INTO actions VALUES(?,?,?,?,?,?,?)',
                     ('ab', seq + 1, f'pair-{index}', 'mixed', 'result', 'd', '{}'))
    store.db.execute('UPDATE leases SET state=? WHERE lease_id=?', (f'pair-{index}', 'ab'))


def _check_store(root, index, expected_projection, context):
    """The per-kill invariants. Returns the observed outcome of pair-<index>."""
    with CustomerStore(root) as store:
        rows = store.records('ab')
        assert [r['sequence'] for r in rows] == list(range(1, len(rows) + 1)), f'{context}: sequence gap'
        assert any(r['action_id'] == f'ack-{index}' for r in rows), f'{context}: acknowledged ack-{index} lost'
        pair = [r['kind'] for r in rows if r['action_id'] == f'pair-{index}']
        assert pair in ([], ['intent', 'result']), f'{context}: partial pair {pair}'
        outcome = 'committed' if pair else 'rolled back'
        projection = f'pair-{index}' if pair else expected_projection
        state = store.db.execute("SELECT state FROM leases WHERE lease_id='ab'").fetchone()[0]
        assert state == projection, f'{context}: projection {state!r}, expected {projection!r}'
    return outcome, projection


def _kill_and_reap(pid):
    try:
        os.kill(pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    _, status = os.waitpid(pid, 0)
    return status


def test_actions_mixed_transactions_survive_500_random_time_kills(tmp_path):
    # Kills at reproducible pseudo-random times, which can land during COMMIT. Every
    # iteration checks the invariants. Which outcome a given kill produces depends
    # on fsync latency, so this test does not require both outcomes; the anchors
    # below prove each outcome deterministically.
    import random
    rng = random.Random(9421)
    root = tmp_path / 'random-customer'
    with CustomerStore(root) as store:
        store.create_lease('ab', 'run')
    expected_projection = 'new'
    counts = {}
    for index in range(500):
        read_fd, write_fd = os.pipe()
        pid = os.fork()
        if pid == 0:
            os.close(read_fd)
            try:
                with CustomerStore(root) as store:
                    store.append('ab', action_id=f'ack-{index}', step='ack', kind='result',
                                 input_digest='d', evidence={'index': index})
                    os.write(write_fd, b'a')
                    _pair_transaction(store, index)
                    store.db.commit()
                    signal.pause()
            except BaseException:
                os._exit(2)
            os._exit(0)
        os.close(write_fd)
        delay_class = 'zero' if index % 4 == 0 else ('10ms' if index % 4 == 1 else 'random<3ms')
        try:
            _await_byte(read_fd, b'a', f'random kill {index}')
            # Include both short and long intervals while keeping a reproducible schedule.
            delay = 0 if index % 4 == 0 else (.01 if index % 4 == 1 else rng.random() * .003)
            if delay:
                time.sleep(delay)
        finally:
            os.close(read_fd)
            status = _kill_and_reap(pid)
        assert os.WIFSIGNALED(status) and os.WTERMSIG(status) == signal.SIGKILL, f'random kill {index}: {status}'
        context = f'random kill {index} ({delay_class}; outcomes so far {counts})'
        outcome, expected_projection = _check_store(root, index, expected_projection, context)
        counts.setdefault(delay_class, {}).setdefault(outcome, 0)
        counts[delay_class][outcome] += 1
    assert sum(n for c in counts.values() for n in c.values()) == 500


def test_actions_precommit_and_acknowledged_commit_anchors(tmp_path):
    # Deterministic outcomes, alternating on one store with a growing history:
    # - precommit: the child reports after the last statement, before COMMIT, and
    #   is killed holding the write lock; the transaction must be absent and the
    #   projection unchanged;
    # - acknowledged commit: the child reports only after commit() returned; the
    #   journal rows and the projection must survive the kill.
    root = tmp_path / 'anchor-customer'
    with CustomerStore(root) as store:
        store.create_lease('ab', 'run')
    expected_projection = 'new'
    seen = {'precommit': 0, 'committed': 0}
    for index in range(200):
        anchor = 'precommit' if index % 2 == 0 else 'committed'
        signal_byte = b'p' if anchor == 'precommit' else b'c'
        read_fd, write_fd = os.pipe()
        pid = os.fork()
        if pid == 0:
            os.close(read_fd)
            try:
                with CustomerStore(root) as store:
                    store.append('ab', action_id=f'ack-{index}', step='ack', kind='result',
                                 input_digest='d', evidence={'index': index})
                    os.write(write_fd, b'a')
                    _pair_transaction(store, index)
                    if anchor == 'committed':
                        store.db.commit()
                    os.write(write_fd, signal_byte)
                    signal.pause()
            except BaseException:
                os._exit(2)
            os._exit(0)
        os.close(write_fd)
        try:
            _await_byte(read_fd, b'a', f'{anchor} anchor {index}')
            _await_byte(read_fd, signal_byte, f'{anchor} anchor {index}')
        finally:
            os.close(read_fd)
            status = _kill_and_reap(pid)
        assert os.WIFSIGNALED(status) and os.WTERMSIG(status) == signal.SIGKILL, f'{anchor} anchor {index}: {status}'
        outcome, expected_projection = _check_store(root, index, expected_projection, f'{anchor} anchor {index}')
        if anchor == 'committed':
            assert outcome == 'committed' and expected_projection == f'pair-{index}', \
                f'acknowledged commit of pair-{index} did not survive the kill'
        else:
            assert outcome == 'rolled back', f'uncommitted pair-{index} survived the kill'
        seen[anchor] += 1
    assert seen == {'precommit': 100, 'committed': 100}
