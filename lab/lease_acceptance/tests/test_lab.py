"""lab up / chain stack: refusals and the crash-recovery path, with fake machines."""
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
import unittest.mock as mock
from pathlib import Path

from lab.lease_acceptance import lab as L
from lab.lease_acceptance.boundaries import Check
from lab.lease_acceptance.boundaries import chain_stack as C
from lab.lease_acceptance.boundaries.shell import Result
from lab.lease_acceptance.site import Site


REPO = Path(__file__).resolve().parents[3]
IMAGE_ID = 'sha256:59b10cc8e89bb9226db1f771a5abbe5d5f8d71483c00c7472187e6ddc7adab8d'


class FakeShell:
    def __init__(self, container=None, image=IMAGE_ID):
        self.container, self.image, self.calls = container, image, []

    def run(self, argv, **kw):
        self.calls.append(list(argv))
        if argv[:3] == ['docker', 'image', 'inspect']:
            return Result(tuple(argv), 0 if self.image else 1, self.image or '', '')
        if argv[:2] == ['docker', 'inspect']:
            return Result(tuple(argv), 0 if self.container else 1, self.container or '', '')
        return Result(tuple(argv), 0, '', '')


def make_stack(tmp, *, state='running', lock=True, versions=None):
    (Path(tmp) / 'repo').mkdir(exist_ok=True)
    root = Path(tmp) / 'persistent' / 'stack'
    gen = root / 'aztec/guarded-generation'
    node = root / 'aztec/node/world_state'
    gen.mkdir(parents=True)
    node.mkdir(parents=True)
    (node / 'db_version').write_text('v1')
    (root / 'anvil').mkdir()
    (root / 'anvil/state.json').write_text('{}')
    journal = {'state': state, 'dbVersions': versions or {'world_state/db_version': 'v1'},
               'chain': {}, 'l1Checkpoint': {}, 'l2Checkpoint': {'number': 1}}
    (gen / 'journal.json').write_text(json.dumps(journal))
    if lock:
        (gen / 'owner.lock').write_text('{}')
    site = Site(Path(tmp) / 's.json', {'repository': str(Path(tmp) / 'repo'), 'results_root': tmp, 'chain': {
        'stack_root': str(root), 'l1_url': 'http://1.2.3.4:18545', 'node_url': 'http://1.2.3.4:18080',
        'anvil_binary': '/bin/anvil', 'anvil_genesis_timestamp': 1,
        'genesis_addresses_file': '/g.json'}})
    return C.ChainStack(site, FakeShell()), root


class ChainStackTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.saved = C.ChainStack.node_up, C.ChainStack.anvil_up
        C.ChainStack.node_up = lambda self: False

    def tearDown(self):
        C.ChainStack.node_up, C.ChainStack.anvil_up = self.saved
        self.tmp.cleanup()

    def test_node_will_not_start_from_an_unclean_journal(self):
        stack, _ = make_stack(self.tmp.name)
        with self.assertRaisesRegex(C.StackError, 'recover-unclean'):
            stack.start_node()

    def test_recovery_backs_up_checks_versions_and_marks_clean(self):
        stack, root = make_stack(self.tmp.name)
        backup = Path(self.tmp.name) / 'backup'
        out = stack.recover_unclean(backup)
        self.assertIn('running -> clean', out['recovery'])
        self.assertTrue((backup / 'stack/aztec/guarded-generation/owner.lock').exists())  # the backup keeps the original
        self.assertEqual(json.loads((backup / 'inventory.json').read_text())['captured'], ['stack'])
        j = stack.journal()
        self.assertEqual((j['state'], j['_lock']), ('clean', False))
        self.assertEqual(j['recoveries'][0]['from_state'], 'running')

    def test_recovery_refuses_changed_database_versions(self):
        stack, _ = make_stack(self.tmp.name, versions={'world_state/db_version': 'v0'})
        with self.assertRaisesRegex(C.StackError, 'database versions differ'):
            stack.recover_unclean(Path(self.tmp.name) / 'b')
        self.assertEqual(stack.journal()['state'], 'running')

    def test_anvil_is_not_stopped_before_a_clean_node_stop(self):
        stack, _ = make_stack(self.tmp.name)
        with self.assertRaisesRegex(C.StackError, 'clean stop'):
            stack.stop_anvil()

    def test_l2_refresh_only_when_old(self):
        stack, _ = make_stack(self.tmp.name, state='clean', lock=False)
        mined = []
        stack.l2_head = lambda: {'number': 5, 'timestamp': 0, 'age_seconds': 3600}
        saved = C._rpc
        C._rpc = lambda url, m, p=(), timeout=20: mined.append(m)
        try:
            self.assertIn('none needed', stack.refresh_l2()['l2_refresh'])
            stack.l2_head = lambda: {'number': 5, 'timestamp': 0, 'age_seconds': 21 * 3600}
            stack.refresh_l2()
        finally:
            C._rpc = saved
        self.assertEqual(mined, ['labMaintenance_mineBlock'])

    def test_anvil_refuses_to_start_without_state(self):
        stack, root = make_stack(self.tmp.name)
        (root / 'anvil/state.json').unlink()
        C.ChainStack.anvil_up = lambda self: False
        with self.assertRaisesRegex(C.StackError, 'empty L1'):
            stack.start_anvil()


class LabUpTests(unittest.TestCase):
    def test_stops_at_a_down_link_with_the_root_fix(self):
        class B:
            def checks(self):
                return [Check('ros_link', 'jetson address', False, 'no IPv4')]
        with tempfile.TemporaryDirectory() as tmp:
            stack, _ = make_stack(tmp)
            b = {'shell': FakeShell(), 'ros_link': B()}
            with self.assertRaises(L.LabError) as e:
                L.up(stack.site, b, echo=lambda *_: None)
            self.assertIn('direct-Ethernet profile on the Jetson', str(e.exception))
            self.assertIn('up (stopped)', (Path(tmp) / 'lab.json').read_text())


    def run_up_with_coordinator(self, coordinator):
        import unittest.mock as m
        calls = []
        with tempfile.TemporaryDirectory() as tmp:
            stack, _ = make_stack(tmp)
            tee = m.Mock(); tee.ta_job_state.return_value = {'state': 'idle', 'detail': 'closed'}
            coord = m.Mock()
            checks = m.Mock(); checks.checks.return_value = []
            tee.checks.return_value = []
            b = {'shell': FakeShell(), 'ros_link': checks, 'jetson': checks, 'tee': tee, 'actors': checks,
                 'coordinator': coord}
            stub = {n: (lambda self, *a, **k: {}) for n in ('verify_resume', 'start_anvil', 'verify_l1', 'verify_l2',
                                                            'refresh_l2')}
            with m.patch.object(L, '_require', return_value={'checks': 'ok'}), \
                    m.patch.multiple(L.ChainStack, node_up=lambda self: True, **stub), \
                    m.patch.object(L.S, 'coordinator_status', return_value=coordinator), \
                    m.patch.object(L.S, 'down', side_effect=lambda *a, **k: calls.append('down') or {}), \
                    m.patch.object(L.S, 'up', side_effect=lambda *a, **k: calls.append('up') or {}):
                L.up(stack.site, b, echo=lambda *_: None)
        return calls

    def test_a_withholding_coordinator_is_restarted_in_the_plain_mode(self):
        self.assertEqual(self.run_up_with_coordinator({'up': True, 'name': 'c', 'lab_withhold_response': True}),
                         ['down', 'up'])
        self.assertEqual(self.run_up_with_coordinator({'up': True, 'name': 'c', 'lab_withhold_response': False}), ['up'])


def role_layout(tmp, *, home_rel='data/chain'):
    """A workstation role root with a customer sibling of the chain and an outside backup root."""
    tmp = Path(tmp)
    ws = tmp / 'secure-leasing-workstation'
    customer = ws / 'data/customer'
    customer.mkdir(parents=True)
    (customer / 'wallet-secret.json').write_text('{"customer-sentinel": "do-not-copy"}')
    (ws / 'keys/robot').mkdir(parents=True)
    home = ws / home_rel
    root = home / 'stack'
    gen = root / 'aztec/guarded-generation'
    node = root / 'aztec/node/world_state'
    gen.mkdir(parents=True)
    node.mkdir(parents=True)
    (node / 'db_version').write_text('v1')
    (root / 'anvil').mkdir()
    (root / 'anvil/state.json').write_text('{"checkpoint": "l1"}')
    (gen / 'journal.json').write_text(json.dumps({'state': 'running', 'dbVersions': {'world_state/db_version': 'v1'},
                                                  'chain': {}, 'l1Checkpoint': {'number': '0x7', 'hash': '0xab'},
                                                  'l2Checkpoint': {'number': 3}}))
    (gen / 'owner.lock').write_text('{}')
    (home / 'anvil.pid').write_text('99999999\n')
    (home / 'anvil-20261120T000000Z.log').write_text('anvil log\n')
    (home / 'unrelated-notes.txt').write_text('not inventoried')
    backups = tmp / 'secure-leasing-workstation-backups'
    backups.mkdir(mode=0o700)
    (tmp / 'checkout').mkdir()
    site = Site(tmp / 's.json', {'repository': str(tmp / 'checkout'), 'results_root': str(ws / 'runs'),
                                 'workstation': {'root': str(ws)},
                                 'customer': {'role_root': str(customer)}, 'controller': {'key_dir': str(ws / 'keys/robot')},
                                 'chain': {'stack_root': str(root), 'home': str(home), 'backup_root': str(backups / 'chain'),
                                           'l1_url': 'http://1.2.3.4:18545', 'node_url': 'http://1.2.3.4:18080',
                                           'anvil_binary': '/bin/anvil', 'anvil_genesis_timestamp': 1,
                                           'genesis_addresses_file': '/g.json'}})
    return C.ChainStack(site, FakeShell()), ws, root, backups


class RecoveryScopeTests(unittest.TestCase):
    """PLAN-v2 §3.7: recovery copies only the inventoried generation and chain records,
    to a new directory outside the workstation root."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.saved = C.ChainStack.node_up, C.ChainStack.anvil_up
        C.ChainStack.node_up = lambda self: False
        C.ChainStack.anvil_up = lambda self: False

    def tearDown(self):
        C.ChainStack.node_up, C.ChainStack.anvil_up = self.saved
        self.tmp.cleanup()

    def test_customer_sibling_is_never_in_the_outside_root_backup(self):
        stack, ws, root, backups = role_layout(self.tmp.name)
        dest = stack.backup_destination('20261123T000000Z')
        out = stack.recover_unclean(dest)
        self.assertIn('running -> clean', out['recovery'])
        self.assertFalse(dest.resolve().is_relative_to(ws.resolve()))
        self.assertTrue(dest.resolve().is_relative_to(backups.resolve()))
        names = [p.relative_to(dest).as_posix() for p in dest.rglob('*')]
        self.assertFalse([n for n in names if 'customer' in n or 'wallet-secret' in n or 'unrelated' in n], names)
        for p in dest.rglob('*'):
            if p.is_file():
                self.assertNotIn(b'customer-sentinel', p.read_bytes(), p)
        # The chain checkpoint and every required chain file survive, the original lock included.
        self.assertEqual((dest / 'stack/anvil/state.json').read_text(), '{"checkpoint": "l1"}')
        self.assertEqual(json.loads((dest / 'stack/aztec/guarded-generation/journal.json').read_text())['state'], 'running')
        self.assertTrue((dest / 'stack/aztec/guarded-generation/owner.lock').exists())
        self.assertEqual((dest / 'stack/aztec/node/world_state/db_version').read_text(), 'v1')
        self.assertTrue((dest / 'anvil.pid').is_file() and (dest / 'anvil-20261120T000000Z.log').is_file())
        inventory = json.loads((dest / 'inventory.json').read_text())
        self.assertEqual(inventory['captured'], ['stack', 'anvil.pid', 'anvil-20261120T000000Z.log'])
        self.assertEqual(oct(dest.stat().st_mode & 0o777), '0o700')
        # The source keeps the customer data and the generation is now clean.
        self.assertTrue((ws / 'data/customer/wallet-secret.json').exists())
        self.assertEqual(stack.journal()['state'], 'clean')

    def test_a_chain_home_that_contains_the_customer_data_is_refused_before_any_copy(self):
        stack, ws, root, backups = role_layout(self.tmp.name)
        # stack_root at <ws>/data/chain would make its parent (<ws>/data) the chain home.
        site = Site(stack.site.path, {**stack.site.data, 'chain': {**stack.site.data['chain'],
                                                                   'home': str(ws / 'data')}})
        bad = C.ChainStack(site, FakeShell())
        dest = backups / 'chain-x'
        with self.assertRaisesRegex(C.StackError, 'contains customer.role_root|role layout'):
            bad.recover_unclean(dest)
        self.assertFalse(dest.exists())
        self.assertEqual(bad.journal()['state'], 'running')

    def test_backup_inside_the_workstation_root_or_the_chain_is_refused(self):
        stack, ws, root, backups = role_layout(self.tmp.name)
        for dest, why in ((ws / 'chain.backup-1', 'outside the workstation root'),
                          (root / 'b', 'overlaps the chain'),
                          (ws / 'data/chain.backup-1', 'outside the workstation root')):
            with self.assertRaisesRegex(C.StackError, why):
                stack.recover_unclean(dest)
        self.assertEqual(stack.journal()['state'], 'running')

    def test_symlinks_in_the_source_or_the_destination_are_refused(self):
        stack, ws, root, backups = role_layout(self.tmp.name)
        (root / 'aztec/node/link').symlink_to(ws / 'data/customer/wallet-secret.json')
        with self.assertRaisesRegex(C.StackError, 'symlink in the chain generation'):
            stack.recover_unclean(backups / 'chain-y')
        (root / 'aztec/node/link').unlink()
        (Path(self.tmp.name) / 'elsewhere').mkdir()
        (backups / 'via').symlink_to(Path(self.tmp.name) / 'elsewhere')
        with self.assertRaisesRegex(C.StackError, 'without symlinks'):
            stack.recover_unclean(backups / 'via' / 'chain-z')
        self.assertFalse(any((Path(self.tmp.name) / 'elsewhere').iterdir()))

    def test_symlinked_stack_root_is_refused(self):
        stack, ws, root, backups = role_layout(self.tmp.name)
        alias = Path(self.tmp.name) / 'alias'
        alias.symlink_to(root.parent)
        site = Site(stack.site.path, {**stack.site.data, 'chain': {**stack.site.data['chain'],
                                                                   'stack_root': str(alias / 'stack'), 'home': str(alias)}})
        with self.assertRaisesRegex(C.StackError, 'without symlinks'):
            C.ChainStack(site, FakeShell()).validated_paths()

    def test_hardlink_to_customer_file_is_refused_before_copying(self):
        stack, ws, root, backups = role_layout(self.tmp.name)
        os.link(ws / 'data/customer/wallet-secret.json', root / 'aztec/node/copied-key.json')
        dest = backups / 'chain-hardlink'
        with self.assertRaisesRegex(C.StackError, 'hard-linked file'):
            stack.recover_unclean(dest)
        self.assertFalse(dest.exists())
        self.assertEqual(stack.journal()['state'], 'running')

    def test_nested_device_and_foreign_ownership_are_refused_before_copying(self):
        from types import SimpleNamespace
        from unittest.mock import patch

        stack, _, root, backups = role_layout(self.tmp.name)
        lstat = os.lstat
        for path, attribute, message in (
                (root / 'aztec/node', 'st_dev', 'different device'),
                (root / 'anvil/state.json', 'st_uid', 'not owned by UID'),
                (stack.home, 'st_uid', 'owned by UID'),
                (root, 'st_uid', 'owned by UID'),
                (backups, 'st_uid', 'owned by UID')):
            def changed_lstat(target, *args, **kwargs):
                info = lstat(target, *args, **kwargs)
                if target == path:
                    fields = {name: getattr(info, name) for name in ('st_uid', 'st_dev', 'st_mode', 'st_nlink')}
                    fields[attribute] += 1
                    return SimpleNamespace(**fields)
                return info

            dest = backups / 'chain-wrong-inode'
            with self.subTest(path=path, attribute=attribute), patch.object(C.os, 'lstat', changed_lstat):
                with self.assertRaisesRegex(C.StackError, message):
                    stack.recover_unclean(dest)
            self.assertFalse(dest.exists())

    def test_same_filesystem_bind_mounts_are_refused_from_mountinfo(self):
        from unittest.mock import patch

        stack, _, root, backups = role_layout(self.tmp.name)
        dest = backups / 'chain-mounts'
        base = ('22 1 8:2 / / rw,relatime shared:1 - ext4 /dev/sda2 rw\n'
                '30 22 0:26 / /proc rw,nosuid shared:5 - proc proc rw\n')

        def line(point, source_root='/home/user/secret'):
            escaped = str(point).replace('\\', '\\134').replace(' ', '\\040')
            return f'40 22 8:2 {source_root} {escaped} rw,relatime shared:1 - ext4 /dev/sda2 rw\n'

        mountinfo = Path(self.tmp.name) / 'mountinfo'
        cases = (
            (line(root / 'aztec/node'), 'inside the chain generation'),
            (line(root / 'aztec/with space'), 'inside the chain generation'),
            (line(root.resolve()), 'itself a mount target'),
            (line(stack.home / 'anvil.pid'), 'is a mount target'),
            (line(dest), 'inside the backup destination'),
            (line(dest / 'stack/aztec'), 'inside the backup destination'),
            ('garbage\n', 'unparseable mountinfo'),
        )
        for extra, why in cases:
            mountinfo.write_text(base + extra)
            with self.subTest(why=why, extra=extra), patch.object(C, 'MOUNTINFO', mountinfo):
                with self.assertRaisesRegex(C.StackError, why):
                    stack.recover_unclean(dest)
            self.assertFalse(dest.exists())
            self.assertEqual(stack.journal()['state'], 'running')
        with patch.object(C, 'MOUNTINFO', Path(self.tmp.name) / 'missing'):
            with self.assertRaisesRegex(C.StackError, 'cannot read'):
                stack.recover_unclean(dest)
        # Unrelated mounts (here, a sibling of the stack root) do not block recovery.
        mountinfo.write_text(base + line(root.parent / 'not-the-stack'))
        with patch.object(C, 'MOUNTINFO', mountinfo):
            self.assertIn('running -> clean', stack.recover_unclean(dest)['recovery'])

    def test_fifo_is_refused_before_copying(self):
        stack, _, root, backups = role_layout(self.tmp.name)
        os.mkfifo(root / 'aztec/node/pipe')
        dest = backups / 'chain-fifo'
        with self.assertRaisesRegex(C.StackError, 'not a regular file'):
            stack.recover_unclean(dest)
        self.assertFalse(dest.exists())

    def test_lab_up_recovery_uses_the_outside_root_destination(self):
        stack, ws, root, backups = role_layout(self.tmp.name)
        seen = []
        with mock.patch.object(C.ChainStack, 'recover_unclean', lambda self, d: seen.append(d) or {}), \
                mock.patch.multiple(L.ChainStack, verify_resume=lambda self: {}, start_anvil=lambda self: {},
                                    verify_l1=lambda self: {}, start_node=lambda self: {}, verify_l2=lambda self: {},
                                    refresh_l2=lambda self: {}), \
                mock.patch.object(L, '_require', return_value={'checks': 'ok'}), \
                mock.patch.object(L.S, 'coordinator_status', return_value={'up': False}), \
                mock.patch.object(L.S, 'up', return_value={}):
            tee = mock.Mock(); tee.ta_job_state.return_value = {'state': 'idle', 'detail': ''}; tee.checks.return_value = []
            other = mock.Mock(); other.checks.return_value = []
            (ws / 'runs').mkdir()
            L.up(stack.site, {'shell': FakeShell(), 'ros_link': other, 'jetson': other, 'tee': tee, 'actors': other},
                 recover_unclean=True, echo=lambda *_: None)
        self.assertEqual(len(seen), 1)
        self.assertEqual(seen[0].parent, backups / 'chain')
        self.assertFalse(seen[0].is_relative_to(ws))


def launcher_module():
    here = str(REPO / 'lab/infra/server_stack')
    names = ('local_v6_persistent_stack', 'local_v6_stack')
    saved = {n: sys.modules.pop(n) for n in names if n in sys.modules}
    with mock.patch.dict(os.environ, {'LOCAL_V6_PERSISTENT_STACK_HOST': '1.2.3.4'}):
        sys.path.insert(0, here)
        try:
            import local_v6_persistent_stack as launcher
        finally:
            sys.path.remove(here)
            for n in names:
                sys.modules.pop(n, None)
            sys.modules.update(saved)
    return launcher


def initialized(tmp, layout='neutral'):
    """An initialized generation the real launcher's pins and sourceSha describe."""
    launcher = launcher_module()
    stack, root = make_stack(tmp, state='clean', lock=False)
    genesis = Path(tmp) / 'genesis.json'
    genesis.write_text(json.dumps(['0x' + '1' * 64, '0x' + '2' * 64]))
    anvil = Path(tmp) / 'anvil'
    anvil.write_text('#!/bin/sh\n')
    import hashlib
    sha = lambda p: hashlib.sha256(Path(p).read_bytes()).hexdigest()
    gid = 'generation-0001'
    generation = {'schema': launcher.LAYOUTS[layout]['schema'], 'generation_id': gid, 'state_root': str(root),
                  'pins': {'image_id': launcher.IMAGE_ID, 'genesis_sha256': sha(genesis), 'anvil_sha256': sha(anvil),
                           'components': {n: sha(launcher.HERE / n) for n in launcher.components(layout)}}}
    (root / 'generation.json').write_text(json.dumps(generation))
    journal = {'schema': C.JOURNAL_SCHEMA, 'generation': gid, 'genesisSha': sha(genesis),
               'sourceSha': launcher.source_sha(layout), 'state': 'clean', 'dbVersions': {'world_state/db_version': 'v1'},
               'chain': {}, 'l1Checkpoint': {}, 'l2Checkpoint': {'number': 1}}
    (root / 'aztec/guarded-generation/journal.json').write_text(json.dumps(journal))
    blobs = root / 'aztec/guarded-generation/blobs'
    blobs.mkdir(mode=0o700)
    (blobs / 'generation').write_text(gid + '\n')
    site = Site(stack.site.path, {**stack.site.data, 'repository': str(REPO), 'chain': {
        **stack.site.data['chain'], 'genesis_addresses_file': str(genesis), 'anvil_binary': str(anvil)}})
    stack = C.ChainStack(site, FakeShell())
    stack.launcher = lambda: launcher
    return stack, root, launcher


class ResumeAndInitTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.saved = C.ChainStack.node_up, C.ChainStack.anvil_up
        C.ChainStack.node_up = lambda self: False
        C.ChainStack.anvil_up = lambda self: False

    def tearDown(self):
        C.ChainStack.node_up, C.ChainStack.anvil_up = self.saved
        self.tmp.cleanup()

    def edit(self, path, **changes):
        data = json.loads(path.read_text())
        data.update(changes)
        path.write_text(json.dumps(data))

    def test_a_verified_generation_resumes_in_both_layouts(self):
        for layout in ('neutral', 'legacy'):
            with tempfile.TemporaryDirectory() as tmp:
                stack, root, launcher = initialized(tmp, layout)
                self.assertIn(f'({layout} layout) verified', stack.verify_resume()['resume'])

    def test_resume_refuses_each_identity_mismatch(self):
        cases = {
            'node source differs': lambda root: self.edit(root / 'aztec/guarded-generation/journal.json', sourceSha='0' * 64),
            'genesis input differs': lambda root: self.edit(root / 'aztec/guarded-generation/journal.json', genesisSha='0' * 64),
            'separately reviewed rebind': lambda root: self.edit(root / 'generation.json', state_root='/elsewhere/stack'),
            'journal generation': lambda root: self.edit(root / 'aztec/guarded-generation/journal.json', generation='other-gen-1'),
            'database versions differ': lambda root: (root / 'aztec/node/world_state/db_version').write_text('v2'),
            'blob store': lambda root: (root / 'aztec/guarded-generation/blobs/generation').write_text('x\n'),
            'Anvil': lambda root: self.edit(root / 'generation.json', pins={**json.loads(
                (root / 'generation.json').read_text())['pins'], 'anvil_sha256': '0' * 64}),
        }
        for why, change in cases.items():
            with tempfile.TemporaryDirectory() as tmp:
                stack, root, launcher = initialized(tmp)
                change(root)
                with self.assertRaisesRegex(C.StackError, why):
                    stack.verify_resume()
        with tempfile.TemporaryDirectory() as tmp:
            stack, root, launcher = initialized(tmp)
            stack.shell.image = 'sha256:' + '0' * 64
            with self.assertRaisesRegex(C.StackError, 'pinned node image'):
                stack.verify_resume()
        with tempfile.TemporaryDirectory() as tmp:
            stack, root, launcher = initialized(tmp, 'legacy')
            # A legacy journal bound the legacy entry point: the neutral record cannot resume it.
            self.edit(root / 'generation.json', schema=launcher.LAYOUTS['neutral']['schema'])
            with self.assertRaisesRegex(C.StackError, 'node source differs|component'):
                stack.verify_resume()

    def test_lab_up_never_initializes_and_partial_roots_are_refused(self):
        stack, root = make_stack(self.tmp.name)
        import shutil
        shutil.rmtree(root)
        root.mkdir()
        with self.assertRaisesRegex(C.StackError, 'only resumes.*lab init-chain'):
            stack.verify_resume()
        (root / 'anvil').mkdir()
        with self.assertRaisesRegex(C.StackError, 'partial chain'):
            stack.verify_resume()

    def test_init_runs_the_guarded_launcher_fresh_then_stops_it_cleanly(self):
        stack, root = make_stack(self.tmp.name)
        import shutil
        shutil.rmtree(root)
        root.parent.chmod(0o700)
        calls = []

        def runner(argv, env, **kw):
            calls.append((argv[-1], env['LOCAL_V6_PERSISTENT_STACK_STATE_ROOT'], env['LOCAL_V6_PERSISTENT_STACK_EXTERNAL_ROOT']))
            if argv[-1] == 'start':
                (root / 'aztec/guarded-generation').mkdir(parents=True)
                (root / 'anvil').mkdir()
                (root / 'anvil/state.json').write_text('{}')
                (root / 'generation.json').write_text(json.dumps({'generation_id': 'g', 'layout': 'neutral'}))
                (root / 'aztec/guarded-generation/journal.json').write_text(json.dumps({'state': 'running'}))
            else:
                (root / 'aztec/guarded-generation/journal.json').write_text(json.dumps({'state': 'clean'}))
            return subprocess.CompletedProcess(argv, 0, '{"ready": true}', '')
        out = stack.initialize(runner=runner)
        self.assertEqual([c[0] for c in calls], ['start', 'stop'])
        self.assertEqual({c[1:] for c in calls}, {(str(root), '1')})
        self.assertEqual((out['initialized'], out['layout']), ('g', 'neutral'))
        # An existing generation is never initialized again.
        with self.assertRaisesRegex(C.StackError, 'only ever resumed'):
            stack.initialize(runner=runner)

    def test_init_bootstrap_loads_the_launcher_with_a_poisoned_pythonpath(self):
        stack, root = make_stack(self.tmp.name)
        stack.repo = REPO
        root.parent.chmod(0o700)
        poison = Path(self.tmp.name) / 'poison'
        poison.mkdir()
        (poison / 'sitecustomize.py').write_text('raise RuntimeError("PYTHONPATH leaked")\n')
        (poison / 'local_v6_stack.py').write_text('raise RuntimeError("local_v6_stack was shadowed")\n')

        def runner(argv, **kwargs):
            self.assertEqual(argv[:4], [sys.executable, '-I', '-B', '-c'])
            # Exercise the production invocation without starting or stopping a chain.
            kwargs['timeout'] = 10
            result = subprocess.run([*argv[:-1], '--help'], cwd=poison, **kwargs)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stderr, '')
            self.assertIn('usage: local_v6_persistent_stack.py', result.stdout)
            return result

        with mock.patch.dict(os.environ, {'PYTHONPATH': str(poison)}), \
                mock.patch.multiple(stack, state=lambda: 'uninitialized',
                                    journal=lambda: {'state': 'clean', '_lock': False},
                                    generation=lambda: {'generation_id': 'g'}):
            stack.initialize(runner=runner)

    def test_init_refuses_a_running_chain(self):
        stack, root = make_stack(self.tmp.name)
        import shutil
        shutil.rmtree(root)
        C.ChainStack.anvil_up = lambda self: True
        with self.assertRaisesRegex(C.StackError, 'already present'):
            stack.initialize(runner=lambda *a, **k: self.fail('must not run the launcher'))


class AnvilStopTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.saved = C.ChainStack.anvil_up
        C.ChainStack.anvil_up = lambda self: False

    def tearDown(self):
        C.ChainStack.anvil_up = self.saved
        self.tmp.cleanup()

    def spawn(self, stack, code):
        state = str(stack.root / 'anvil/state.json')
        p = subprocess.Popen([sys.executable, '-c', code, 'anvil', '--state', state])
        stack.anvil_pid_path.write_text(f'{p.pid}\n')
        time.sleep(0.3)
        return p

    def test_stop_confirms_the_actual_exit_and_removes_the_record(self):
        stack, root = make_stack(self.tmp.name, state='clean', lock=False)
        p = self.spawn(stack, 'import time; time.sleep(60)')
        try:
            self.assertIn('exit confirmed', stack.stop_anvil()['anvil'])
            self.assertFalse(stack.anvil_pid_path.exists())
        finally:
            p.kill(); p.wait()
        self.assertEqual(stack.anvil_pid_path.parent, root.parent)   # the chain's own home, never a shared parent

    def test_a_process_that_does_not_exit_is_reported_and_its_record_kept(self):
        stack, root = make_stack(self.tmp.name, state='clean', lock=False)
        p = self.spawn(stack, 'import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(60)')
        try:
            with self.assertRaisesRegex(C.StackError, 'did not exit'):
                stack._stop_pid(stack.anvil_pid_path, 'anvil', 'anvil', wait=1)
            self.assertTrue(stack.anvil_pid_path.exists())
        finally:
            p.kill(); p.wait()

    def test_an_unrelated_process_is_left_alone(self):
        stack, root = make_stack(self.tmp.name, state='clean', lock=False)
        p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)', 'anvil'])
        stack.anvil_pid_path.write_text(f'{p.pid}\n')
        try:
            self.assertIn('left alone', stack.stop_anvil()['anvil'])
            self.assertIsNone(p.poll())
        finally:
            p.kill(); p.wait()


if __name__ == '__main__':
    unittest.main()
