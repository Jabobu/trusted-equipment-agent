"""Boundary checks against a fake shell: parsing, pass and fail paths."""
import os
import shlex
import unittest
from pathlib import Path

from lab.lease_acceptance.boundaries.jetson import Jetson
from lab.lease_acceptance.boundaries.ros_link import RosLink
from lab.lease_acceptance.boundaries.shell import Result, Shell
from lab.lease_acceptance.boundaries.tee import Tee
from lab.lease_acceptance.site import Site

TA = '877663a7-e7d8-4e3d-82f9-0c1b078f3075'
OLD = 'aa367178-8779-4966-9a9e-4fca276485c4'


def site(**extra):
    data = {'results_root': '/r', 'repository': '/repo', 'workstation': {}, 'controller': {}, 'chain': {},
            'jetson': {'ssh_host': 'j', 'ssh_user': 'u', 'coordinator_tls_port': 9443},
            'tee': {'trusted_applications': {TA: {'name': 'Lease Execution TA', 'sha256': 'aa' * 32}},
                    'must_be_absent': [OLD], 'client_uid': 1000},
            'ros_link': {'workstation_interface': 'wsif0', 'workstation_ipv4': '192.0.2.1',
                         'jetson_interface': 'jetif0', 'jetson_ipv4': '192.0.2.2'}}
    data.update(extra)
    return Site(Path('/site.json'), data)


class FakeShell(Shell):
    """Answers by matching a substring of the command line."""

    def __init__(self, answers):
        self.answers = answers
        self.seen = []
        super().__init__(self._run)

    def _run(self, argv, **kw):
        line = ' '.join(argv)
        self.seen.append(line)
        for key, (code, out) in self.answers.items():
            if key in line:
                return Result(argv, code, out, '')
        return Result(argv, 1, '', 'no fake answer')


class JetsonTests(unittest.TestCase):
    def test_uses_batch_mode_without_a_password(self):
        os.environ.pop('JP', None)
        j = Jetson(site(jetson={'ssh_host': 'j', 'ssh_user': 'u', 'password_env': 'JP'}), FakeShell({}))
        self.assertIn('BatchMode=yes', j._argv('true'))

    def test_password_goes_through_the_environment_not_argv(self):
        os.environ['JP'] = 'secret'
        try:
            j = Jetson(site(jetson={'ssh_host': 'j', 'ssh_user': 'u', 'password_env': 'JP'}), FakeShell({}))
            argv = j._argv('true')
            self.assertEqual(argv[:2], ['sshpass', '-e'])
            self.assertNotIn('secret', ' '.join(argv))
            self.assertEqual(j._env()['SSHPASS'], 'secret')
        finally:
            del os.environ['JP']

    def test_unreachable_is_one_failed_check(self):
        checks = Jetson(site(), FakeShell({})).checks()
        self.assertEqual([(c.name, c.ok) for c in checks], [('ssh reachable', False)])


class TeeTests(unittest.TestCase):
    def tee(self, answers):
        shell = FakeShell(answers)
        return Tee(site(), Jetson(site(), shell)).checks()

    def test_all_good(self):
        checks = self.tee({'sha256sum': (0, f'{"aa" * 32}  /lib/optee_armtz/{TA}.ta\n'),
                           'pgrep -x tee-supplicant': (0, 'yes\n1\n'),
                           '/proc/[0-9]*': (0, ''), 'ss -Hltn': (0, '')})
        self.assertTrue(all(c.ok for c in checks), [c.line() for c in checks])

    def test_wrong_ta_hash_retired_ta_present_and_stray_client_fail(self):
        checks = self.tee({'sha256sum': (0, f'{"bb" * 32}  /lib/optee_armtz/{TA}.ta\n{"cc" * 32}  /lib/optee_armtz/{OLD}.ta\n'),
                           'pgrep -x tee-supplicant': (0, 'yes\n1\n'),
                           '/proc/[0-9]*': (0, '4242 python3 coordinator\n'), 'ss -Hltn': (0, 'LISTEN 0 5 *:9443\n')})
        failed = {c.name for c in checks if not c.ok}
        self.assertEqual(failed, {'Lease Execution TA installed', 'retired TA absent', 'no stray TEE client', 'coordinator idle'})


class RosLinkTests(unittest.TestCase):
    def test_addresses_and_pings(self):
        shell = FakeShell({'ip -4 -o addr show dev wsif0': (0, '3: wsif0    inet 192.0.2.1/30 brd x scope global wsif0\n'),
                           'ip -4 -o addr show dev jetif0': (0, '5: jetif0    inet 192.0.2.2/30 scope global\n'),
                           'ping': (0, '')})
        checks = RosLink(site(), shell, Jetson(site(), shell)).checks()
        self.assertTrue(all(c.ok for c in checks), [c.line() for c in checks])

    def test_missing_address_fails(self):
        shell = FakeShell({'ip -4 -o addr show dev wsif0': (0, ''), 'ping': (1, '')})
        checks = RosLink(site(), shell, Jetson(site(), shell)).checks()
        self.assertFalse(next(c for c in checks if c.name == 'workstation address').ok)


if __name__ == '__main__':
    unittest.main()


class StoreProblemsTests(unittest.TestCase):
    ROLLUP = '0xa85233c63b9ee964add6f2cffe00fd84eb32338f'

    def check(self, listing):
        from lab.lease_acceptance.boundaries.actors import store_problems
        return store_problems(listing, 31337, self.ROLLUP)

    def test_one_store_per_family_for_this_chain_passes(self):
        self.assertEqual(self.check({'pxe_data': [f'31337-{self.ROLLUP}-v16'], 'wallet_data': [f'31337-{self.ROLLUP}-v1']}), [])

    def test_second_store_fails(self):
        p = self.check({'pxe_data': [f'31337-{self.ROLLUP}-v16', f'31337-{self.ROLLUP}-v15'],
                        'wallet_data': [f'31337-{self.ROLLUP}-v1']})
        self.assertEqual(len(p), 1)
        self.assertIn('2 stores', p[0])

    def test_store_of_another_rollup_or_missing_family_fails(self):
        p = self.check({'pxe_data': ['31337-0x' + '1' * 40 + '-v16'], 'wallet_data': None})
        self.assertEqual(len(p), 2)


class CellActorWalletLockTests(unittest.TestCase):
    def command(self, actor, account, *, container=True, checked=None):
        from lab.lease_acceptance.boundaries.actors import Actors, actor_spec

        class Jetson:
            def __init__(self):
                self.commands = []

            def run(self, command, **kwargs):
                self.commands.append(command)
                return Result(('fake',), 0, '{"ok": true}' if isinstance(command, list) else '', '')

        s = site(chain={'node_url': 'http://node'}, customer={'role_root': '/customer'},
                 jetson={'run_dir': '/cell/run with spaces', 'release_dir': '/release',
                         'crs_dir': '/crs', 'docker_socket': '/socket'})
        jetson = Jetson()
        actors = Actors(s, FakeShell({}), jetson)
        def check(path):
            if checked is not None:
                checked.append(path)
            return None
        actors.release_matches_checkout = check
        spec = actor_spec(actor=actor, args=[], capture_dir='/cell/capture', transactions=0,
                          result_out='/cell/result', account=account)
        actors.run_cell(spec, run_id='r', workdir='/cell/step', container=container)
        return shlex.split(jetson.commands[0])[-1]

    def test_cell_uses_release_wrapper_directly(self):
        checked = []
        script = self.command('apps/cell/distributed_cell_accept_open.ts', {'alias': 'cell', 'address': '0x1'},
                              checked=checked)
        self.assertEqual(checked, [f'aztec/scripts/actor_runtime/{name}' for name in
                                   ('run_actor.mjs', 'capture.mjs', 'guards.mjs',
                                    'private_balance.mjs', 'cell_availability.mjs')])
        command = script.split('NATIVE_PXE_THREADS=1; ', 1)[1].split(' > ', 1)[0]
        self.assertEqual(shlex.split(command), [
            'bash', '/release/aztec/scripts/run_native_actor.sh', '--node', 'http://node',
            '--wallet-lock', '/cell/run with spaces/work/aztec_runtime_state/.wallet.lock', '--',
            'node', '/release/aztec/scripts/actor_runtime/run_actor.mjs', '/cell/step/actor-spec.json', 'http://node'])

    def test_cell_host_command_uses_release_wrapper_directly(self):
        script = self.command('apps/cell/distributed_cell_opening_package.ts', None, container=False)
        command = 'node --import ' + script.split('; node --import ', 1)[1].split(' > ', 1)[0]
        self.assertEqual(shlex.split(command), [
            'node', '--import', '/release/aztec/scripts/lib/disable_wasm.mjs',
            '/release/aztec/scripts/actor_runtime/run_actor.mjs', '/cell/step/actor-spec.json', 'http://node'])

    def test_cell_refuses_changed_release_wrapper_before_start(self):
        from lab.lease_acceptance.boundaries.actors import Actors, ActorError, actor_spec
        s = site(chain={'node_url': 'http://node'}, customer={'role_root': '/customer'},
                 jetson={'run_dir': '/cell', 'release_dir': '/release'})
        actors = Actors(s, FakeShell({}), None)
        checked = []
        def check(path):
            checked.append(path)
            return 'release wrapper differs' if path.endswith('/capture.mjs') else None
        actors.release_matches_checkout = check
        spec = actor_spec(actor='apps/cell/a.ts', args=[], capture_dir='/cell/capture', transactions=0,
                          result_out='/cell/result')
        with self.assertRaisesRegex(ActorError, 'release wrapper differs'):
            actors.run_cell(spec, run_id='r', workdir='/cell/step')
        self.assertEqual(checked, ['aztec/scripts/actor_runtime/run_actor.mjs',
                                   'aztec/scripts/actor_runtime/capture.mjs'])

    def test_wallet_actors_name_the_shared_wallet_lock(self):
        for actor in ('lease_acceptance:private_balance.mjs', 'lease_acceptance:cell_availability.mjs',
                      'apps/cell/distributed_cell_accept_open.ts', 'apps/cell/distributed_cell_dispute.ts',
                      'apps/cell/distributed_cell_terminal_release.ts'):
            with self.subTest(actor=actor):
                command = self.command(actor, {'alias': 'cell', 'address': '0x1'})
                self.assertIn("--wallet-lock '/cell/run with spaces/work/aztec_runtime_state/.wallet.lock'", command)

    def test_proof_only_and_host_actors_do_not_take_wallet_lock(self):
        for actor in ('apps/cell/generate_live_accept_and_open_proof.ts',
                      'apps/cell/generate_live_terminal_release_proof.ts',
                      'apps/client/generate_live_cosig_proof.ts'):
            with self.subTest(actor=actor):
                self.assertNotIn('--wallet-lock', self.command(actor, None))
        self.assertNotIn('--wallet-lock', self.command('apps/cell/distributed_cell_opening_package.ts', None,
                                                       container=False))

    def test_wallet_actor_cannot_bypass_the_container(self):
        from lab.lease_acceptance.boundaries.actors import ActorError
        with self.assertRaisesRegex(ActorError, 'must run in the native actor container'):
            self.command('apps/cell/distributed_cell_accept_open.ts', {'alias': 'cell', 'address': '0x1'},
                         container=False)
