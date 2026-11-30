"""Manager service launch, diagnostic status and safe shutdown with a fake Jetson."""
import json
import subprocess
import tempfile
import time
from datetime import datetime, timezone
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from lab.lease_acceptance import services as S
from lab.lease_acceptance.site import Site
from lab.lease_acceptance.boundaries.shell import Result


def site(root):
    return Site(Path(root) / 'site.json', {
        'repository': str(Path(__file__).resolve().parents[3]), 'results_root': root,
        'jetson': {'run_dir': '/run/cell', 'release_dir': '/release', 'docker_socket': '/docker',
                   'crs_dir': '/crs', 'coordinator_tls_port': 9443},
        'chain': {'node_url': 'http://node'},
        'ros_link': {'jetson_ipv4': '192.0.2.1'},
        'cell': {'account': {'alias': 'cell', 'address': '0x' + 'a' * 64},
                 'private_state': '/private/state', 'comms_private_key': '/private/key',
                 'comms_public_key': 'b' * 128, 'coordinator_tls_cert': '/cert'},
        'provider': {'registry_address': '0x' + 'c' * 64, 'cell_commitment': 'd' * 64,
                     'policy_file': '/policy', 'short_idle_policy_file': '/short-policy',
                     'opening_manifest': '/manifest', 'registration_bundle': '/bundle',
                     'package_lifetime_blocks': 100},
    })


class Jetson:
    def __init__(self):
        self.calls = []
        self.slot = None
        self.alive = True
        self.poll = time.time()
        self.source = {'type': 'settlement_release', 'lease_id': 'abcd', 'epoch': '1'}
        self.copies = []
    def run(self, cmd, *, input=None, timeout=None):
        self.calls.append((cmd, input))
        if input is not None:
            self.config = json.loads(input)
            return Result(('fake',), 0, '', '')
        if isinstance(cmd, list):
            if len(cmd) > 2 and cmd[1] == '-c':
                if cmd[2] == S._RELEASE_SCHEMA_CHECK:
                    return Result(('fake',), 0, '', '')
                if 'SELECT lease_id FROM slot' in cmd[2]:
                    return Result(('fake',), 0, json.dumps(self.slot), '')
                return Result(('fake',), 0, json.dumps(self.source), '')
            return Result(('fake',), 0, json.dumps({'instance_id': 'provider-1', 'started_at': '2026-11-12T00:00:00+00:00',
                                                    'last_poll_at': datetime.fromtimestamp(self.poll, timezone.utc).isoformat(),
                                                    'last_poll_block': 40, 'outcomes': {}}), '')
        if 'setsid python3 -I -S runtime/cell/provider/launch.py runtime.cell.provider' in cmd:
            return Result(('fake',), 0, '123\n', '')
        if '/cmdline' in cmd:
            return Result(('fake',), 0 if self.alive else 1,
                          'python3 -I -S runtime/cell/provider/launch.py runtime.cell.provider --config /run/cell/provider/manager-config.json', '')
        if 'slot.json' in cmd:
            return Result(('fake',), 0, json.dumps(self.slot), '')
        if 'kill -TERM' in cmd:
            self.alive = False
            return Result(('fake',), 0, '', '')
        raise AssertionError(cmd)
    def copy_to(self, local, remote, *, timeout=None):
        self.copies.append((local, remote))
        return Result(('fake',), 0, '', '')


class ManagerServices(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.site = site(self.tmp.name)
        self.jetson = Jetson()
        self.boundaries = {'jetson': self.jetson}
        self.patch = patch.object(S, '_commit', return_value='abc')
        self.patch.start(); self.addCleanup(self.patch.stop)
        # These fixtures carry no generated controller files; test_controller_files covers the preflight.
        preflight = patch.object(S, 'controller_preflight')
        preflight.start(); self.addCleanup(preflight.stop)

    def test_services_up_status_and_down_include_manager(self):
        coordinator = Mock()
        coordinator.stop.return_value = {'stopped': True}
        ros = Mock()
        ros.service_visible.return_value = (True, 'visible')
        tee = Mock()
        tee.holders.return_value = []
        tee.coordinator_listening.return_value = False
        boundaries = {**self.boundaries, 'coordinator': coordinator, 'ros_link': ros, 'tee': tee}
        ctl = {'up': True, 'detail': 'controller'}
        coord = {'up': True, 'detail': 'coordinator', 'stale': [], 'lab_withhold_response': False}
        with patch.object(S, 'controller_status', return_value=ctl), \
             patch.object(S, 'coordinator_status', return_value=coord), \
             patch.object(S, 'stop_controller', return_value='stopped'):
            self.assertIn('manager', S.up(self.site, boundaries))
            self.assertTrue(S.status(self.site, boundaries)['manager']['fresh'])
            self.jetson.slot = {'lease_id': 'abcd'}
            with self.assertRaisesRegex(S.ServiceError, 'slot held'):
                S.down(self.site, boundaries)
            self.jetson.slot = None
            self.assertEqual(S.down(self.site, boundaries)['manager'], 'stopped on SIGTERM')

    def test_up_without_manager_starts_coordinator_only_and_refuses_a_running_manager(self):
        ros = Mock()
        ros.service_visible.return_value = (True, 'visible')
        coordinator = Mock()
        coordinator.prepare.return_value = {'directory': '/d', 'launcher_sha256': 'e' * 64}
        coordinator.start.return_value = {'container': 'cid', 'log': '/log'}
        coordinator.config.return_value = {}
        boundaries = {**self.boundaries, 'coordinator': coordinator, 'ros_link': ros}
        ctl = {'up': True, 'detail': 'controller'}
        down = {'up': False, 'detail': 'not started'}
        with patch.object(S, 'controller_status', return_value=ctl), \
             patch.object(S, 'coordinator_status', return_value=down), \
             patch.object(S, 'start_manager') as start:
            done = S.up(self.site, boundaries, manager=False)
            self.assertEqual(set(done), {'discovery', 'coordinator'})
            start.assert_not_called()
            self.assertNotIn('manager', S.load_state(self.site))
            with patch.object(S, 'manager_status', return_value={'up': True, 'detail': 'pid 1'}):
                with self.assertRaisesRegex(S.ServiceError, 'manager must be stopped'):
                    S.up(self.site, boundaries, manager=False)
            coordinator.start.assert_called_once()

    def test_launch_uses_site_paths_and_lab_config(self):
        rec = S.start_manager(self.site, self.boundaries, lab_settlement_gate=True)
        cfg = self.jetson.config
        self.assertEqual((cfg['deployment'], cfg['lab_settlement_gate']), ('lab', True))
        # Its own directory, so the coordinator mounts it without the provider state and credentials.
        self.assertEqual(cfg['control_socket'], '/run/cell/provider/control/control.sock')
        self.assertEqual(cfg['receipt_store_dir'], '/run/cell/provider/receipts')
        self.assertEqual(cfg['db_path'], '/run/cell/provider/state/provider.sqlite')
        self.assertEqual(cfg['cell_comms_private_key'], '/private/key')
        self.assertEqual(cfg['api_bind_address'], '192.0.2.1')
        self.assertEqual(cfg['api_port'], 9444)
        self.assertEqual(cfg['api_certificate'], '/run/cell/provider/credentials/api-cert.pem')
        self.assertEqual(cfg['api_private_key'], '/run/cell/provider/credentials/api-key.pem')
        self.assertEqual(cfg['api_endpoint_record'], '/run/cell/public/provider-endpoint.json')
        self.assertEqual(S.load_state(self.site)['manager'], rec)
        self.assertTrue(any('setsid python3 -I -S runtime/cell/provider/launch.py runtime.cell.provider --config' in str(cmd)
                            for cmd, _ in self.jetson.calls))

    def test_existing_source_skips_bootstrap(self):
        self.assertEqual(S.start_manager(self.site, self.boundaries)['availability']['action'], 'already_recorded')
        self.assertFalse(any('runtime.cell.provider.bootstrap' in str(cmd) for cmd, _ in self.jetson.calls))

    def test_store_without_availability_source_refuses_to_start(self):
        self.jetson.source = None
        with self.assertRaisesRegex(S.ServiceError, 'bootstrap --config <manager-config> --registration-only'):
            S.start_manager(self.site, self.boundaries)
        self.assertFalse(self.jetson.copies)
        self.assertFalse(any('runtime.cell.provider.bootstrap' in str(cmd) for cmd, _ in self.jetson.calls))
        self.assertFalse(any('setsid python3 -I -S runtime/cell/provider/launch.py runtime.cell.provider' in str(cmd)
                             for cmd, _ in self.jetson.calls))

    def test_store_reader_is_read_only_and_fails_closed(self):
        from runtime.cell.provider.store import Store
        root = Path(self.tmp.name) / 'store'
        db = Path(self.tmp.name) / 'state' / 'provider.sqlite'
        def read():
            return subprocess.run(['python3', '-c', S._STORE_AVAILABILITY, str(db)], text=True, capture_output=True)
        self.assertEqual(json.loads(read().stdout), None)
        with Store(root, db, create=True, require_guard=False) as store:
            store.append('abcd', action_id='release', step='settlement_release_recorded', kind='result',
                         input_digest='fixture', evidence={'next_available_epoch': '7'})
        before = db.read_bytes()
        self.assertEqual(json.loads(read().stdout), {'type': 'settlement_release', 'lease_id': 'abcd', 'epoch': '7'})
        self.assertEqual(db.read_bytes(), before)
        with Store(root, db, require_guard=False) as store:
            store.set_availability({'schema': 'bootstrap_availability/v1', 'source': 'registration',
                                    'epoch': '8', 'tx_hash': '0xtx'})
        self.assertEqual(json.loads(read().stdout), {'type': 'bootstrap', 'epoch': '8'})
        with Store(root, db, require_guard=False) as store:
            store.conn.execute('UPDATE availability_source SET record_json=? WHERE id=1',
                               (json.dumps({'schema': 'bootstrap_availability/v1', 'epoch': '7'}),))
        self.assertNotEqual(read().returncode, 0)  # equal latest epochs are ambiguous
        with Store(root, db, require_guard=False) as store:
            store.conn.execute("UPDATE availability_source SET record_json='{}' WHERE id=1")
        unknown = read()
        self.assertNotEqual(unknown.returncode, 0)
        self.assertIn('invalid bootstrap availability record', unknown.stderr)

    def test_release_schema_guard_refuses_old_or_unknown_release(self):
        import sqlite3
        root = Path(self.tmp.name)
        db = root / 'provider.sqlite'
        with sqlite3.connect(db) as conn:
            conn.execute('CREATE TABLE schema_meta (id INTEGER, schema_version INTEGER)')
            conn.execute('INSERT INTO schema_meta VALUES (1, 1)')
        release = root / 'release'
        module = release / 'runtime/cell/provider/store.py'
        module.parent.mkdir(parents=True)
        def check():
            return subprocess.run(['python3', '-c', S._RELEASE_SCHEMA_CHECK, str(db), str(release)],
                                  text=True, capture_output=True)
        module.write_text('class Store: pass\n')
        self.assertNotEqual(check().returncode, 0)
        module.write_text('SCHEMA_VERSION = 1\n')
        self.assertEqual(check().returncode, 0)
        module.write_text('SCHEMA_VERSION = 0\n')
        self.assertNotEqual(check().returncode, 0)

    def test_services_up_refuses_old_release_before_launching(self):
        state = {'controller': {'up': True},
                 'coordinator': {'up': True, 'lab_withhold_response': False},
                 'manager': {'up': False}}
        with patch.object(S, 'status', return_value=state), \
             patch.object(self.jetson, 'run', return_value=Result(('fake',), 1, '',
                          'release is older than provider database schema')), \
             patch.object(S, 'start_manager') as launch:
            with self.assertRaisesRegex(S.ServiceError, 'older than provider database schema'):
                S.up(self.site, self.boundaries)
            launch.assert_not_called()

    def test_availability_reader_uses_database_instead_of_stale_files(self):
        from runtime.cell.provider.store import Store
        root = Path(self.tmp.name) / 'store'
        with Store(root) as store:
            store.set_availability({'schema': 'bootstrap_availability/v1', 'epoch': '7'})
            store.append('abcd', action_id='release', step='settlement_release_recorded', kind='result',
                         input_digest='fixture', evidence={'next_available_epoch': '8'})
            db = store.db_path
        stale = root / 'bootstrap_availability.json'
        stale.write_text(json.dumps({'schema': 'bootstrap_availability/v1', 'epoch': '99'}))
        result = subprocess.run(['python3', '-c', S._STORE_AVAILABILITY, str(db)],
                                text=True, capture_output=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), {'type': 'settlement_release', 'epoch': '8', 'lease_id': 'abcd'})

    def test_lab_policy_copy_preserves_bounds_and_sets_timing(self):
        source = Path(self.tmp.name) / 'source.json'
        target = Path(self.tmp.name) / 'lab.json'
        original = {'idle_time_seconds': 900, 'customer_grace_blocks': 7, 'accepted_token_classes': ['token-class']}
        source.write_text(json.dumps(original))
        def run(mode):
            subprocess.run(['python3', '-c', S._LAB_POLICY, str(source), str(target), mode,
                            str(S.LAB_CUSTOMER_GRACE_BLOCKS), str(S.LAB_PROVIDER_CLOSE_GRACE_BLOCKS),
                            str(S.LAB_PROVIDER_CLOSE_IDLE_SECONDS)], check=True)
            return json.loads(target.read_text())
        normal = run('normal')
        self.assertEqual(normal['customer_grace_blocks'], 4096)
        self.assertEqual(normal['idle_time_seconds'], original['idle_time_seconds'])
        self.assertEqual(normal['accepted_token_classes'], original['accepted_token_classes'])
        short = run('short')
        self.assertEqual(short['customer_grace_blocks'], 2)
        self.assertEqual(short['idle_time_seconds'], 300)
        self.assertEqual(json.loads(source.read_text()), original)

    def test_raw_private_key_is_rejected_before_writing_config(self):
        self.site.data['cell']['comms_private_key'] = 'ab' * 32
        with self.assertRaisesRegex(S.ServiceError, 'cell_comms_private_key must be an absolute path'):
            S.start_manager(self.site, self.boundaries)
        self.assertEqual(self.jetson.calls, [])

    def test_status_reports_freshness_and_identity(self):
        S.start_manager(self.site, self.boundaries)
        self.assertTrue(S.manager_status(self.site, self.boundaries)['fresh'])
        self.jetson.poll = time.time() - 100
        self.assertFalse(S.manager_status(self.site, self.boundaries)['fresh'])
        self.jetson.alive = False
        self.assertFalse(S.manager_status(self.site, self.boundaries)['up'])

    def test_down_refuses_held_slot_then_force_sends_sigterm(self):
        S.start_manager(self.site, self.boundaries)
        self.jetson.slot = {'lease_id': 'abcd'}
        with self.assertRaisesRegex(S.ServiceError, 'slot held'):
            S.stop_manager(self.site, self.boundaries)
        self.assertFalse(any('kill -TERM' in str(cmd) for cmd, _ in self.jetson.calls))
        self.assertEqual(S.stop_manager(self.site, self.boundaries, force=True), 'stopped on SIGTERM')
        self.assertNotIn('manager', S.load_state(self.site))

    def test_switching_modes_is_guarded_and_uses_short_policy(self):
        S.start_manager(self.site, self.boundaries)
        self.jetson.slot = {'lease_id': 'abcd'}
        with self.assertRaises(S.ServiceError):
            S.configure_manager(self.site, self.boundaries, short_idle=True)
        self.jetson.slot = None
        S.configure_manager(self.site, self.boundaries, short_idle=True)
        self.assertEqual(self.jetson.config['policy_file'], '/run/cell/lease-acceptance/services/lab-policy.json')
        self.assertTrue(any(' short ' in str(cmd) for cmd, _ in self.jetson.calls))

if __name__ == '__main__':
    unittest.main()


class WhitelistFromRelease(unittest.TestCase):
    """Live B0, 13 Nov: a configured whitelist naming another release was invisible to
    accept_open in its container. The manager takes the active release's own file."""

    def test_whitelist_is_the_active_release_file(self):
        with tempfile.TemporaryDirectory() as root:
            cfg = S.manager_config(site(root))
            self.assertEqual(cfg['vk_whitelist'], '/release/aztec/data/vk_whitelist.json')

    def test_a_configured_path_must_be_the_active_release_file(self):
        with tempfile.TemporaryDirectory() as root:
            s = site(root)
            s.data['provider']['vk_whitelist'] = '/release/aztec/data/vk_whitelist.json'
            self.assertEqual(S.manager_config(s)['vk_whitelist'], '/release/aztec/data/vk_whitelist.json')
            s.data['provider']['vk_whitelist'] = '/opt/manufacturing-cell/releases/stage-e-v6-old/aztec/data/vk_whitelist.json'
            with self.assertRaisesRegex(S.ServiceError, 'not the active release whitelist'):
                S.manager_config(s)

    def test_both_release_names_select_their_own_whitelist(self):
        for name in ('release-' + 'a' * 64, 'stage-e-v6-' + 'a' * 64):
            with tempfile.TemporaryDirectory() as root:
                s = site(root)
                s.data['jetson']['release_dir'] = f'/opt/manufacturing-cell/releases/{name}'
                cfg = S.manager_config(s)
                self.assertEqual(cfg['vk_whitelist'], f'/opt/manufacturing-cell/releases/{name}/aztec/data/vk_whitelist.json')
                self.assertEqual(cfg['tee_helper'], f'/opt/manufacturing-cell/releases/{name}/bin/tee_helper')


class StopTimeout(unittest.TestCase):
    """A poll retrying an OPEN actor took ~100 s (13 Nov); the stop wait is a parameter."""

    def _stop(self, **kwargs):
        with tempfile.TemporaryDirectory() as root:
            s = site(root)
            S.save_state(s, {'manager': {'pid': 42, 'config_path': '/c', 'config': {}}})
            jetson = Mock()
            jetson.run.return_value = Result(['x'], 0, '', '')
            with patch.object(S, 'manager_status', return_value={'up': True}):
                S.stop_manager(s, {'jetson': jetson}, force=True, **kwargs)
            return jetson.run.call_args

    def test_default_wait_covers_long_polls_and_explicit_override_is_preserved(self):
        default = self._stop()
        self.assertIn('$(seq 1 300)', default.args[0]); self.assertEqual(default.kwargs['timeout'], 305)
        self.assertIn('kill -TERM', default.args[0]); self.assertNotIn('KILL', default.args[0])
        shorter = self._stop(timeout=60)
        self.assertIn('$(seq 1 60)', shorter.args[0]); self.assertEqual(shorter.kwargs['timeout'], 65)

    def test_invalid_waits_are_refused(self):
        for bad in (0, 901, 1.5, True):
            with self.assertRaises(S.ServiceError):
                self._stop(timeout=bad)
