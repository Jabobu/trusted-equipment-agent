"""WP7 role layout: init, D22 derivations, explicit overrides, validation and the cell projection."""
import io
import json
import os
import stat
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from lab.lease_acceptance import cli
from lab.lease_acceptance import services as S
from lab.lease_acceptance import site as SITE
from lab.lease_acceptance.site import Site, SiteError

WS = '/srv/secure-leasing-workstation'
CELL = '/home/jetson/secure-leasing-cell'


def mode(path: Path) -> int:
    return stat.S_IMODE(path.lstat().st_mode)


class InitTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def tree(self, root: Path) -> set[str]:
        return {p.relative_to(root).as_posix() for p in root.rglob('*') if p.is_dir()}

    def test_workstation_layout_is_exact_and_owner_only(self):
        root = self.base / 'secure-leasing-workstation'
        before = os.umask(0o022)
        try:
            out = SITE.init_role_root('workstation', root)
            self.assertEqual(os.umask(before), 0o022)   # the caller's umask is restored
        finally:
            os.umask(before)
        self.assertEqual(self.tree(root), set(SITE.WORKSTATION_DIRS))
        self.assertEqual(set(SITE.WORKSTATION_DIRS), {'config', 'keys', 'keys/customer', 'keys/robot', 'data',
                                                      'data/customer', 'data/chain', 'public', 'tools', 'crs',
                                                      'runs', 'logs'})
        for p in [root, *root.rglob('*')]:
            self.assertEqual(mode(p), 0o700 if p.is_dir() else 0o600, p)
        self.assertFalse((root / 'backups').exists())
        self.assertFalse(any(p.name.startswith(('compose', 'docker-compose')) for p in root.rglob('*')))
        self.assertEqual(json.loads((root / 'config/role.json').read_text())['role'], 'workstation')
        self.assertEqual(out['backup_root'], str(self.base / 'secure-leasing-workstation-backups'))
        self.assertFalse(Path(out['backup_root']).exists())

    def test_cell_layout_is_exact(self):
        root = self.base / 'secure-leasing-cell'
        SITE.init_role_root('cell', root)
        self.assertEqual(self.tree(root), {'config', 'keys', 'public', 'data', 'data/provider', 'data/provider/state',
                                           'data/coordinator', 'data/aztec', 'data/lease-acceptance', 'scene', 'crs',
                                           'logs'})
        self.assertTrue(all(mode(p) == 0o700 for p in [root, *root.rglob('*')] if p.is_dir()))

    def test_init_is_idempotent_and_never_overwrites(self):
        root = self.base / 'ws'
        SITE.init_role_root('workstation', root)
        key = root / 'keys/customer/comms-key.json'
        key.write_text('secret')
        key.chmod(0o600)
        (root / 'config/role.json').chmod(0o600)
        marker = (root / 'config/role.json').read_bytes()
        again = SITE.init_role_root('workstation', root)
        self.assertEqual(again['created'], [])
        self.assertEqual(set(again['existing']), set(SITE.WORKSTATION_DIRS))
        self.assertEqual(key.read_text(), 'secret')
        self.assertEqual((root / 'config/role.json').read_bytes(), marker)

    def test_init_refuses_unsafe_trees(self):
        def fresh(name):
            root = self.base / name
            SITE.init_role_root('workstation', root)
            return root
        root = fresh('perm')
        (root / 'data').chmod(0o755)
        with self.assertRaisesRegex(SiteError, 'unsafe permissions'):
            SITE.init_role_root('workstation', root)
        root = fresh('link')
        (root / 'logs').rmdir()
        (root / 'logs').symlink_to(self.base)
        with self.assertRaisesRegex(SiteError, 'symlink'):
            SITE.init_role_root('workstation', root)
        root = fresh('deep')
        (root / 'data/customer/x').symlink_to('/etc/passwd')
        with self.assertRaisesRegex(SiteError, 'symlink inside the role root'):
            SITE.init_role_root('workstation', root)
        for name in ('backups', 'compose.yaml'):
            root = fresh('forbidden-' + name)
            (root / name).mkdir()
            with self.assertRaisesRegex(SiteError, 'must not exist inside a role root'):
                SITE.init_role_root('workstation', root)
        root = fresh('role')
        with self.assertRaisesRegex(SiteError, 'is a workstation root, not a cell root'):
            SITE.init_role_root('cell', root)
        (self.base / 'real').mkdir()
        (self.base / 'alias').symlink_to(self.base / 'real')
        with self.assertRaisesRegex(SiteError, 'symlink'):
            SITE.init_role_root('workstation', self.base / 'alias' / 'ws')
        with self.assertRaisesRegex(SiteError, 'absolute'):
            SITE.init_role_root('workstation', 'relative/ws')
        with self.assertRaisesRegex(SiteError, 'parent'):
            SITE.init_role_root('workstation', self.base / 'missing' / 'ws')
        with self.assertRaisesRegex(SiteError, 'checkout'):
            SITE.init_role_root('workstation', SITE._checkout_root() / 'results' / 'ws')
        with self.assertRaisesRegex(SiteError, 'role must be'):
            SITE.init_role_root('compose', self.base / 'x')

    def test_cli_init_needs_no_site(self):
        out = io.StringIO()
        with redirect_stdout(out):
            code = cli.main(['init', '--role', 'cell', '--root', str(self.base / 'secure-leasing-cell')])
        self.assertEqual(code, 0)
        self.assertIn('set jetson.root', out.getvalue())
        with redirect_stdout(io.StringIO()):
            self.assertEqual(cli.main(['init', '--role', 'workstation', '--root', str(self.base / 'secure-leasing-cell')]), 1)


def role_site(**extra):
    data = {'repository': '/srv/checkout', 'workstation': {'root': WS}, 'jetson': {'root': CELL},
            'chain': {}, 'controller': {}, 'tee': {'client_uid': 1001}}
    for dotted, value in extra.items():
        node = data
        *parents, last = dotted.split('.')
        for part in parents:
            node = node.setdefault(part, {})
        node[last] = value
    return data


class DerivationTests(unittest.TestCase):
    def test_workstation_paths_derive_from_the_root(self):
        d = SITE.derive(role_site())
        get = lambda k: SITE._get(d, k)
        self.assertEqual(get('results_root'), f'{WS}/runs')
        self.assertEqual(get('workstation.logs_dir'), f'{WS}/logs')
        self.assertEqual(get('customer.role_root'), f'{WS}/data/customer')
        self.assertEqual(get('customer.comms_private_key'), f'{WS}/keys/customer/comms-key.json')
        self.assertEqual(get('chain.stack_root'), f'{WS}/data/chain/stack')
        self.assertEqual(get('chain.home'), f'{WS}/data/chain')
        self.assertEqual(get('workstation.toolchain.crs_dir'), f'{WS}/crs')
        self.assertEqual(get('controller.key_dir'), f'{WS}/keys/robot')
        self.assertEqual(get('controller.lease_policy'), f'{WS}/public/policy.json')
        self.assertEqual(get('controller.runtime_json'), f'{WS}/public/runtime-normal.json')
        self.assertEqual(get('workstation.backup_root'), '/srv/secure-leasing-workstation-backups')
        self.assertEqual(get('chain.backup_root'), '/srv/secure-leasing-workstation-backups/chain')

    def test_cell_paths_uid_ports_derive_from_the_root(self):
        d = SITE.derive(role_site())
        get = lambda k: SITE._get(d, k)
        self.assertEqual(get('jetson.harness_root'), f'{CELL}/data/lease-acceptance')
        self.assertEqual(get('jetson.actor_root'), f'{CELL}/data/aztec')
        self.assertEqual(get('jetson.public_dir'), f'{CELL}/public')
        self.assertEqual(get('jetson.logs_dir'), f'{CELL}/logs')
        self.assertEqual(get('provider.state_dir'), f'{CELL}/data/provider/state')
        self.assertEqual(get('jetson.crs_dir'), f'{CELL}/crs')
        self.assertEqual(get('jetson.coordinator.scene'), f'{CELL}/scene')
        self.assertEqual(get('jetson.coordinator.tls_key'), f'{CELL}/keys/tls-key.pem')
        self.assertEqual(get('jetson.coordinator.policy'), f'{CELL}/public/policy.json')
        self.assertEqual(get('jetson.coordinator.prc_manifest'), f'{CELL}/public/deployment-final.json')
        self.assertEqual(get('ros_link.jetson_dds_profile'), f'{CELL}/public/fastdds.jetson.xml')
        self.assertEqual((get('jetson.role_uid'), get('jetson.role_gid')), (1001, 1001))
        self.assertEqual((get('jetson.coordinator_tls_port'), get('provider.api_port')), (9443, 9444))
        self.assertEqual(get('jetson.backup_root'), '/home/jetson/secure-leasing-cell-backups')

    def test_explicit_values_are_kept(self):
        d = SITE.derive(role_site(**{'results_root': '/old/runs', 'customer.role_root': '/old/customer',
                                     'chain.stack_root': '/old/stage/stack', 'jetson.coordinator.tls_key': f'{CELL}/keys/t.pem',
                                     'jetson.coordinator_tls_port': 10443, 'tee.client_gid': 2000}))
        self.assertEqual((d['results_root'], d['customer']['role_root'], d['chain']['stack_root']),
                         ('/old/runs', '/old/customer', '/old/stage/stack'))
        self.assertEqual(d['jetson']['coordinator']['tls_key'], f'{CELL}/keys/t.pem')
        self.assertEqual((d['jetson']['coordinator_tls_port'], d['jetson']['role_gid']), (10443, 2000))

    def test_a_legacy_site_is_unchanged(self):
        legacy = {'results_root': '/r', 'repository': '/repo', 'workstation': {}, 'chain': {'stack_root': '/s/stack'},
                  'jetson': {'run_dir': '/home/j/RUN'}, 'controller': {}}
        self.assertEqual(SITE.derive(legacy), legacy)

    def test_roots_must_be_normalized_absolute_paths(self):
        for bad in ('relative', '/srv/../x/ws', '/ws'):
            with self.assertRaises(SiteError):
                SITE.derive(role_site(**{'workstation.root': bad}))


class ValidationTests(unittest.TestCase):
    def load(self, data):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / 'site.json'
            p.write_text(json.dumps(data))
            return SITE.load_site(p)

    def test_a_role_site_loads_with_derived_paths(self):
        site = self.load(role_site())
        self.assertEqual(str(site.results_root), f'{WS}/runs')
        self.assertEqual(site.get('provider.store_dir'), f'{CELL}/data/provider/store')

    def test_overlapping_or_misplaced_paths_are_refused(self):
        cases = {
            'overlap': {'customer.role_root': f'{WS}/data/chain/customer'},
            'robot': {'controller.key_dir': f'{WS}/data/customer/robot'},
            'private controller.key_dir': {'controller.lease_policy': f'{WS}/keys/robot/policy.json'},
            'private file customer.comms_private_key': {'customer.comms_private_key': f'{WS}/public/key.json'},
            'private file jetson.coordinator.tls_key': {'jetson.coordinator.tls_key': f'{CELL}/public/tls-key.pem'},
            'public file jetson.coordinator.policy': {'jetson.coordinator.policy': f'{CELL}/keys/policy.json'},
            'jetson.keys_dir': {'jetson.keys_dir': f'{CELL}/data/aztec/keys'},
            'jetson.provider_dir': {'jetson.actor_root': f'{CELL}/data/provider'},
            'jetson.coordinator_dir': {'jetson.actor_root': f'{CELL}/data/coordinator'},
            'provider.state_dir': {'provider.state_dir': f'{CELL}/data/aztec/state'},
            'provider.store_dir': {'provider.store_dir': f'{CELL}/data/aztec/store'},
            'cell.private_state': {'cell.private_state': f'{CELL}/data/aztec/state.json'},
            'outside workstation.root': {'workstation.backup_root': f'{WS}/backups'},
            'outside jetson.root': {'jetson.backup_root': f'{CELL}/backups'},
        }
        for why, extra in cases.items():
            with self.subTest(why), self.assertRaisesRegex(SiteError, why):
                self.load(role_site(**extra))

    def test_symlinked_workstation_paths_are_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / 'secure-leasing-workstation'
            SITE.init_role_root('workstation', ws)
            (Path(tmp) / 'elsewhere').mkdir()
            (ws / 'public').rmdir()
            (ws / 'public').symlink_to(Path(tmp) / 'elsewhere')
            with self.assertRaisesRegex(SiteError, 'symlink'):
                self.load(role_site(**{'workstation.root': str(ws)}))


def cell_ready_site():
    data = SITE.derive(role_site(**{
        'jetson.release_dir': '/opt/manufacturing-cell/releases/release-' + 'a' * 64,
        'jetson.release_source_manifest_sha256': 'b' * 64, 'jetson.release_dependency_manifest_sha256': 'c' * 64,
        'jetson.docker_socket': '/run/lease-docker/docker.sock', 'jetson.coordinator.policy_sha256': 'd' * 64,
        'chain.node_url': 'http://192.0.2.1:18080', 'controller.policy_fingerprint': 'e' * 64,
        'controller.scene_commit': 'f' * 40, 'ros_link.jetson_ipv4': '192.0.2.2', 'ros_link.workstation_ipv4': '192.0.2.1',
        'cell.account': {'alias': 'cell', 'address': '0x' + '1' * 64}, 'cell.comms_public_key': '2' * 128,
        'provider.registry_address': '0x' + '3' * 64, 'provider.cell_commitment': '0x' + '4' * 64,
        'provider.package_lifetime_blocks': 100}))
    return Site(Path('/s.json'), data)


class CellProjectionTests(unittest.TestCase):
    def test_projection_carries_cell_values_and_no_workstation_path(self):
        site = cell_ready_site()
        projection = SITE.cell_site(site, manager=S.manager_config(site))
        self.assertEqual(projection['schema'], SITE.CELL_PROJECTION_SCHEMA)
        self.assertEqual(projection['jetson']['root'], CELL)
        self.assertEqual(projection['paths']['keys_dir'], f'{CELL}/keys')
        self.assertEqual(projection['manager']['db_path'], f'{CELL}/data/provider/state/provider.sqlite')
        self.assertEqual(projection['source_site_sha256'], SITE.site_digest(site))
        text = json.dumps(projection)
        self.assertNotIn(WS, text)
        self.assertNotIn('/srv/checkout', text)
        self.assertNotIn('customer', projection)
        self.assertNotIn('workstation', projection)
        self.assertEqual(SITE.workstation_leaks(site, projection), [])

    def test_a_cell_value_naming_a_workstation_path_is_refused(self):
        site = cell_ready_site()
        site.data['jetson']['coordinator']['policy'] = f'{WS}/public/policy.json'
        with self.assertRaisesRegex(SiteError, 'workstation paths'):
            SITE.cell_site(site)

    def test_cell_paths_for_both_layouts(self):
        role = SITE.cell_paths(cell_ready_site())
        self.assertEqual((role['actor_root'], role['work_root'], role['wallet_state_dir']),
                         (f'{CELL}/data/aztec', f'{CELL}/data/aztec', f'{CELL}/data/aztec/aztec_runtime_state'))
        self.assertEqual(role['control_socket'], f'{CELL}/data/coordinator/control/control.sock')
        self.assertFalse(Path(role['keys_dir']).is_relative_to(role['actor_root']))
        legacy = SITE.cell_paths(Site(Path('/s.json'), {'jetson': {'run_dir': '/run/cell'}}))
        self.assertEqual((legacy['actor_root'], legacy['wallet_state_dir'], legacy['receipt_dir'], legacy['db_path']),
                         ('/run/cell', '/run/cell/work/aztec_runtime_state', '/run/cell/provider/receipts',
                          '/run/cell/provider/state/provider.sqlite'))

    def test_manager_settings_follow_the_role_layout_and_keep_keys_out_of_the_actor_mount(self):
        site = cell_ready_site()
        cfg = S.manager_config(site)
        self.assertEqual((cfg['cell_run_dir'], cfg['store_dir'], cfg['wallet_state_dir']),
                         (f'{CELL}/data/aztec', f'{CELL}/data/provider/store', f'{CELL}/data/aztec/aztec_runtime_state'))
        self.assertEqual(cfg['api_private_key'], f'{CELL}/keys/provider-api-key.pem')
        site.data['cell']['comms_private_key'] = f'{CELL}/data/aztec/cell-comms-key.json'
        with self.assertRaisesRegex(S.ServiceError, 'inside the actor mount'):
            S.manager_config(site)

    def test_cli_writes_the_projection_once(self):
        site = cell_ready_site()
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'site.json'
            path.write_text(json.dumps({k: v for k, v in site.data.items()}))
            out = Path(tmp) / 'cell-site.json'
            import unittest.mock as mock
            with mock.patch.object(SITE, 'layout_problems', return_value=[]), redirect_stdout(io.StringIO()):
                self.assertEqual(cli.main(['--site', str(path), 'cell-projection', '--write', str(out)]), 0)
                self.assertEqual(cli.main(['--site', str(path), 'cell-projection', '--write', str(out)]), 1)
            self.assertEqual(mode(out), 0o600)
            self.assertNotIn(WS, out.read_text())


if __name__ == '__main__':
    unittest.main()
