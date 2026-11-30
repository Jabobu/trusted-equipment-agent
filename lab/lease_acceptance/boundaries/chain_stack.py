"""The persistent local chain on the workstation: Anvil (L1) and the guarded
Aztec node (L2), both on the direct-Ethernet address.

Start and stop follow the procedure tested on 8 November (see
Power loss and recovery rules for the persistent local Aztec v6 stack
(see docs/BACKUP.md and lab/infra/server_stack/README.md):

* Anvil resumes from its state file (saved every second) with the original
  genesis ``--timestamp``.
* The node resumes only from a clean journal. Immediately before it starts,
  L1 time is brought to the clock with one empty L1 block (the archiver
  rejects L1 time more than 300 s from the clock).
* After an unclean stop (crash, power loss) the journal says ``running`` and a
  lock remains. ``recover_unclean`` backs the stack up, checks the node
  database versions against the journal and marks it clean: exactly what the
  node's own clean stop writes. Only on explicit request.
* The node start command comes from the repository launcher
  (lab/infra/server_stack/local_v6_persistent_stack.py ``docker_start``), with the
  opt-in empty-block maintenance endpoint enabled.
* A clean stop is ``docker stop``; Anvil is stopped only after the node has
  recorded its clean stop, and its exit is confirmed.

Paths. The chain owns one directory, ``chain_home`` (role layout:
``<workstation.root>/data/chain``; legacy: the parent of ``chain.stack_root``).
The generation (``stack_root``) and the host process records (``anvil.pid``,
``anvil-*.log``) live there and nowhere else, so nothing the chain writes or a
recovery copies can reach a sibling such as ``data/customer``. Recovery copies
only the inventoried generation and those records, to a new directory outside
the workstation root (``chain.backup_root``; legacy: a sibling of the chain home).

Two mutually exclusive paths. ``initialize`` creates a fresh generation in an
empty stack root through the guarded launcher (first install only) and stops it
cleanly. ``lab up`` only resumes: it refuses an empty or partial stack root and
verifies the generation, its genesis and source/tool identity, the bind sources,
database versions and blob store before starting L1, then the L1 checkpoint and
contract code, then (after the clock repair) L2 from its clean journal.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import signal
import stat
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

from . import Check

READY = 'NATIVE_V6_LOCAL_NETWORK_READY'
MAX_L1_LAG_SECONDS = 60
L2_REFRESH_AFTER_SECONDS = 20 * 3600   # transactions expire 24 h after their anchor block


class StackError(RuntimeError):
    pass


def _rpc(url, method, params=(), timeout=20):
    body = json.dumps({'jsonrpc': '2.0', 'id': 1, 'method': method, 'params': list(params)}).encode()
    req = urllib.request.Request(url, data=body, headers={'content-type': 'application/json'})
    with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=timeout) as r:
        out = json.load(r)
    if 'error' in out:
        raise StackError(f'{method}: {out["error"].get("message")}')
    return out['result']


# Host process records the chain writes next to its generation, in its own home.
# Recovery copies exactly these names (and the generation); nothing else.
CHAIN_RECORDS = ('anvil.pid', 'anvil-*.log')
JOURNAL_SCHEMA = 'stage-e-persistent-node/v1'   # the node's journal (stable identifier)


def _sha256(path: Path) -> str:
    import hashlib
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for block in iter(lambda: f.read(1 << 20), b''):
            h.update(block)
    return h.hexdigest()


def _no_symlink_components(path: Path) -> bool:
    """Every existing component of the absolute ``path`` is a real directory or file."""
    cur = Path(path.anchor)
    for part in path.parts[1:]:
        cur = cur / part
        if cur.is_symlink():
            return False
        if not cur.exists():
            break
    return True


# This process's mount table. ``st_dev`` does not reveal a bind mount from the
# same filesystem, so recovery reads the actual mount points.
MOUNTINFO = Path('/proc/self/mountinfo')
_MOUNT_ESCAPE = re.compile(r'\\([0-7]{3})')


def mount_points(text: str) -> list[Path]:
    """Mount points (field 5) of ``/proc/<pid>/mountinfo``, with octal escapes decoded."""
    points = []
    for line in text.splitlines():
        fields = line.split(' ')
        if len(fields) < 7 or '-' not in fields[6:] or not fields[4].startswith('/'):
            raise StackError(f'unparseable mountinfo line: {line[:120]!r}')
        points.append(Path(_MOUNT_ESCAPE.sub(lambda m: chr(int(m.group(1), 8)), fields[4])))
    if not points:
        raise StackError('mountinfo lists no mounts')
    return points


def _overlaps(a: Path, b: Path) -> bool:
    return a == b or a.is_relative_to(b) or b.is_relative_to(a)


def _owned_directory(path: Path, uid: int, *, allow_missing: bool = False) -> os.stat_result | None:
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        if allow_missing:
            return None
        raise StackError(f'{path} must be an existing directory owned by UID {uid}') from None
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != uid:
        raise StackError(f'{path} must be a real directory owned by UID {uid}')
    return info


class ChainStack:
    def __init__(self, site, shell):
        self.site, self.shell = site, shell
        self.root = Path(site.require('chain.stack_root'))
        self.repo = Path(site.repository)
        self.l1, self.l2 = site.require('chain.l1_url'), site.require('chain.node_url')
        self.host = self.l1.split('//')[1].split(':')[0]
        self.anvil = site.require('chain.anvil_binary')
        self.genesis_ts = int(site.require('chain.anvil_genesis_timestamp'))
        self.genesis_file = site.require('chain.genesis_addresses_file')
        self.container = site.get('chain.node_container', 'lease-execution-aztec-v6-persistent')

    # ------------------------------------------------------------ paths
    @property
    def home(self) -> Path:
        """The chain's own directory: the generation and its host process records.
        ``chain.home`` when set (the role layout derives ``<workstation.root>/data/chain``),
        else the parent of the stack root (legacy)."""
        configured = self.site.get('chain.home')
        return Path(configured) if configured else self.root.parent

    @property
    def anvil_pid_path(self) -> Path:
        return self.home / 'anvil.pid'

    def anvil_log_path(self, stamp: str | None = None) -> Path:
        return self.home / f'anvil-{stamp or time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())}.log'

    def _protected(self) -> tuple[list[tuple[str, Path]], list[tuple[str, Path]]]:
        """Configured paths the chain home may not contain (first list) or lie inside (second)."""
        resolved = lambda v: Path(v).expanduser().resolve(strict=False)
        private = [(k, resolved(self.site.get(k))) for k in
                   ('customer.role_root', 'controller.key_dir', 'customer.comms_private_key',
                    'controller.scene_checkout') if self.site.get(k)]
        shared = [(k, resolved(self.site.get(k))) for k in ('results_root', 'workstation.logs_dir') if self.site.get(k)]
        repo = ('repository', self.repo.resolve(strict=False))
        no_contain = private + shared + [repo]
        no_inside = list(private)
        ws = self.site.get('workstation.root')
        if ws:
            ws = resolved(ws)
            no_contain += [(f'workstation.root/{d}', ws / d) for d in ('data', 'keys', 'public', 'config', 'runs')]
            no_inside += [(f'workstation.root/{d}', ws / d) for d in ('keys', 'public', 'config', 'runs', 'logs')]
        return no_contain, no_inside

    def validated_paths(self) -> dict[str, Path]:
        """The stack root and chain home, checked after path resolution: absolute,
        no symlink components, the root inside the home, and the home neither
        containing nor inside any configured private or shared path (role layout:
        exactly ``<workstation.root>/data/chain``; inside the checkout only under
        ``results/runtime``)."""
        root, home = self.root, self.home
        uid = os.getuid()
        for label, p in (('chain.stack_root', root), ('chain home', home)):
            if not p.is_absolute() or not _no_symlink_components(p) or p.resolve(strict=False) != p:
                raise StackError(f'{label} {p} must be an absolute path without symlinks')
            _owned_directory(p, uid, allow_missing=True)  # first install may create these
        if root == home or not root.is_relative_to(home):
            raise StackError(f'chain.stack_root {root} must lie inside the chain home {home}')
        no_contain, no_inside = self._protected()
        for key, other in no_contain:
            if other == home or other.is_relative_to(home):
                raise StackError(f'the chain home {home} contains {key} {other}; the chain needs its own directory')
        for key, other in no_inside:
            if home.is_relative_to(other):
                raise StackError(f'the chain home {home} lies inside {key} {other}')
        repo = self.repo.resolve(strict=False)
        if home.is_relative_to(repo) and not home.is_relative_to(repo / 'results' / 'runtime'):
            raise StackError(f'a chain inside the checkout must be under results/runtime, not {home}')
        ws = self.site.get('workstation.root')
        if ws:
            ws = Path(ws).expanduser().resolve(strict=False)
            if home.is_relative_to(ws) and home != ws / 'data' / 'chain':
                raise StackError(f'in the role layout the chain home is {ws}/data/chain, not {home}')
        return {'root': root, 'home': home}

    def generation_path(self) -> Path:
        return self.root / 'generation.json'

    def state(self) -> str:
        """``uninitialized`` (no or empty stack root), ``initialized`` (a generation
        record and a node journal) or ``partial`` (anything else, never started or resumed)."""
        if not self.root.exists() or (self.root.is_dir() and not any(self.root.iterdir())):
            return 'uninitialized'
        if self.generation_path().is_file() and self.journal_path.is_file() and (self.root / 'anvil/state.json').is_file():
            return 'initialized'
        return 'partial'

    # ------------------------------------------------------------ state
    @property
    def journal_path(self) -> Path:
        return self.root / 'aztec/guarded-generation/journal.json'

    def journal(self) -> dict:
        rec = json.loads(self.journal_path.read_text())
        rec['_lock'] = (self.journal_path.parent / 'owner.lock').exists()
        return rec

    def _up(self, url, method) -> bool:
        try:
            _rpc(url, method, timeout=5)
            return True
        except Exception:  # noqa: BLE001
            return False

    def anvil_up(self) -> bool:
        return self._up(self.l1, 'eth_chainId')

    def node_up(self) -> bool:
        return self._up(self.l2, 'node_getBlockNumber')

    def container_state(self) -> str | None:
        r = self.shell.run(['docker', 'inspect', '-f', '{{.State.Status}}', self.container], timeout=20)
        return r.stdout.strip() if r.ok else None

    def l1_head(self) -> dict:
        b = _rpc(self.l1, 'eth_getBlockByNumber', ['latest', False])
        return {'number': int(b['number'], 16), 'timestamp': int(b['timestamp'], 16), 'hash': b['hash']}

    def l2_head(self) -> dict:
        n = int(_rpc(self.l2, 'node_getBlockNumber'))
        block = _rpc(self.l2, 'node_getBlock', [n]) if n else None
        ts = int(str(block['header']['globalVariables']['timestamp']), 0) if block else 0
        return {'number': n, 'timestamp': ts, 'age_seconds': int(time.time() - ts) if ts else None}

    # ---------------------------------------------------------- launcher
    def launcher(self):
        """The repository's guarded launcher module, configured for this site's chain."""
        here = self.repo / 'lab/infra/server_stack'
        os.environ.setdefault('LOCAL_V6_PERSISTENT_STACK_HOST', self.host)
        os.environ.setdefault('LOCAL_V6_PERSISTENT_CONTAINER', self.container)
        sys.path.insert(0, str(here))
        try:
            import local_v6_persistent_stack as launcher
        finally:
            sys.path.remove(str(here))
        return launcher

    def generation(self) -> dict:
        return json.loads(self.generation_path().read_text())

    # ------------------------------------------------------- resume checks
    def verify_resume(self) -> dict:
        """Checked resume, before anything starts: the stack holds one initialized
        generation whose record, journal, genesis input, node source and tools are
        the ones it was created with, whose bind sources exist, and whose database
        versions and blob store are the journal's. ``lab up`` never initializes."""
        self.validated_paths()
        state = self.state()
        if state == 'uninitialized':
            raise StackError(f'no chain generation at {self.root}: `lab up` only resumes. A first install creates '
                             'one with `lab init-chain` (fresh generation in an empty stack root)')
        if state != 'initialized':
            raise StackError(f'{self.root} holds a partial chain (no generation record, journal or L1 state); '
                             'inspect it: it is neither resumed nor reinitialized')
        launcher = self.launcher()
        generation, j = self.generation(), self.journal()
        layout = launcher.layout_of(generation)
        problems = []
        if generation.get('schema') != launcher.LAYOUTS[layout]['schema']:
            problems.append(f'generation schema {generation.get("schema")!r}')
        if generation.get('generation_id') != j.get('generation') or j.get('schema') != JOURNAL_SCHEMA:
            problems.append('journal generation or schema differs from the generation record')
        if generation.get('state_root') != str(self.root):
            problems.append(f'the generation was created at {generation.get("state_root")}, not {self.root} '
                            '(rebinding host paths needs a separately reviewed rebind)')
        pins = generation.get('pins') or {}
        genesis = Path(self.genesis_file)
        if not genesis.is_file() or genesis.is_symlink():
            problems.append(f'genesis input {genesis} missing')
        else:
            sha = _sha256(genesis)
            if sha != j.get('genesisSha') or sha != pins.get('genesis_sha256'):
                problems.append('genesis input differs from the generation')
        for path, container in launcher.source_files(layout):
            if not path.is_file() or path.is_symlink():
                problems.append(f'bind source {path} ({container}) missing')
        if not problems and launcher.source_sha(layout) != j.get('sourceSha'):
            problems.append(f'node source differs from the journal sourceSha ({layout} layout)')
        for name, want in (pins.get('components') or {}).items():
            if not (launcher.HERE / name).is_file() or _sha256(launcher.HERE / name) != want:
                problems.append(f'node component {name} differs from the generation pins')
        if pins.get('image_id') != launcher.IMAGE_ID:
            problems.append('generation image differs from the launcher pin')
        if pins.get('anvil_sha256') and (not Path(self.anvil).is_file() or _sha256(Path(self.anvil)) != pins['anvil_sha256']):
            problems.append(f'Anvil {self.anvil} differs from the generation pin')
        r = self.shell.run(['docker', 'image', 'inspect', '--format', '{{.Id}}', launcher.stack.AZTEC_IMAGE], timeout=30)
        if not r.ok or r.stdout.strip() != launcher.IMAGE_ID:
            problems.append('the pinned node image is not present with its pinned ID')
        node = self.root / 'aztec/node'
        try:
            versions = self._db_versions(node)
        except StackError as e:
            problems.append(str(e))
        else:
            if j.get('state') == 'clean' and versions != j.get('dbVersions'):
                problems.append('node database versions differ from the journal')
        blobs = self.root / 'aztec/guarded-generation/blobs'
        try:
            info = blobs.lstat()
            marker = (blobs / 'generation').read_text()
            if blobs.is_symlink() or not blobs.is_dir() or info.st_mode & 0o077 or marker != f'{j.get("generation")}\n':
                problems.append('blob store is not this generation\'s owner-only store')
        except OSError:
            problems.append('blob store missing')
        if problems:
            raise StackError('refusing to resume the chain: ' + '; '.join(problems))
        return {'resume': f'generation {str(j.get("generation"))[:8]} ({layout} layout) verified'}

    @staticmethod
    def _db_versions(node: Path) -> dict:
        out = {}
        for p in sorted(node.rglob('*')):
            if p.is_symlink():
                raise StackError(f'symlink in the node database: {p}')
            if p.is_file() and p.name == 'db_version':
                out[str(p.relative_to(node))] = p.read_text()
        return dict(sorted(out.items()))

    # ------------------------------------------------------------- Anvil
    def start_anvil(self) -> dict:
        if self.anvil_up():
            return {'anvil': 'already up'}
        self.validated_paths()
        state = self.root / 'anvil/state.json'
        if not state.is_file():
            raise StackError(f'no Anvil state at {state}; refusing to start an empty L1')
        port = self.l1.rsplit(':', 1)[1]
        log = open(self.anvil_log_path(), 'ab')
        p = subprocess.Popen([self.anvil, '--host', self.host, '--port', port, '--state', str(state),
                              '--state-interval', '1', '--timestamp', str(self.genesis_ts)],
                             stdout=log, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, start_new_session=True)
        fd = os.open(self.anvil_pid_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, 'w') as f:
            f.write(f'{p.pid}\n')
        for _ in range(60):
            if self.anvil_up():
                return {'anvil': f'started pid {p.pid}'}
            if p.poll() is not None:
                raise StackError(f'Anvil exited with {p.returncode}; see {log.name}')
            time.sleep(1)
        raise StackError('Anvil did not answer within 60 s')

    def verify_l1(self) -> dict:
        j = self.journal()
        chain = {'chainId': _rpc(self.l1, 'eth_chainId'),
                 'genesisHash': _rpc(self.l1, 'eth_getBlockByNumber', ['0x0', False])['hash']}
        if chain != j['chain']:
            raise StackError(f'L1 identity {chain} differs from the journal {j["chain"]}')
        cp = j['l1Checkpoint']
        if (_rpc(self.l1, 'eth_getBlockByNumber', [cp['number'], False]) or {}).get('hash') != cp['hash']:
            raise StackError(f'L1 checkpoint {cp["number"]} is missing or has a different hash')
        import hashlib
        for name, address in (j.get('addresses') or {}).items():
            code = _rpc(self.l1, 'eth_getCode', [address, 'latest'])
            if not isinstance(code, str) or code in ('0x', '') or \
                    hashlib.sha256(bytes.fromhex(code[2:])).hexdigest() != (j.get('codeHashes') or {}).get(name):
                raise StackError(f'L1 contract {name} at {address} has no code or different code than the journal')
        pool = _rpc(self.l1, 'txpool_status')
        return {'l1_identity': 'matches journal', 'l1_head': self.l1_head()['number'],
                'l1_code': f'{len(j.get("addresses") or {})} contract(s) match', 'txpool': pool}

    def clock_fix(self) -> dict:
        head = self.l1_head()
        lag = int(time.time()) - head['timestamp']
        if lag <= MAX_L1_LAG_SECONDS:
            return {'clock': f'L1 time {lag}s behind, no block needed'}
        _rpc(self.l1, 'evm_setNextBlockTimestamp', [int(time.time())])
        _rpc(self.l1, 'evm_mine')
        new = self.l1_head()
        if new['number'] != head['number'] + 1:
            raise StackError('clock fix did not mine exactly one L1 block')
        return {'clock': f'L1 was {lag}s behind; empty L1 block {new["number"]} at the current time'}

    # ------------------------------------------------------------ recovery
    def recovery_inventory(self) -> list[Path]:
        """What a recovery copy holds: the stack root (the generation) and the
        chain-owned host records next to it (``CHAIN_RECORDS``). Nothing else in
        the chain home, and never a sibling of the home."""
        items = [self.root]
        for pattern in CHAIN_RECORDS:
            items += sorted(self.home.glob(pattern))
        return items

    def backup_destination(self, stamp: str) -> Path:
        """A new directory outside the workstation root: ``<chain.backup_root>/chain-<stamp>``
        (role layout: the sibling backup root), or legacy ``<chain home>.backup-<stamp>``."""
        configured = self.site.get('chain.backup_root')
        if configured:
            return Path(configured) / f'chain-{stamp}'
        return Path(f'{self.home}.backup-{stamp}')

    def _check_backup_destination(self, backup_dir: Path) -> Path:
        backup_dir = Path(backup_dir)
        parent = backup_dir.parent
        if not backup_dir.is_absolute() or not _no_symlink_components(backup_dir) or backup_dir.resolve() != backup_dir:
            raise StackError(f'backup destination {backup_dir} must be an absolute path without symlinks')
        if os.path.lexists(backup_dir):
            raise StackError(f'{backup_dir} exists')
        dest = backup_dir
        home = self.home.resolve()
        if _overlaps(dest, home) or _overlaps(dest, self.root.resolve()):
            raise StackError(f'backup destination {dest} overlaps the chain at {home}')
        ws = self.site.get('workstation.root')
        if ws and _overlaps(dest, Path(ws).expanduser().resolve(strict=False)):
            raise StackError(f'backup destination {dest} must be outside the workstation root {ws}')
        no_contain, _ = self._protected()
        for key, other in no_contain:
            if _overlaps(dest, other) and key != 'results_root':
                raise StackError(f'backup destination {dest} overlaps {key} {other}')
        uid = os.getuid()
        if _owned_directory(parent, uid, allow_missing=True) is None:
            _owned_directory(parent.parent, uid)
            parent.mkdir(mode=0o700)    # e.g. <backup root>/chain on the first recovery
        _owned_directory(parent, uid)
        return dest

    def _validate_recovery_inventory(self, inventory):
        uid = os.getuid()
        home_stat = _owned_directory(self.home, uid)
        root_stat = _owned_directory(self.root, uid)
        pending = [(self.root, root_stat.st_dev, True)]
        pending.extend((item, home_stat.st_dev, False) for item in inventory[1:])
        while pending:
            path, device, allow_directory = pending.pop()
            info = os.lstat(path)
            if stat.S_ISLNK(info.st_mode):
                raise StackError(f'symlink in the chain generation: {path}; not recoverable this way')
            if info.st_uid != uid:
                raise StackError(f'chain recovery source {path} is not owned by UID {uid}')
            if info.st_dev != device:
                raise StackError(f'chain recovery source {path} is on a different device')
            if stat.S_ISDIR(info.st_mode) and allow_directory:
                pending.extend((child, device, True) for child in path.iterdir())
            elif not stat.S_ISREG(info.st_mode):
                raise StackError(f'chain recovery source {path} is not a regular file or generation directory')
            elif info.st_nlink != 1:
                raise StackError(f'hard-linked file in the chain generation: {path}')

    def _check_recovery_mounts(self, inventory, dest: Path) -> None:
        """Refuse when a mount boundary lies in the copy's source or destination.

        A same-filesystem bind mount keeps ``st_dev``, so the device check alone
        cannot see it. Any mount point inside the stack root (or the root itself
        as its own mount target), at an inventoried record, or at or inside the
        destination is refused. Unreadable mountinfo fails closed."""
        try:
            points = mount_points(MOUNTINFO.read_text())
        except OSError as e:
            raise StackError(f'cannot read {MOUNTINFO} to check mount boundaries: {e}') from None
        root = self.root.resolve()
        records = {Path(item).resolve() for item in inventory[1:]}
        dest = Path(dest)
        for point in points:
            if point == root:
                raise StackError(f'chain stack root {root} is itself a mount target; not recoverable this way')
            if point.is_relative_to(root):
                raise StackError(f'mount point {point} inside the chain generation; not recoverable this way')
            if point in records:
                raise StackError(f'chain record {point} is a mount target; not recoverable this way')
            if point.is_relative_to(dest):
                raise StackError(f'mount point {point} at or inside the backup destination {dest}')

    def recover_unclean(self, backup_dir: Path) -> dict:
        """After a crash: back up, check database identity, record a clean stop.

        The backup holds only ``recovery_inventory()``: the generation under
        ``<backup>/<stack root name>`` and the chain's host records beside it, in a
        new directory outside the chain home and the workstation root."""
        self.validated_paths()
        inventory = self.recovery_inventory()
        self._validate_recovery_inventory(inventory)
        j = self.journal()
        if j['state'] == 'clean' and not j['_lock']:
            return {'recovery': 'not needed'}
        if self.node_up() or self.container_state() == 'running':
            raise StackError('a node is running; stop it before recovering the journal')
        dest = self._check_backup_destination(Path(backup_dir))
        self._check_recovery_mounts(inventory, dest)
        dest.mkdir(mode=0o700)
        captured = []
        shutil.copytree(self.root, dest / self.root.name, symlinks=True)
        captured.append(self.root.name)
        for item in inventory[1:]:
            shutil.copy2(item, dest / item.name, follow_symlinks=False)
            captured.append(item.name)
        manifest = {'schema': 'lease_acceptance_chain_backup/v1', 'stack_root': str(self.root),
                    'chain_home': str(self.home), 'captured': captured,
                    'files': sorted(str(p.relative_to(dest)) for p in dest.rglob('*') if p.is_file())}
        fd = os.open(dest / 'inventory.json', os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, 'w') as f:
            json.dump(manifest, f, indent=2, sort_keys=True)
        node = self.root / 'aztec/node'
        versions = dict(sorted((str(p.relative_to(node)), p.read_text()) for p in node.rglob('db_version')))
        if versions != j['dbVersions']:
            raise StackError('node database versions differ from the journal; not recoverable this way')
        rec = json.loads(self.journal_path.read_text())
        prior = rec['state']
        rec['state'] = 'clean'
        rec.setdefault('recoveries', []).append({'at': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
                                                 'from_state': prior, 'lock_removed': j['_lock'],
                                                 'backup': str(dest)})
        tmp = self.journal_path.with_suffix('.tmp')
        tmp.write_text(json.dumps(rec))
        os.chmod(tmp, 0o600)
        os.replace(tmp, self.journal_path)
        (self.journal_path.parent / 'owner.lock').unlink(missing_ok=True)
        return {'recovery': f'journal {prior} -> clean, backup {dest}'}

    # -------------------------------------------------------------- node
    def node_argv(self) -> list[str]:
        launcher = self.launcher()
        argv = launcher.docker_start('/usr/bin/docker', launcher.stack._paths(self.root.resolve()), {'path': self.genesis_file})
        if 'LOCAL_V6_PERSIST_MODE=resume' not in argv:
            raise StackError('the launcher would start a fresh generation; refusing')
        i = argv.index('LOCAL_V6_PERSIST_MODE=resume')
        return argv[:i] + ['LOCAL_V6_LAB_MINE_EMPTY_BLOCK=1', '-e'] + argv[i:]

    def start_node(self, timeout: float = 300) -> dict:
        if self.node_up():
            return {'node': 'already up'}
        j = self.journal()
        if j['state'] != 'clean' or j['_lock']:
            raise StackError(f'the journal is {j["state"]!r}{" with a lock" if j["_lock"] else ""}: the last stop was '
                             'unclean; run `lab up --recover-unclean` (backs up first)')
        if self.container_state() is not None:
            r = self.shell.run(['docker', 'rm', self.container], timeout=30)
            if not r.ok:
                raise StackError(f'cannot remove the stopped node container: {r.stderr.strip()}')
        fix = self.clock_fix()
        started = time.time()
        r = self.shell.run(self.node_argv(), timeout=60)
        if not r.ok:
            raise StackError(f'node start failed: {r.stderr.strip()[-300:]}')
        while time.time() - started < timeout:
            logs = self.shell.run(['docker', 'logs', self.container], timeout=30)
            text = logs.stdout + logs.stderr
            if READY in text and self.node_up():
                return {'node': 'started', **fix}
            if self.container_state() != 'running':
                raise StackError('the node exited during startup (the journal is now dirty again): '
                                 + text.strip()[-400:])
            time.sleep(3)
        raise StackError(f'node not ready after {timeout}s')

    def verify_l2(self) -> dict:
        j, head = self.journal(), self.l2_head()
        cp = j['l2Checkpoint']
        if head['number'] < cp['number']:
            raise StackError(f'L2 head {head["number"]} is below the journal checkpoint {cp["number"]}')
        if cp.get('number') and cp.get('hash'):
            block = _rpc(self.l2, 'node_getBlock', [cp['number']])
            if str(cp['hash']).lower().removeprefix('0x') not in json.dumps(block).lower():
                raise StackError(f'L2 block {cp["number"]} does not have the journal checkpoint hash')
        anchor = self.site.get('chain.anchor_block')
        if anchor and anchor['hash'].removeprefix('0x') not in json.dumps(_rpc(self.l2, 'node_getBlock', [anchor['number']])):
            raise StackError(f'block {anchor["number"]} does not have the pinned anchor hash')
        return {'l2_head': head['number'], 'l2_age_seconds': head['age_seconds'], 'anchor': 'matches',
                'l2_checkpoint': 'matches'}

    def refresh_l2(self) -> dict:
        head = self.l2_head()
        if head['age_seconds'] is not None and head['age_seconds'] < L2_REFRESH_AFTER_SECONDS:
            return {'l2_refresh': f'newest L2 block {head["age_seconds"] // 3600} h old, none needed'}
        _rpc(self.l2, 'labMaintenance_mineBlock', timeout=300)
        new = self.l2_head()
        return {'l2_refresh': f'newest block was {head["age_seconds"] // 3600} h old; empty L2 block {new["number"]}'}

    def stop_node(self) -> dict:
        if self.container_state() == 'running':
            r = self.shell.run(['docker', 'stop', '-t', '60', self.container], timeout=90)
            if not r.ok:
                raise StackError(f'docker stop failed: {r.stderr.strip()}')
        j = self.journal()
        if j['state'] != 'clean' or j['_lock']:
            raise StackError('the node did not record a clean stop; Anvil is left running')
        if self.container_state() is not None:
            self.shell.run(['docker', 'rm', self.container], timeout=30)
        return {'node': f'stopped cleanly at L2 {j["l2Checkpoint"]["number"]}'}

    # ------------------------------------------------------------ Anvil stop
    def _stop_pid(self, path: Path, name: str, marker: str, wait: float = 30) -> str:
        if not path.exists():
            return 'no recorded pid'
        pid = int(path.read_text())
        try:
            cmd = Path(f'/proc/{pid}/cmdline').read_bytes().replace(b'\0', b' ').decode()
        except OSError:
            path.unlink()
            return 'already exited'
        if marker not in cmd or str(self.root / 'anvil/state.json') not in cmd:
            return f'pid {pid} is not this chain\'s {name}; left alone'
        os.kill(pid, signal.SIGTERM)
        deadline = time.monotonic() + wait
        while time.monotonic() < deadline:
            if not self._alive(pid):
                path.unlink(missing_ok=True)
                return f'stopped pid {pid} (exit confirmed)'
            time.sleep(0.5)
        raise StackError(f'{name} pid {pid} did not exit within {wait:.0f} s; its pid record is kept')

    @staticmethod
    def _alive(pid: int) -> bool:
        try:
            state = next((l.split()[1] for l in Path(f'/proc/{pid}/status').read_text().splitlines()
                          if l.startswith('State:')), None)
        except OSError:
            return False
        return state not in (None, 'Z')

    def stop_anvil(self) -> dict:
        j = self.journal()
        if j['state'] != 'clean' or j['_lock'] or self.container_state() == 'running':
            raise StackError('refusing to stop Anvil before the node has recorded a clean stop')
        result = self._stop_pid(self.anvil_pid_path, 'anvil', 'anvil')
        if self.anvil_up():
            raise StackError(f'Anvil still answers at {self.l1} after the stop ({result})')
        return {'anvil': result}

    # --------------------------------------------------------- first install
    def initialize(self, *, runner=subprocess.run) -> dict:
        """First install only: a fresh generation in an empty stack root, through the
        guarded launcher (``start`` in fresh mode, then its clean ``stop``). Refuses an
        existing, partial or non-empty root and a running L1 or node: never a resume."""
        self.validated_paths()
        if self.state() != 'uninitialized':
            raise StackError(f'{self.root} is not empty: initialization needs an empty stack root, '
                             'and an existing generation is only ever resumed (`lab up`)')
        if self.anvil_up() or self.node_up() or self.container_state() is not None:
            raise StackError('an L1, node or node container is already present; refusing to initialize')
        self.home.mkdir(mode=0o700, parents=False, exist_ok=True)
        if self.home.stat().st_uid != os.getuid() or self.home.stat().st_mode & 0o077:
            raise StackError(f'the chain home {self.home} must be owner-only')
        port, node_port = self.l1.rsplit(':', 1)[1], self.l2.rsplit(':', 1)[1].rstrip('/')
        env = {**os.environ, 'LOCAL_V6_PERSISTENT_STACK_HOST': self.host,
               'LOCAL_V6_PERSISTENT_STACK_STATE_ROOT': str(self.root),
               'LOCAL_V6_PERSISTENT_STACK_EXTERNAL_ROOT': '1', 'LOCAL_V6_PERSISTENT_STACK_ANVIL': self.anvil,
               'LOCAL_V6_PERSISTENT_ANVIL_PORT': port, 'LOCAL_V6_PERSISTENT_AZTEC_PORT': node_port,
               'LOCAL_V6_PERSISTENT_CONTAINER': self.container, 'LOCAL_V6_GENESIS_ADDRESSES_FILE': self.genesis_file}
        launcher = self.repo / 'lab/infra/server_stack/local_v6_persistent_stack.py'
        # Isolated mode omits the script directory, so allow the launcher's sibling imports explicitly.
        bootstrap = ('import runpy, sys; sys.path.insert(0, sys.argv[1]); sys.argv = sys.argv[2:]; '
                     'runpy.run_path(sys.argv[0], run_name="__main__")')
        out = {}
        for action in ('start', 'stop'):
            r = runner([sys.executable, '-I', '-B', '-c', bootstrap, str(launcher.parent), str(launcher), action],
                       env=env, capture_output=True, text=True, timeout=1800)
            if r.returncode != 0:
                raise StackError(f'launcher {action} failed: {(r.stderr or r.stdout).strip()[-400:]}')
            out[action] = json.loads(r.stdout) if r.stdout.strip().startswith('{') else r.stdout.strip()
        j = self.journal()
        if j['state'] != 'clean' or j['_lock']:
            raise StackError('the fresh generation did not record a clean stop')
        generation = self.generation()
        return {'initialized': generation['generation_id'], 'layout': generation.get('layout', 'legacy'),
                'next': 'record chain.anvil_genesis_timestamp (L1 block 0 timestamp), chain.rollup_address and '
                        'chain.anchor_block in the site, then `lab up`'}

    # ------------------------------------------------------------ doctor
    def checks(self) -> list[Check]:
        out = []
        try:
            j = self.journal()
            clean = j['state'] == 'clean' and not j['_lock']
            out.append(Check('chain', 'node journal', clean or self.node_up(),
                             f'{j["state"]}{" + lock" if j["_lock"] else ""}'
                             + ('' if clean or self.node_up() else ': unclean stop; `lab up --recover-unclean`')))
        except Exception as e:  # noqa: BLE001
            out.append(Check('chain', 'node journal', False, str(e)))
        if self.node_up():
            try:
                age = self.l2_head()['age_seconds'] or 0
                out.append(Check('chain', 'L2 block age', age < L2_REFRESH_AFTER_SECONDS,
                                 f'newest L2 block {age // 3600} h {age % 3600 // 60} min old (transactions expire 24 h '
                                 'after their anchor; `lab up` mines an empty block)',
                                 warning=age >= L2_REFRESH_AFTER_SECONDS and age < 23 * 3600))
            except Exception as e:  # noqa: BLE001
                out.append(Check('chain', 'L2 block age', False, str(e)))
        return out
