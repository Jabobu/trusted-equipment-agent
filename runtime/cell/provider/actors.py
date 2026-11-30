"""Local, journalled execution and reconciliation of provider actors."""
from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import signal
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Mapping, Sequence

from . import release_identity
from .interfaces import ActorEffect, ActorResult
from .store import StoreError, digest, hex32, write_bytes

_SCRUB = ('LD_PRELOAD', 'LD_LIBRARY_PATH', 'LD_AUDIT', 'NODE_OPTIONS', 'NODE_PATH',
          'AZTEC_FORCE_WASM', 'SSHPASS', 'JETSON_SSH_PASSWORD', 'DOCKER_CONTEXT', 'AZTEC_TSX_ACTION_DIR')
_FORWARD = re.compile(r'^tx-\d+-forward-\d+\.json$')
_HASH = re.compile(r'^0x[0-9a-f]{64}$')

_WHITELIST_REL = Path('aztec/data/vk_whitelist.json')
_OUTPUT_FLAGS = ('--out', '--report-out', '--manifest-out', '--private-state')


def actor_command(*, aztec_dir, wrapper, spec_path, node_url, container, wallet_lock=None):
    """Build the command shared with the acceptance harness."""
    aztec_dir, wrapper, spec_path = map(str, (aztec_dir, wrapper, spec_path))
    if container:
        command = ['bash', f'{aztec_dir}/scripts/run_native_actor.sh', '--node', node_url]
        if wallet_lock is not None:
            command += ['--wallet-lock', str(wallet_lock)]
        return command + ['--', 'node', f'{wrapper}/run_actor.mjs', spec_path, node_url]
    return ['node', '--import', f'{aztec_dir}/scripts/lib/disable_wasm.mjs',
            f'{wrapper}/run_actor.mjs', spec_path, node_url]


# The child records its process identity durably before it can run an actor.
# A missing identity after a manager crash is ambiguous and therefore blocks.
_LAUNCH = '''import json, os, sys
p = sys.argv[1]
s = open('/proc/self/stat').read().rsplit(')', 1)[1].split()[19]
b = open('/proc/sys/kernel/random/boot_id').read().strip()
fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
with os.fdopen(fd, 'w') as f:
 json.dump({'pgid': os.getpgrp(), 'start': s, 'boot': b}, f); f.flush(); os.fsync(f.fileno())
d = os.open(os.path.dirname(p), os.O_RDONLY | os.O_DIRECTORY)
os.fsync(d); os.close(d)
os.execvpe(sys.argv[2], sys.argv[2:], os.environ)
'''


class ActorRunner:
    def __init__(self, store, chain, *, release_dir, cell_run_dir, node_url, crs_dir,
                 docker_socket, fee_payment_mode='sponsored', anchor=None, wallet_state_dir=None, tee_helper=None,
                 require_trusted_release: bool = True):
        self.store, self.chain = store, chain
        self.release = Path(release_dir)
        self.require_trusted_release = require_trusted_release
        if self.require_trusted_release is not False:
            problem = release_identity.trusted_problem(self.release)
            if problem:
                raise ValueError(f'release is not an immutable root-owned publication: {problem}')
        if Path(self.store.root) != Path(self.store.root).resolve():
            raise ValueError('provider store must have a canonical absolute path')
        self.cell_root = Path(cell_run_dir)
        self.wallet_state = (Path(wallet_state_dir) if wallet_state_dir is not None else
                             self.cell_root / 'work/aztec_runtime_state')
        if (self.cell_root != self.cell_root.resolve() or self.wallet_state != self.wallet_state.resolve() or
                not self.wallet_state.is_relative_to(self.cell_root)):
            raise ValueError('wallet state must be inside the mounted cell root')
        self.node_url, self.crs_dir, self.docker_socket = node_url, str(crs_dir), str(docker_socket)
        self.fee_payment_mode = fee_payment_mode
        self.tee_helper = tee_helper
        if anchor is not None and (not isinstance(anchor, Mapping) or set(anchor) != {'number', 'hash'}
                                   or not isinstance(anchor['number'], int) or isinstance(anchor['number'], bool)
                                   or anchor['number'] < 0 or not isinstance(anchor['hash'], str)
                                   or not _HASH.fullmatch(anchor['hash'])):
            raise ValueError('invalid chain anchor')
        self.anchor = dict(anchor) if anchor is not None else None
        self._lock = threading.RLock()

    def _environment(self, lease_id, route='container'):
        env = {k: v for k, v in os.environ.items() if k not in _SCRUB}
        az = self.release / 'aztec'
        state = self.wallet_state
        # The lease is a measurement field of its own; each send gets a fresh
        # invocation ID in the actor, so a repeated action never collides.
        env.update(PATH=f'{self.release}/toolchain/bin:/usr/bin:/bin', RUN_ID=lease_id,
                   TX_MEASUREMENT_LEASE_ID=lease_id,
                   CRS_PATH=self.crs_dir, AZTEC_FEE_PAYMENT_MODE=self.fee_payment_mode,
                   NATIVE_BB=f'{az}/node_modules/@aztec-foundation/bb.js/build/arm64-linux/bb')
        if route == 'container':
            env.update(DOCKER_HOST=f'unix://{self.docker_socket}', NATIVE_ACTOR_NODE=f'{self.release}/toolchain/bin/node',
                       NATIVE_NOIR_EXECUTE=f'{self.release}/toolchain/noir/noir-execute',
                       NATIVE_ACTOR_CRS_DIR=self.crs_dir, AZTEC_TSX_EXTERNAL_ROOT=str(self.cell_root),
                       AZTEC_TSX_WORKDIR=str(state), AZTEC_CIRCUIT_TARGET_DIR=f'{az}/circuit/target', NATIVE_PXE_THREADS='1')
        return env

    @staticmethod
    def _group_exists(pgid):
        try:
            os.killpg(pgid, 0)
            return True
        except ProcessLookupError:
            return False

    def _stop_group(self, work, process=None):
        try:
            try:
                identity = json.loads((work / 'actor.identity').read_text())
                pgid, start = identity['pgid'], identity['start']
                if identity['boot'] != Path('/proc/sys/kernel/random/boot_id').read_text().strip():
                    return []
            except FileNotFoundError:
                if process is None:
                    raise
                pgid, start = process.pid, ''
            if not isinstance(pgid, int) or pgid <= 1 or not isinstance(start, str):
                raise ValueError('bad process identity')
            if not self._group_exists(pgid):
                return []
            if process is None or process.pid != pgid:
                try:
                    stat = Path(f'/proc/{pgid}/stat').read_text().rsplit(')', 1)[1].split()[19]
                except (OSError, IndexError):
                    return ['cannot verify process group identity']
                if stat != start:
                    return ['process group identity changed']
            os.killpg(pgid, signal.SIGTERM)
            for _ in range(20):
                if process is not None:
                    process.poll()
                if not self._group_exists(pgid):
                    return []
                time.sleep(.1)
            os.killpg(pgid, signal.SIGKILL)
            for _ in range(20):
                if process is not None:
                    process.poll()
                if not self._group_exists(pgid):
                    return []
                time.sleep(.1)
            return ['process group still alive']
        except ProcessLookupError:
            return []
        except (OSError, ValueError, KeyError, json.JSONDecodeError, TypeError) as e:
            return [f'cannot confirm process group stopped: {e}']

    def _stop_containers(self, spec_path, env):
        def find():
            ids = subprocess.run(['docker', 'ps', '-q', '--no-trunc'], env=env, capture_output=True, text=True, timeout=30, check=True).stdout.split()
            found = []
            for container_id in ids:
                out = subprocess.run(['docker', 'inspect', '--format', '{{.Id}} {{json .Args}}', container_id],
                                     env=env, capture_output=True, text=True, timeout=30, check=True).stdout
                if str(spec_path) in out:
                    found.append(container_id)
            return found
        try:
            ids = find()
            if ids:
                subprocess.run(['docker', 'kill', *ids], env=env, capture_output=True, text=True, timeout=30, check=False)
            return [f'actor container {item} still running' for item in find()]
        except (OSError, subprocess.SubprocessError) as e:
            return [f'cannot confirm actor containers stopped: {e}']

    def _other_actors_gone(self, env, snapshot=None):
        """Do not start a different step while any prior actor might still act."""
        try:
            if snapshot is None:
                snapshot = self.store.journal_snapshot()
            for directory in (self.store.root / 'leases').iterdir():
                if not directory.is_dir():
                    continue
                for item in snapshot.unresolved_actor_intents(directory.name):
                    evidence = item['evidence']
                    work = Path(evidence['work'])
                    leftover = self._stop_group(work)
                    if evidence['route'] == 'container':
                        leftover += self._stop_containers(work / 'actor-spec.json', env)
                    if leftover:
                        return leftover
            return []
        except (OSError, ValueError, KeyError, TypeError, AttributeError, StoreError) as exc:
            return [f'cannot inspect previous actors: {exc}']

    @staticmethod
    def _effects(effects, before=None):
        outputs = {}
        for effect in effects:
            try:
                path = Path(effect['path'])
                raw = path.read_bytes()
                check = effect['check']
                if check.startswith('json_status:'):
                    if json.loads(raw).get('status') != check.split(':', 1)[1]:
                        return None
                elif check != 'exists':
                    return None
                checksum = hashlib.sha256(raw).hexdigest()
                if before is not None and before.get(str(path)) == checksum:
                    return None
                outputs[str(path)] = checksum
            except (OSError, ValueError, AttributeError, TypeError):
                return None
        return outputs

    def _publish_staged_outputs(self, work, evidence, *, report_only=False):
        """Publish outputs after the actor stops. Each rename can be replayed."""
        for flag, destination in evidence.get('staged_outputs', {}).items():
            if report_only and flag != '--report-out':
                continue
            staged = work / f'staged-{flag[2:]}.json'
            if not os.path.lexists(staged):
                continue
            path = Path(destination)
            if (not staged.is_file() or staged.resolve() != staged or path.resolve() != path or
                    staged.stat().st_nlink != 1):
                raise ValueError('actor output path is not a canonical regular file')
            raw = staged.read_bytes()
            value = json.loads(raw)
            if not isinstance(value, dict):
                raise ValueError('actor output must be a JSON object')
            if report_only and value.get('outcome') != 'MISSED_DISPUTE':
                continue
            before = evidence['outputs_before'][destination]
            after = hashlib.sha256(raw).hexdigest()
            current = hashlib.sha256(path.read_bytes()).hexdigest() if path.exists() else None
            if current != after:
                if current != before:
                    raise ValueError('destination changed during the actor attempt')
                path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                write_bytes(path, raw)
            staged.unlink()
            self.store._sync_dir(work)

    def _reconcile(self, intent, env, *, actor_finished=False, actor_exited=False, record=None, process=None,
                   load_record=False, read_only_probe=False):
        evidence = intent['evidence']
        work = Path(evidence['work'])
        # This ordering is intentional: no inference before process and container are gone.
        leftovers = self._stop_group(work, process)
        if evidence['route'] == 'container':
            leftovers += self._stop_containers(work / 'actor-spec.json', env)
        if leftovers:
            return ActorResult('blocked', reason='; '.join(leftovers))
        if load_record:
            try:
                record = json.loads((work / 'result.json').read_text())
            except FileNotFoundError:
                record = None
            except (OSError, ValueError, UnicodeError) as exc:
                return ActorResult('blocked', reason=f'cannot read actor result: {exc}')
        if record is not None and (not isinstance(record, dict) or
                                   not isinstance(record.get('sent', []), list) or
                                   any(not isinstance(tx, str) or not _HASH.fullmatch(tx)
                                       for tx in record.get('sent', []))):
            return ActorResult('blocked', reason='invalid actor result record')
        try:
            capture = work / 'capture'
            names = sorted(p for p in capture.iterdir() if _FORWARD.fullmatch(p.name))
            hashes = []
            for path in names:
                tx = json.loads(path.read_text())['tx_hash']
                if not isinstance(tx, str) or not _HASH.fullmatch(tx):
                    raise ValueError('invalid forward hash')
                if tx not in hashes:
                    hashes.append(tx)
        except (OSError, ValueError, KeyError, TypeError) as e:
            return ActorResult('blocked', reason=f'cannot read transaction capture: {e}')
        if not hashes:
            if record and (record.get('sent') or (record.get('ok') and evidence['transactions'])):
                return ActorResult('blocked', record=record, reason='actor result contradicts transaction capture')
            if (actor_finished or evidence.get('staged_outputs')) and record and record.get('ok') and not read_only_probe:
                try:
                    self._publish_staged_outputs(work, evidence)
                except (OSError, ValueError, RuntimeError) as exc:
                    return ActorResult('blocked', record=record, reason=f'cannot publish actor output: {exc}')
                outputs = self._effects(evidence['effects'], evidence.get('effects_before'))
                return (ActorResult('done', outputs=outputs, record=record) if outputs is not None else
                        ActorResult('blocked', record=record, reason='required actor effects missing or invalid'))
            # An actor that exited by itself with a failure record and no transactions is
            # retryable on either route. An interrupted host actor stays blocked: its TEE
            # effects are not established.
            if (actor_exited and record is not None and record.get('ok') is False
                    and evidence['transactions'] == 0):
                return ActorResult('failed_nothing_sent', record=record, reason='actor failed before any transaction')
            if evidence['route'] == 'host':
                # Only the opening-purpose attestation is safe to retry. Verify the
                # durable actor specification against the journal before probing the TA.
                try:
                    spec = json.loads((work / 'actor-spec.json').read_text())
                    args = spec['args']
                    actor_input = {'actor': spec['actor'], 'args': args, 'route': 'host',
                                   'transactions': spec['transactions'], 'account': spec['account'],
                                   'effects': evidence['effects'], 'anchor': spec['anchor']}
                    eligible = (intent['step'] == 'actor:opening_package' and
                                spec['actor'] == 'apps/cell/distributed_cell_opening_package.ts' and
                                spec['transactions'] == 0 and spec['account'] is None and
                                digest(actor_input) == intent['input_digest'] and self.tee_helper and
                                args[args.index('--tee-helper') + 1] == str(self.tee_helper))
                except (OSError, ValueError, KeyError, TypeError, IndexError):
                    eligible = False
                if eligible:
                    from .ta_state import ta_state
                    if ta_state(self.tee_helper) == 'idle':
                        return ActorResult('failed_nothing_sent', record=record or {},
                                           reason='interrupted opening attestation; TA idle')
                return ActorResult('blocked', record=record or {}, reason='host attestation effects uncertain')
            if not read_only_probe:
                try:
                    self._publish_staged_outputs(work, evidence, report_only=True)
                except (OSError, ValueError, RuntimeError) as exc:
                    return ActorResult('blocked', record=record or {}, reason=f'cannot publish actor report: {exc}')
            return ActorResult('failed_nothing_sent', record=record or {}, reason='no forward record')
        if read_only_probe:
            return ActorResult('blocked', record=record or {}, reason='probe has transaction capture')
        if record and any(tx not in hashes for tx in record.get('sent', [])):
            return ActorResult('blocked', record=record, reason='actor result contradicts transaction capture')
        try:
            statuses = [self.chain.transaction_status(tx) for tx in hashes]
        except Exception as e:
            return ActorResult('blocked', record=record or {}, reason=f'transaction lookup failed: {e}')
        if all(status == 'not_found' for status in statuses):
            # Not found yet is not proof it can never land; the step stays unresolved and is
            # checked again on later calls. Concluding "never sent" needs an operator (S4).
            return ActorResult('blocked', record=record or {},
                               reason='captured transactions not found on chain yet')
        if any(status != 'mined' for status in statuses):
            return ActorResult('blocked', sent=[tx for tx, status in zip(hashes, statuses)
                                                if status in ('mined', 'reverted')],
                               record=record or {}, reason=f'transactions unresolved: {statuses}')
        if len(hashes) != evidence['transactions']:
            return ActorResult('blocked', sent=hashes, record=record or {}, reason='incomplete transaction sequence')
        try:
            self._publish_staged_outputs(work, evidence)
        except (OSError, ValueError, RuntimeError) as exc:
            return ActorResult('blocked', sent=hashes, record=record or {}, reason=f'cannot publish actor output: {exc}')
        outputs = self._effects(evidence['effects'], evidence.get('effects_before'))
        if outputs is None:
            return ActorResult('blocked', sent=hashes, record=record or {}, reason='required actor effects missing or invalid')
        from .settlement_effect_validation import valid_settlement_effect
        if not valid_settlement_effect(self.store, intent, hashes):
            return ActorResult('blocked', sent=hashes, record=record or {}, reason='invalid existing settlement effect')
        if intent.get('step') == 'actor:settlement_finalize':
            from .finalize_effect_validation import valid_finalize_effect
            if len(evidence['effects']) != 1 or not valid_finalize_effect(evidence['effects'][0]['path'], hashes):
                return ActorResult('blocked', sent=hashes, record=record or {}, reason='invalid existing finalize effect')
        return ActorResult('done', sent=hashes, outputs=outputs, record=record or {})

    def _finish(self, lease_id, intent, result):
        evidence = {'status': result.status, 'sent': list(result.sent), 'outputs': dict(result.outputs),
                    'record': dict(result.record), 'reason': result.reason}
        self.store.append(lease_id, action_id=intent['action_id'], step=intent['step'],
                          kind='blocked' if result.status == 'blocked' else 'result',
                          input_digest=intent['input_digest'], evidence=evidence)
        return result

    def _recover_close(self, lease_id, intent, result):
        """Recover only a missing close effect, using a journalled zero-send actor."""
        if intent['step'] != 'actor:settlement_close_channel' or len(result.sent) != 1:
            return None
        evidence = intent['evidence']
        work = Path(evidence['work'])
        recovery_step = 'close_readback_' + intent['action_id']
        try:
            spec = json.loads((work / 'actor-spec.json').read_text())
            args = list(spec['args'])
            effects = evidence['effects']
            expected_output = self.store.lease_dir(lease_id) / 'settlement' / 'close.json'
            if (work != self.store.lease_dir(lease_id) / 'actors' / intent['action_id'] or
                    evidence['route'] != 'container' or evidence['transactions'] != 1 or
                    spec['actor'] != 'apps/client/distributed_client_close_finalize.ts' or
                    spec['transactions'] != 1 or len(effects) != 1 or
                    effects[0] != {'path': str(expected_output), 'check': 'exists'} or
                    evidence.get('effects_before', {}).get(str(expected_output), 'missing') is not None or
                    digest({'actor': spec['actor'], 'args': args, 'route': evidence['route'],
                            'transactions': spec['transactions'], 'account': spec['account'],
                            'effects': effects, 'anchor': spec['anchor']}) != intent['input_digest'] or
                    args.count('--out') != 1 or args[args.index('--out') + 1] != str(expected_output) or
                    args.count('--close-only') != 1 or '--continue-close-pending' in args or
                    '--readback-close' in args):
                return None
            completed = [r for r in self.store.records(lease_id)
                         if r['step'] == 'actor:' + recovery_step and r['kind'] in ('result', 'resolved')
                         and r['evidence'].get('status') == 'done']
            if expected_output.exists() and not completed:
                # The original actor may have been killed mid-write. An
                # arbitrary existing file is not proof of its close effect.
                existing = json.loads(expected_output.read_text())
                proof_arg = Path(args[args.index('--proof') + 1]) if args.count('--proof') == 1 else Path('')
                proof_name = re.fullmatch(r'cosig-([1-9][0-9]*)\.json', proof_arg.name)
                if proof_name is None or args.count('--manifest') != 1:
                    raise ValueError('existing close effect has invalid input paths')
                manifest = json.loads(Path(args[args.index('--manifest') + 1]).read_text())
                from .paid_close_evidence import validate_original_paid_effect
                validate_original_paid_effect(existing, manifest, proof_arg, proof_name.group(1), result.sent[0], spec['account'])
                return None
            if args.count('--proof') != 1:
                raise ValueError('close proof path missing')
            proof_path = Path(args[args.index('--proof') + 1])
            match = re.fullmatch(r'cosig-([1-9][0-9]*)\.json', proof_path.name)
            if not match or proof_path.parent != expected_output.parent:
                raise ValueError('close proof path is not the settlement proof')
            proof_hash = hashlib.sha256(proof_path.read_bytes()).hexdigest()
            proofs = [r for r in self.store.records(lease_id)
                      if r['step'] == 'actor:settlement_proof_' + match.group(1)
                      and r['sequence'] < intent['sequence']
                      and r['kind'] in ('result', 'resolved') and r['evidence'].get('status') == 'done'
                      and r['evidence'].get('outputs', {}).get(str(proof_path)) == proof_hash]
            if not proofs:
                raise ValueError('co-signed proof is not the recorded settlement proof')
            if args.count('--manifest') != 1 or args.count('--vk-whitelist') != 1 or '--challenge-window' in args:
                raise ValueError('close input paths are ambiguous')
            manifest_path = Path(args[args.index('--manifest') + 1])
            if manifest_path != self.store.lease_dir(lease_id) / 'manifest.open.json':
                raise ValueError('close manifest is not the journalled OPEN effect')
            manifest_raw = manifest_path.read_bytes()
            manifest_hash = hashlib.sha256(manifest_raw).hexdigest()
            manifest = json.loads(manifest_raw)
            channel = hex32(manifest['deployed']['channel_address'])
            if (manifest.get('status') != 'OPEN_ACCEPTED' or
                    hex32(manifest['run']['deal_id_hex']) != hex32(lease_id)):
                raise ValueError('OPEN manifest differs from lease')
            opened = [r for r in self.store.records(lease_id)
                      if r['step'] == 'actor:accept_open' and r['sequence'] < intent['sequence']
                      and r['kind'] in ('result', 'resolved') and r['evidence'].get('status') == 'done'
                      and r['evidence'].get('outputs', {}).get(str(manifest_path)) == manifest_hash]
            if not opened:
                raise ValueError('OPEN manifest is not the recorded actor effect')

            # A clean-slate close always journals its observed immutable window
            # and input hashes before the close intent. Do not infer them later.
            vk = Path(args[args.index('--vk-whitelist') + 1])
            source_manifest = self.release / '.package/source-manifest.json'
            dependency_manifest = self.release / '.package/dependency-manifest.json'
            if (vk != self.release / _WHITELIST_REL or self.release.is_symlink() or vk.is_symlink()
                    or source_manifest.is_symlink() or dependency_manifest.is_symlink()):
                raise ValueError('close whitelist is not in the active release')
            from .paid_close_evidence import recorded_paid_close
            bound = recorded_paid_close(self, lease_id, intent, channel, manifest_hash, proof_hash, vk)
            expected_window = bound['window']
            source_sha = hashlib.sha256(source_manifest.read_bytes()).hexdigest()
            dependency_sha = hashlib.sha256(dependency_manifest.read_bytes()).hexdigest()
            try:
                release_identity.check(self.release, source_sha, dependency_sha,
                                       trusted=self.require_trusted_release)
                release_ok = True
            except ValueError:
                release_ok = False
            if (not release_ok or source_sha != bound['source_manifest_sha256'] or
                    hashlib.sha256(vk.read_bytes()).hexdigest() != bound['whitelist_sha256']):
                raise ValueError('release inputs differ from pre-send binding')
            readback_path = work / 'close-readback.json'
            args[args.index('--out') + 1] = str(readback_path)
            args += ['--readback-close', '--continue-close-pending', '--expected-close-tx-hash', result.sent[0],
                     '--challenge-window', str(expected_window)]
            # If the original effect is present, accept it only when an earlier
            # readback completed and the bytes match. This covers a crash after
            # effect publication but before the original intent was resolved.
            if result.status == 'blocked' and result.reason != 'required actor effects missing or invalid':
                return None
            records = [r for r in self.store.records(lease_id) if r['step'] == 'actor:' + recovery_step]
            pending = {r['action_id'] for r in records if r['kind'] == 'intent'} - {
                r['action_id'] for r in records if r['kind'] in ('result', 'resolved')}
            if records and not completed and not pending:
                # A prior readback stopped without a result. Its partial output
                # cannot prevent a fresh zero-send attempt from proving itself.
                readback_path.unlink(missing_ok=True)
            probe = self.run(lease_id, recovery_step, actor=spec['actor'], args=args, route='container',
                             transactions=0, account=spec['account'], effects=[ActorEffect(str(readback_path))],
                             timeout=2400)
            if probe.status != 'done' or probe.sent:
                return ActorResult('blocked', sent=result.sent, record=result.record,
                                   reason='close readback failed: ' + (probe.reason or probe.status))
            value = json.loads(readback_path.read_text())
            settlement = value['settlement']
            readback = settlement['readback']
            if (value['status'] != 'CLOSE_PENDING' or settlement['close_tx_hash'] != result.sent[0] or
                    readback['close_tx_hash'] != result.sent[0] or readback['status'] != '2' or
                    readback['settled_sequence'] != settlement['settled_sequence'] or
                    readback['settled_sequence'] != match.group(1) or
                    readback['challenge_window'] != settlement['challenge_window_blocks'] or
                    readback['challenge_window'] != str(expected_window)):
                raise ValueError('readback effect inconsistent')
            if expected_output.exists():
                if json.loads(expected_output.read_text()) != value:
                    raise ValueError('existing close effect differs from readback')
            else:
                self.store._replace(expected_output, value)
            outputs = self._effects(effects, evidence.get('effects_before'))
            if outputs is None:
                raise ValueError('published close effect invalid')
            actions = [r for r in self.store.records(lease_id)
                       if r['step'] == 'actor:' + recovery_step and r['kind'] in ('result', 'resolved')
                       and r['evidence'].get('status') == 'done']
            if not actions:
                raise ValueError('readback journal result missing')
            proof = {'actor_action_id': actions[-1]['action_id'],
                     'effect_sha256': probe.outputs[str(readback_path)], 'tx_hash': result.sent[0],
                     'pre_send_action_id': 'close-inputs-' + intent['action_id'],
                     'challenge_window': expected_window,
                     'source_manifest_sha256': bound['source_manifest_sha256'],
                     'whitelist_sha256': bound['whitelist_sha256']}
            record = dict(result.record)
            record['readback'] = proof
            return ActorResult('done', sent=result.sent, outputs=outputs, record=record,
                               reason='close effect recovered by chain readback')
        except (OSError, ValueError, KeyError, TypeError, IndexError) as exc:
            return ActorResult('blocked', sent=result.sent, record=result.record,
                               reason=f'close readback failed: {exc}')

    def _recover_finalize(self, lease_id, intent, result):
        """Read back finalization against its durable pre-send channel state."""
        if intent['step'] != 'actor:settlement_finalize' or len(result.sent) != 1:
            return None
        evidence = intent['evidence']
        work = Path(evidence['work'])
        recovery_step = 'finalize_readback_' + intent['action_id']
        try:
            spec = json.loads((work / 'actor-spec.json').read_text())
            args = list(spec['args'])
            root = self.store.lease_dir(lease_id)
            output = root / 'settlement/finalized.json'
            effects = evidence['effects']
            if (work != root / 'actors' / intent['action_id'] or evidence['route'] != 'container'
                    or evidence['transactions'] != 1 or spec['transactions'] != 1
                    or spec['actor'] != 'apps/client/distributed_client_close_finalize.ts'
                    or effects != [{'path': str(output), 'check': 'exists'}]
                    or evidence.get('effects_before', {}).get(str(output), 'missing') is not None
                    or digest({'actor': spec['actor'], 'args': args, 'route': evidence['route'],
                               'transactions': spec['transactions'], 'account': spec['account'],
                               'effects': effects, 'anchor': spec['anchor']}) != intent['input_digest']
                    or args.count('--out') != 1 or args[args.index('--out') + 1] != str(output)
                    or args.count('--manifest') != 1 or args.count('--finalize-only') != 1
                    or '--readback-finalize' in args):
                return None
            records = self.store.records(lease_id)
            completed = [r for r in records if r['step'] == 'actor:' + recovery_step
                         and r['kind'] in ('result', 'resolved') and r['evidence'].get('status') == 'done']
            if output.exists() and not completed:
                return None
            manifest_path = Path(args[args.index('--manifest') + 1])
            if manifest_path != root / 'manifest.open.json':
                raise ValueError('finalize manifest is not the recorded OPEN effect')
            manifest_raw = manifest_path.read_bytes()
            manifest_hash = hashlib.sha256(manifest_raw).hexdigest()
            manifest = json.loads(manifest_raw)
            channel = hex32(manifest['deployed']['channel_address'])
            if (manifest.get('status') != 'OPEN_ACCEPTED'
                    or hex32(manifest['run']['deal_id_hex']) != hex32(lease_id)):
                raise ValueError('finalize OPEN manifest differs from lease')
            if not any(r['step'] == 'actor:accept_open' and r['sequence'] < intent['sequence']
                       and r['kind'] in ('result', 'resolved') and r['evidence'].get('status') == 'done'
                       and r['evidence'].get('outputs', {}).get(str(manifest_path)) == manifest_hash for r in records):
                raise ValueError('finalize OPEN manifest is not the recorded actor effect')
            from .finalize_evidence import recorded_finalize
            bound = recorded_finalize(self, lease_id, intent, channel, manifest_hash)
            final_hash, anchor = bound['final_hash'], bound['anchor']
            sequence, window = str(bound['sequence']), str(bound['window'])
            binding = {'pre_send_action_id': 'finalize-inputs-' + intent['action_id'],
                       'source_manifest_sha256': bound['source_manifest_sha256']}
            readback_path = work / 'finalize-readback.json'
            args[args.index('--out') + 1] = str(readback_path)
            args += ['--readback-finalize', '--expected-finalize-tx-hash', result.sent[0],
                     '--expected-finalize-sequence', sequence, '--expected-finalize-hash', final_hash,
                     '--expected-finalize-anchor', anchor, '--expected-finalize-window', window]
            prior = [r for r in records if r['step'] == 'actor:' + recovery_step]
            pending = {r['action_id'] for r in prior if r['kind'] == 'intent'} - {
                r['action_id'] for r in prior if r['kind'] in ('result', 'resolved')}
            if prior and not completed and not pending:
                readback_path.unlink(missing_ok=True)
            probe = self.run(lease_id, recovery_step, actor=spec['actor'], args=args, route='container',
                             transactions=0, account=spec['account'], effects=[ActorEffect(str(readback_path))],
                             timeout=2400)
            if probe.status != 'done' or probe.sent:
                return ActorResult('blocked', sent=result.sent, record=result.record,
                                   reason='finalize readback failed: ' + (probe.reason or probe.status))
            value = json.loads(readback_path.read_text())
            final = value['settlement']
            observed = final['readback']
            if (value['status'] != 'FINALIZED' or final['finalize_tx_hash'] != result.sent[0]
                    or final['settled_sequence'] != sequence or observed != {
                        'status': '4', 'settled_sequence': sequence, 'challenge_window': window,
                        'final_receipt_hash': final_hash, 'latest_receipt_hash': anchor,
                        'finalize_tx_hash': result.sent[0]}):
                raise ValueError('finalize readback effect inconsistent')
            if output.exists():
                if json.loads(output.read_text()) != value:
                    raise ValueError('existing finalize effect differs from readback')
            else:
                self.store._replace(output, value)
            outputs = self._effects(effects, evidence.get('effects_before'))
            actions = [r for r in self.store.records(lease_id) if r['step'] == 'actor:' + recovery_step
                       and r['kind'] in ('result', 'resolved') and r['evidence'].get('status') == 'done']
            if outputs is None or not actions:
                raise ValueError('finalize readback effect or journal result missing')
            proof = {'actor_action_id': actions[-1]['action_id'], 'effect_sha256': probe.outputs[str(readback_path)],
                     'tx_hash': result.sent[0], **binding}
            record = dict(result.record); record['readback'] = proof
            return ActorResult('done', sent=result.sent, outputs=outputs, record=record,
                               reason='finalize effect recovered by chain readback')
        except (OSError, ValueError, KeyError, TypeError, IndexError) as exc:
            return ActorResult('blocked', sent=result.sent, record=result.record,
                               reason=f'finalize readback failed: {exc}')

    def prune_probe_generations(self, current):
        """Reconcile interrupted read-only probes before removing whole journals."""
        from .chain import is_probe_lease
        if not is_probe_lease(current):
            raise ValueError('invalid current probe lease')
        with self._lock:
            directories = sorted((self.store.root / 'leases').iterdir())
            for directory in directories:
                lease = directory.name
                if not directory.is_dir() or not is_probe_lease(lease) or lease >= current:
                    continue
                snapshot = self.store.journal_snapshot()
                records = self.store.records(lease)
                intents = [r for r in records if r['kind'] == 'intent']
                action_ids = {r['action_id'] for r in intents}
                if (len(action_ids) != len(intents) or
                        any(r['action_id'] not in action_ids or not r['step'].startswith('actor:chain-')
                            for r in records)):
                    continue
                valid = True
                for intent in intents:
                    evidence = intent.get('evidence', {})
                    work = Path(evidence.get('work', ''))
                    try:
                        spec = json.loads((work / 'actor-spec.json').read_text())
                        read_only = (work.parent == directory / 'actors'
                                     and evidence.get('actor_runner') is True
                                     and evidence.get('route') == 'container'
                                     and evidence.get('transactions') == 0
                                     and spec.get('transactions') == 0
                                     and spec.get('actor') in ('lease_acceptance:chain_read.mjs',
                                                               'lease_acceptance:cell_availability.mjs'))
                    except (OSError, ValueError, TypeError, AttributeError):
                        read_only = False
                    if not read_only:
                        valid = False
                        break
                if not valid:
                    continue
                for intent in snapshot.unresolved_actor_intents(lease):
                    result = self._reconcile(intent, self._environment(lease, 'container'), load_record=True,
                                             read_only_probe=True)
                    if result.status == 'failed_nothing_sent' and not result.sent:
                        self._finish(lease, intent, result)
                if self.store.delete_complete_probe(lease):
                    shutil.rmtree(directory)
                    self.store._sync_dir(directory.parent)

    def run(self, lease_id: str, step: str, *, actor: str, args: Sequence[str], route: str,
            transactions: int, account: Mapping[str, str] | None, effects: Sequence[ActorEffect] = (),
            timeout: float = 3600) -> ActorResult:
        if route not in ('container', 'host') or (route == 'host' and account is not None):
            raise ValueError('invalid actor route or host wallet account')
        if not isinstance(transactions, int) or isinstance(transactions, bool) or not 0 <= transactions <= 16 or timeout <= 0:
            raise ValueError('invalid actor transaction count or timeout')
        if route == 'host' and (actor != 'apps/cell/distributed_cell_opening_package.ts' or transactions != 0):
            raise ValueError('host route is reserved for the no-transaction opening attestation')
        if not isinstance(step, str) or not step:
            raise ValueError('invalid actor step')
        if route == 'container' and any(isinstance(a, str) and a.startswith(('http://', 'https://')) for a in args):
            # The container has no network; only placeholders such as '{node}' reach its proxy.
            raise ValueError('container actor arguments must not contain network URLs; use {node}')
        fx = [{'path': e.path, 'check': e.check} for e in effects]
        input_digest = digest({'actor': actor, 'args': list(args), 'route': route,
                               'transactions': transactions, 'account': account, 'effects': fx, 'anchor': self.anchor})
        journal_step = 'actor:' + step
        with self._lock:
            # One validated pass over the current journal serves both checks below.
            snapshot = self.store.journal_snapshot()
            records = snapshot.records_for_step(lease_id, journal_step)
            intents = [r for r in records if r['kind'] == 'intent']
            completed = {r['action_id']: r for r in records if r['kind'] in ('result', 'resolved')}
            env = self._environment(lease_id, route)
            for intent in intents:
                if intent['input_digest'] != input_digest:
                    return ActorResult('blocked', reason='actor step inputs changed')
                previous = completed.get(intent['action_id'])
                if previous:
                    e = previous['evidence']
                    if e.get('status') == 'done':
                        try:
                            if any(hashlib.sha256(Path(path).read_bytes()).hexdigest() != value
                                   for path, value in e.get('outputs', {}).items()):
                                return ActorResult('blocked', reason='recorded actor effects changed')
                        except OSError:
                            return ActorResult('blocked', reason='recorded actor effects missing')
                        return ActorResult('done', e.get('sent', ()), e.get('outputs', {}), e.get('record', {}), e.get('reason'))
                    continue
                result = self._reconcile(intent, env, load_record=True)
                if (result.status == 'done' or result.reason == 'required actor effects missing or invalid'):
                    if intent['step'] == 'actor:settlement_close_channel':
                        recovered = self._recover_close(lease_id, intent, result)
                    elif intent['step'] == 'actor:settlement_zero_close':
                        from .zero_close_readback import recover_zero_close
                        recovered = recover_zero_close(self, lease_id, intent, result)
                    elif intent['step'].startswith('actor:settlement_dispute_'):
                        from .dispute_readback import recover_dispute
                        recovered = recover_dispute(self, lease_id, intent, result)
                    else:
                        recovered = self._recover_finalize(lease_id, intent, result)
                    if recovered is not None:
                        if recovered.status == 'done':
                            e = {'status': recovered.status, 'sent': list(recovered.sent),
                                 'outputs': dict(recovered.outputs), 'record': dict(recovered.record),
                                 'reason': recovered.reason}
                            self.store.append(lease_id, action_id=intent['action_id'], step=intent['step'],
                                              kind='resolved', input_digest=intent['input_digest'], evidence=e)
                            return recovered
                        result = recovered
                return self._finish(lease_id, intent, result)
            leftover = self._other_actors_gone(self._environment(lease_id, 'container'), snapshot)
            if leftover:
                return ActorResult('blocked', reason='; '.join(leftover))
            action_id = secrets.token_hex(16)
            work = self.store.lease_dir(lease_id) / 'actors' / action_id
            if work != work.resolve():
                raise ValueError('provider action directory must have a canonical absolute path')
            if step == 'settlement_close_channel':
                from .paid_close_evidence import prepare_paid_close
                problem = prepare_paid_close(self, lease_id, action_id, input_digest, list(args))
                if problem is not None:
                    return ActorResult('blocked', reason=problem)
            if step == 'settlement_finalize':
                from .finalize_evidence import prepare_finalize
                problem = prepare_finalize(self, lease_id, action_id, input_digest, list(args))
                if problem is not None:
                    return ActorResult('blocked', reason=problem)
            (work / 'capture').mkdir(mode=0o700, parents=True)
            os.chmod(work, 0o700)
            spec = {'schema': 'lease_acceptance_actor/v1', 'actor': actor, 'args': list(args),
                    'capture_dir': str(work / 'capture'), 'transactions': transactions,
                    'account': dict(account) if account is not None else None, 'anchor': self.anchor,
                    'seed_capture': None, 'valid_seconds': 300, 'result_out': str(work / 'result.json'),
                    'aztec_dir': str(self.release / 'aztec')}
            staged_outputs, outputs_before = {}, {}
            if route == 'container':
                env['AZTEC_TSX_ACTION_DIR'] = str(work)
                effect_paths = {e.path for e in effects}
                for flag in _OUTPUT_FLAGS:
                    if flag not in args:
                        continue
                    index = args.index(flag) + 1
                    if args.count(flag) != 1 or index >= len(args):
                        raise ValueError(f'ambiguous provider actor argument {flag}')
                    output = Path(args[index])
                    if flag == '--private-state' and str(output) not in effect_paths:
                        continue
                    if output != output.resolve():
                        raise ValueError(f'provider actor output must have a canonical absolute path: {output}')
                    staged = work / f'staged-{flag[2:]}.json'
                    try:
                        raw = output.read_bytes()
                    except FileNotFoundError:
                        if flag == '--private-state':
                            raise
                        raw = None
                    if flag == '--private-state':
                        write_bytes(staged, raw)
                    staged_outputs[flag] = str(output)
                    outputs_before[str(output)] = hashlib.sha256(raw).hexdigest() if raw is not None else None
                    spec.setdefault('staged_outputs', {})[flag] = str(staged)
            spec_path = work / 'actor-spec.json'
            fd = os.open(spec_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, 'w') as out:
                json.dump(spec, out); out.flush(); os.fsync(out.fileno())
            effects_before = {}
            for effect in fx:
                if effect['path'] in outputs_before:
                    effects_before[effect['path']] = outputs_before[effect['path']]
                    continue
                try:
                    effects_before[effect['path']] = hashlib.sha256(Path(effect['path']).read_bytes()).hexdigest()
                except FileNotFoundError:
                    effects_before[effect['path']] = None
            staged_evidence = {'staged_outputs': staged_outputs, 'outputs_before': outputs_before} if staged_outputs else {}
            intent = self.store.append(lease_id, action_id=action_id, step=journal_step, kind='intent',
                                       input_digest=input_digest, evidence={'work': str(work), 'route': route,
                                       'transactions': transactions, 'effects': fx, 'effects_before': effects_before,
                                       'actor_runner': True, **staged_evidence})
            if env.get('TX_MEASUREMENT') == '1':
                # A label for joining records to this journalled action; never a uniqueness key.
                env.update(TX_MEASUREMENT_ATTEMPT_ID=f'{lease_id}/{step}/{action_id}',
                           TX_MEASUREMENT_OUT=str(work / 'tx_measurements.d'))
            az = self.release / 'aztec'
            state = self.wallet_state
            command = actor_command(aztec_dir=az, wrapper=az / 'scripts/actor_runtime', spec_path=spec_path,
                                    node_url=self.node_url, container=route == 'container',
                                    wallet_lock=state / '.wallet.lock' if account is not None else None)
            try:
                with (work / 'actor.log').open('ab') as log:
                    process = subprocess.Popen([sys.executable, '-c', _LAUNCH, str(work / 'actor.identity'), *command],
                                               cwd=state, env=env, stdin=subprocess.DEVNULL, stdout=log,
                                               stderr=subprocess.STDOUT, start_new_session=True)
                    try:
                        process.wait(timeout=timeout)
                    except subprocess.TimeoutExpired:
                        # Reconciliation performs the group and container shutdown before reading capture.
                        pass
                exited = process.returncode is not None   # it ended by itself, not by our timeout
                result = self._reconcile(intent, env, actor_finished=process.returncode == 0,
                                         actor_exited=exited, process=process,
                                         load_record=True)
                try:
                    process.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    pass
            except OSError as e:
                result = ActorResult('blocked', reason=f'actor launch or result read failed: {e}')
            return self._finish(lease_id, intent, result)
