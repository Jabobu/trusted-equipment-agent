"""Provider manager service. Configuration is a JSON object of local paths and public values.

Required keys: release_dir, cell_run_dir, wallet_state_dir, docker_socket,
node_url, store_dir, control_socket, crs_dir, cell_account
({alias, address}), registry_address, cell_commitment, policy_file,
opening_manifest, cell_comms_private_key, cell_comms_pubkey,
coordinator_tls_cert, coordinator_tls_host, coordinator_tls_port, tee_helper,
cell_address and package_lifetime_blocks. Private keys are named by path only.
The service also requires activation_dir, receipt_store_dir, private_state,
registration_bundle and vk_whitelist, all provider-owned absolute paths.
Required API keys: api_bind_address, api_port, api_certificate, api_private_key,
api_endpoint_record. Required keys also include deployment and poll_seconds. Optional keys:
lab_settlement_gate, fee_payment_mode and anchor ({number, hash}).
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import importlib
import importlib.util
from functools import wraps
import json
import logging
import re
import signal
import threading
import uuid
from pathlib import Path
from urllib.parse import urlsplit

from .actors import ActorRunner
from .chain import ChainReader
from .control import CoordinatorControlClient
from .interfaces import PollInterrupted, ProviderContext, check_poll_stop
from .setup_messages import SetupMessageStore
from .manager import run_once
from .policy import Policy
from .store import Store, SqliteStore, sqlite_package_version

log = logging.getLogger(__name__)
_PATHS = {'release_dir', 'cell_run_dir', 'wallet_state_dir', 'docker_socket', 'store_dir',
          'control_socket', 'crs_dir', 'policy_file', 'opening_manifest', 'db_path',
          'cell_comms_private_key', 'coordinator_tls_cert', 'tee_helper'}
_REQUIRED = _PATHS | {'node_url', 'cell_account', 'registry_address',
                     'cell_commitment', 'cell_comms_pubkey', 'coordinator_tls_host',
                     'coordinator_tls_port', 'cell_address', 'package_lifetime_blocks',
                     'deployment', 'poll_seconds'}
_API_PATHS = {'api_certificate', 'api_private_key', 'api_endpoint_record'}
_REQUIRED |= _API_PATHS | {'api_bind_address', 'api_port'}
_OPTIONAL = {'lab_settlement_gate', 'fee_payment_mode', 'anchor'}
_RUNTIME_PATHS = {'activation_dir', 'receipt_store_dir', 'private_state',
                  'registration_bundle', 'vk_whitelist'}
_OPTIONAL |= _RUNTIME_PATHS
_HEX32 = re.compile(r'^(?:0x)?[0-9a-f]{64}$')


def validate_config(config):
    if not isinstance(config, dict) or not _REQUIRED <= config.keys() or config.keys() - (_REQUIRED | _OPTIONAL):
        raise ValueError('provider configuration has missing or unknown fields')
    for name in _PATHS:
        value = config[name]
        if not isinstance(value, str) or not value or not Path(value).is_absolute():
            raise ValueError(f'{name} must be an absolute path')
    for name in (_RUNTIME_PATHS & config.keys()) | _API_PATHS:
        value = config[name]
        if not isinstance(value, str) or not value or not Path(value).is_absolute():
            raise ValueError(f'{name} must be an absolute path')
    for name in ('release_dir', 'cell_run_dir', 'wallet_state_dir', 'crs_dir'):
        if not Path(config[name]).is_dir():
            raise ValueError(f'{name} must name an existing directory')
    for name in ('policy_file', 'opening_manifest', 'cell_comms_private_key', 'coordinator_tls_cert', 'tee_helper'):
        if not Path(config[name]).is_file():
            raise ValueError(f'{name} must name an existing file')
    root = Path(config['cell_run_dir']).resolve()
    db_path = Path(config['db_path'])
    if db_path.parent.is_symlink() or db_path.parent != db_path.parent.resolve():
        raise ValueError('db_path parent must be a canonical absolute path')
    for name in ('release_dir', 'cell_run_dir', 'wallet_state_dir', 'store_dir', 'db_path'):
        path = Path(config[name])
        if str(path.resolve()) != config[name] or path.is_symlink():
            raise ValueError(f'{name} must be a canonical absolute path')
    if not Path(config['wallet_state_dir']).is_relative_to(root):
        raise ValueError('wallet_state_dir must be inside cell_run_dir')
    for name in ('node_url',):
        value = config[name]
        try:
            url = urlsplit(value)
            if url.scheme not in ('http', 'https') or not url.hostname or url.username or url.password:
                raise ValueError
            _ = url.port
        except (TypeError, ValueError):
            raise ValueError(f'{name} must be an HTTP URL without credentials') from None
    account = config['cell_account']
    if (not isinstance(account, dict) or set(account) != {'alias', 'address'} or
            not isinstance(account['alias'], str) or not re.fullmatch(r'[a-z0-9-]+', account['alias']) or
            not isinstance(account['address'], str) or not re.fullmatch(r'0x[0-9a-f]{64}', account['address'])):
        raise ValueError('cell_account must contain an alias and a 32-byte address')
    for name in ('registry_address', 'cell_commitment', 'cell_address'):
        if not isinstance(config[name], str) or not _HEX32.fullmatch(config[name]):
            raise ValueError(f'{name} must be a 32-byte hexadecimal value')
    if account['address'].removeprefix('0x') != config['cell_address'].removeprefix('0x'):
        raise ValueError('cell_account address must match cell_address')
    if not isinstance(config['cell_comms_pubkey'], str) or not re.fullmatch(r'[0-9a-f]{128}', config['cell_comms_pubkey']):
        raise ValueError('cell_comms_pubkey must be a 64-byte public key')
    host = config['coordinator_tls_host']
    if not isinstance(host, str) or not re.fullmatch(r'[A-Za-z0-9_.:-]{1,253}', host):
        raise ValueError('invalid coordinator_tls_host')
    port = config['coordinator_tls_port']
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError('invalid coordinator_tls_port')
    bind = config['api_bind_address']
    if not isinstance(bind, str) or not re.fullmatch(r'[A-Za-z0-9_.:-]{1,253}', bind):
        raise ValueError('invalid api_bind_address')
    if type(config['api_port']) is not int or not 1 <= config['api_port'] <= 65535:
        raise ValueError('invalid api_port')
    for name in ('api_certificate', 'api_private_key', 'api_endpoint_record'):
        if not Path(config[name]).is_file():
            raise ValueError(f'{name} must name an existing file')
    lifetime = config['package_lifetime_blocks']
    if type(lifetime) is not int or lifetime < 1:
        raise ValueError('package_lifetime_blocks must be positive')
    if config['deployment'] not in ('lab', 'production'):
        raise ValueError('deployment must be lab or production')
    interval = config['poll_seconds']
    if type(interval) is not int or interval <= 0:
        raise ValueError('poll_seconds must be a positive integer')
    gate = config.get('lab_settlement_gate', False)
    if type(gate) is not bool:
        raise ValueError('lab_settlement_gate must be a boolean')
    if gate and config['deployment'] != 'lab':
        raise ValueError('lab_settlement_gate requires lab deployment')
    fee = config.get('fee_payment_mode', 'sponsored')
    if not isinstance(fee, str) or not fee:
        raise ValueError('invalid fee_payment_mode')
    anchor = config.get('anchor')
    if anchor is not None and (not isinstance(anchor, dict) or set(anchor) != {'number', 'hash'} or
            type(anchor['number']) is not int or anchor['number'] < 0 or
            not isinstance(anchor['hash'], str) or not re.fullmatch(r'0x[0-9a-f]{64}', anchor['hash'])):
        raise ValueError('invalid anchor')
    return config


def optional_steps():
    steps = []
    for name, function in (('admission', 'admit'), ('opening', 'issue_packages'), ('settlement', 'watch')):
        module_name = f'runtime.cell.provider.{name}'
        if importlib.util.find_spec(module_name) is None:
            log.info('%s is unavailable; running without %s', module_name, function)
            continue
        step = getattr(importlib.import_module(module_name), function, None)
        if step is None:
            log.info('%s.%s is unavailable; running without it', module_name, function)
        elif not callable(step):
            raise TypeError(f'{module_name}.{function} is not callable')
        else:
            steps.append(step)
    return steps


def build_context(config, store):
    from .evidence import LeaseEvidence
    coordinator = CoordinatorControlClient(config['control_socket'])
    policy = Policy.from_file(config['policy_file'])
    messages = SetupMessageStore(store)
    chain = ChainReader(store, None, node_url=config['node_url'], account=config['cell_account'],
                        registry=config['registry_address'], cell_commitment=config['cell_commitment'])
    actors = ActorRunner(store, chain, release_dir=config['release_dir'],
                         cell_run_dir=config['cell_run_dir'], wallet_state_dir=config['wallet_state_dir'],
                         node_url=config['node_url'], crs_dir=config['crs_dir'],
                         docker_socket=config['docker_socket'],
                         fee_payment_mode=config.get('fee_payment_mode', 'sponsored'), anchor=config.get('anchor'),
                         tee_helper=config['tee_helper'])
    chain.actors = actors
    return ProviderContext(store, coordinator, LeaseEvidence(store, chain), messages, actors, policy, config)


def run_loop(ctx, steps, *, once=False):
    """Poll until stopped, publishing diagnostic status after completed polls."""
    stopped = threading.Event()
    previous_handler = signal.signal(signal.SIGTERM, lambda signum, frame: stopped.set())
    previous_stop = getattr(ctx, 'stop_requested', None)
    instance_id = str(uuid.uuid4())
    started_at = datetime.now(timezone.utc).isoformat()
    try:
        ctx.stop_requested = stopped.is_set
        while not stopped.is_set():
            current_block = ctx.chain.current_block()
            check_poll_stop(ctx)
            outcomes = {step.__name__: [] for step in steps}
            if current_block is None:
                log.warning('chain block unavailable; provider steps not run')
            else:
                def capture(step):
                    @wraps(step)
                    def wrapped(ctx, *, current_block):
                        result = step(ctx, current_block=current_block)
                        outcomes[step.__name__] = result
                        return result
                    return wrapped

                for outcome in run_once(ctx, current_block=current_block,
                                        steps=[capture(step) for step in steps]):
                    if outcome.get('step') in outcomes and outcome.get('status') == 'blocked':
                        outcomes[outcome['step']] = [outcome]
                    log.info('provider step: %s', outcome)
            check_poll_stop(ctx)
            from .bootstrap import availability_source
            from .opening import _availability_manifest
            try:
                source = availability_source(ctx.store)
                if source is not None:
                    check_poll_stop(ctx)
                    _availability_manifest(ctx)
            except (OSError, ValueError, KeyError, TypeError):
                source = None
            check_poll_stop(ctx)
            import sqlite3
            meta = ctx.store.conn.execute('SELECT package_version, package_version_reason FROM schema_meta WHERE id=1').fetchone()
            sqlite_status = {'version': sqlite3.sqlite_version, 'package_version': meta[0],
                             'package_version_reason': meta[1],
                             'journal_mode': ctx.store.conn.execute('PRAGMA journal_mode').fetchone()[0]}
            check_poll_stop(ctx)
            ctx.store._replace(ctx.store.root / 'status.json', {
                'instance_id': instance_id, 'started_at': started_at,
                'last_poll_at': datetime.now(timezone.utc).isoformat(),
                'last_poll_block': current_block, 'outcomes': outcomes,
                'availability_source': source, 'sqlite': sqlite_status,
            })
            if once or stopped.wait(ctx.config['poll_seconds']):
                break
    except PollInterrupted:
        pass
    finally:
        ctx.stop_requested = previous_stop
        signal.signal(signal.SIGTERM, previous_handler)


def main(argv=None):
    parser = argparse.ArgumentParser(description='Run the provider lease manager')
    parser.add_argument('--config', required=True)
    parser.add_argument('--once', action='store_true', help='run exactly one poll')
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO)
    config = validate_config(json.loads(Path(args.config).read_text(encoding='utf-8')))
    if _RUNTIME_PATHS - config.keys():
        raise ValueError('provider configuration is missing OPEN or settlement paths')
    from .opening import expire_packages, issue_packages
    from .admission_step import admit_from_inbox
    from .withdrawal import withdraw_packages
    from .open import open_leases
    from .settlement import watch
    from .release_retirement import retire_released
    # Expiry is recorded before anything uses it: issuance frees an allowance only on a
    # recorded expiry (opening._package_expired), and admission refuses only on one.
    steps = [expire_packages, issue_packages, withdraw_packages, admit_from_inbox, open_leases, watch, retire_released]
    with SqliteStore(config['store_dir'], config['db_path']) as store:
        package = sqlite_package_version()
        store.conn.execute('UPDATE schema_meta SET package_version=?, package_version_reason=? WHERE id=1',
                           (package['package_version'], package['package_version_reason']))
        ctx = build_context(config, store)
        from .api_server import start_api
        server = start_api(config)
        try:
            run_loop(ctx, steps, once=args.once)
        finally:
            server.stop()


if __name__ == '__main__':
    main()
