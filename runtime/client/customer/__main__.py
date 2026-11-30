"""Inspect and resolve durable customer lease records."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .store import CustomerStore, StoreError


def main(argv=None):
    parser = argparse.ArgumentParser(prog='python -m runtime.client.customer')
    parser.add_argument('--state-dir', required=True)
    sub = parser.add_subparsers(dest='command', required=True)
    sub.add_parser('leases')
    lease = sub.add_parser('lease')
    commands = lease.add_subparsers(dest='lease_command', required=True)
    status = commands.add_parser('status')
    status.add_argument('lease_id')
    resolve = commands.add_parser('resolve')
    resolve.add_argument('lease_id')
    resolve.add_argument('action_id')
    resolve.add_argument('--by', required=True)
    resolve.add_argument('--resolution', choices=('completed', 'not_executed'), required=True)
    resolve.add_argument('--evidence', required=True)
    withdrawal = commands.add_parser('withdraw')
    withdrawal.add_argument('--lease-id', required=True)
    withdrawal.add_argument('--run-id', required=True)
    withdrawal.add_argument('--endpoint', required=True)
    withdrawal.add_argument('--cell-pubkey', required=True)
    withdrawal.add_argument('--comms-private-key', required=True)
    withdrawal.add_argument('--private-state', required=True)
    withdrawal.add_argument('--wait-seconds', type=float, default=600)
    protocol_tool = commands.add_parser('protocol-tool')
    protocol_tool.add_argument('--tool', required=True)
    protocol_tool.add_argument('--args-json', required=True)
    for op in ('post', 'lease', 'request'):
        api = commands.add_parser('api-' + op)
        api.add_argument('--lease-id', required=True)
        api.add_argument('--run-id', required=True)
        api.add_argument('--endpoint', required=True)
        api.add_argument('--cell-pubkey', required=True)
        api.add_argument('--comms-private-key', required=True)
        if op == 'post':
            api.add_argument('--message', required=True)
        if op == 'request':
            api.add_argument('--request-id', required=True)
    for name in ('request', 'authorize', 'fund', 'run', 'close', 'finalize', 'recover'):
        actor = commands.add_parser(name)
        actor.add_argument('--lease-id', required=name != 'request')
        actor.add_argument('--run-id', required=True)
        actor.add_argument('--actor-spec')
        actor.add_argument('--actor-config', '--config', dest='actor_config')
        actor.add_argument('--registration')
        actor.add_argument('--escrow')
        actor.add_argument('--operation', choices=('actor','complete','session'), default='complete')
        actor.add_argument('--session-args')
        actor.add_argument('--work')
        actor.add_argument('--provider-endpoint')
        actor.add_argument('--resume', action='store_true')
    args = parser.parse_args(argv)
    try:
        with CustomerStore(args.state_dir) as store:
            if args.command == 'leases':
                value = store.leases()
            elif args.lease_command == 'withdraw':
                from .https import ProviderClient
                from .setup import withdraw
                from runtime.client.customer.common import _private_key_hex
                client = ProviderClient(json.loads(Path(args.endpoint).read_text()), args.cell_pubkey,
                                        _private_key_hex(args.comms_private_key))
                with store.lease_lock(args.lease_id):
                    if store.lease_status(args.lease_id)['run_id'] != args.run_id:
                        raise StoreError('lease belongs to another run')
                    store.record_endpoint(client.endpoint, args.cell_pubkey, lease_id=args.lease_id)
                    value = withdraw(store, client, args.lease_id, args.private_state,
                                     args.comms_private_key, wait_seconds=args.wait_seconds)
            elif args.lease_command == 'protocol-tool':
                from .protocol_tools import run_protocol_tool
                value = run_protocol_tool(store, args.tool, json.loads(Path(args.args_json).read_text()))
            elif args.lease_command.startswith('api-'):
                from .api_cli import call_api
                value = call_api(store, args.lease_command[4:], args.lease_id, args.run_id,
                                 args.endpoint, args.cell_pubkey, args.comms_private_key,
                                 message_file=getattr(args, 'message', None),
                                 request_id=getattr(args, 'request_id', None))
            elif args.lease_command not in ('status', 'resolve'):
                if args.lease_command == 'request' and not args.lease_id:
                    import hashlib
                    args.lease_id = hashlib.sha256(('request:' + args.run_id).encode()).hexdigest()
                if args.lease_command == 'run' and args.operation != 'actor':
                    args.operation = 'session'
                if args.operation == 'session':
                    if args.lease_command != 'run' or not args.actor_config:
                        raise StoreError('session run requires customer installation configuration')
                    import os
                    if args.session_args:
                        session_args = json.loads(Path(args.session_args).read_text())
                    else:
                        from .highlevel import build_session_args
                        config = json.loads(Path(args.actor_config).read_text())
                        session_args = build_session_args(store, args.lease_id, args.run_id, config)
                        if not args.provider_endpoint:
                            args.provider_endpoint = config['provider_endpoint']
                    if not args.provider_endpoint:
                        raise StoreError('session run requires a provider endpoint')
                    if not isinstance(session_args, list) or not all(isinstance(item, str) for item in session_args):
                        raise StoreError('session arguments must be a JSON array of strings')
                    if set(session_args) & {'--customer-state-dir', '--provider-endpoint', '--resume', '--customer-actor-config', '--prc-work-spec'}:
                        raise StoreError('session arguments contain runtime-owned flags')
                    if store.lease_status(args.lease_id)['run_id'] != args.run_id:
                        raise StoreError('lease belongs to another run')
                    command = [sys.executable, '-m', 'runtime.client.customer.live_session',
                               *session_args, '--customer-state-dir', args.state_dir,
                               '--provider-endpoint', args.provider_endpoint, '--customer-actor-config', args.actor_config]
                    if args.work:
                        command.extend(('--prc-work-spec', args.work))
                    if args.resume:
                        command.append('--resume')
                    store.close()
                    os.execv(sys.executable, command)
                if not args.actor_config:
                    raise StoreError('customer installation configuration is required')
                from .lifecycle import actor_stage
                config = json.loads(Path(args.actor_config).read_text())
                highlevel = not args.actor_spec
                with store.lease_lock(args.lease_id):
                    if highlevel:
                        from .highlevel import build_stage
                        if args.lease_command == 'close':
                            from .highlevel import build_proof_stage
                            proof_spec, sequence = build_proof_stage(store, args.lease_id, args.run_id, config)
                            if proof_spec is not None:
                                proof = actor_stage(store, 'close', args.lease_id, args.run_id,
                                    {'spec':proof_spec, 'config':config, 'timeout_seconds':config['timeout_seconds']},
                                    acquire_lock=False)
                                if proof.get('status') != 'done':
                                    print(json.dumps(proof, sort_keys=True))
                                    return 1
                                path = proof_spec['args'][proof_spec['args'].index('--out') + 1]
                                digest = proof['outputs'][path]
                                with store.db:
                                    store.db.execute('INSERT OR REPLACE INTO artifacts VALUES(?,?,?,?)',
                                        (store.canonical_lease_id(args.lease_id), path, digest, 'settlement_proof'))
                        spec = build_stage(store, args.lease_command, args.lease_id, args.run_id, config,
                                           registration=args.registration, escrow=args.escrow)
                    else:
                        spec = json.loads(Path(args.actor_spec).read_text())
                    if args.operation == 'complete' and args.lease_command == 'authorize' and '--prc-signed-agreement' not in spec['args']:
                        raise StoreError('complete authorization requires a PRC agreement')
                    if args.operation == 'complete' and args.lease_command in ('recover','close','finalize'):
                        from .lifecycle import validate_complete_contract
                        validate_complete_contract(args.lease_command, spec)
                    value = actor_stage(store, args.lease_command, args.lease_id, args.run_id,
                                        {'spec': spec, 'config': config, 'timeout_seconds': config['timeout_seconds']},
                                        acquire_lock=False)
                    if value.get('status') == 'done' and args.operation == 'complete':
                        deal_id = value.get('lease_id', args.lease_id)
                        actor_result = value
                        if highlevel and args.lease_command in ('request', 'authorize', 'fund'):
                            from .highlevel import retain_stage_outputs
                            retain_stage_outputs(store, deal_id, args.lease_command, spec, actor_result)
                        if args.lease_command in ('request', 'authorize', 'fund'):
                            from .setup import complete_setup
                            value = complete_setup(store, args.lease_command, deal_id, spec, config, actor_result)
                        elif args.lease_command in ('recover', 'close', 'finalize'):
                            from .lifecycle import complete_contract
                            value = complete_contract(store, args.lease_command, deal_id, spec, config, actor_result)
                        else:
                            raise StoreError('complete lifecycle command is not implemented')
                        value = {**value, 'lease_id':deal_id, 'actor_result':actor_result}
                print(json.dumps(value, sort_keys=True))
                return 0 if value.get('status') != 'blocked' else 1
            else:
                with store.lease_lock(args.lease_id):
                    if args.lease_command == 'status':
                        value = store.lease_status(args.lease_id)
                    else:
                        value = store.resolve(args.lease_id, args.action_id, by=args.by,
                                              resolution=args.resolution,
                                              evidence=Path(args.evidence).read_bytes())
        print(json.dumps(value, sort_keys=True))
        return 0
    except (OSError, StoreError, ValueError, KeyError, TypeError) as exc:
        print(str(exc), file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
