"""Customer-owned durable access to the existing protocol helpers."""
from __future__ import annotations

import contextlib
import hashlib
import json
import tempfile
from pathlib import Path
from types import SimpleNamespace

from .store import StoreError


_FIELDS = {
    'sign-agreement': ('private_state', 'policy_fingerprint', 'scope_mask', 'out'),
    'export-terms': ('private_state', 'agreement', 'authorized_manifest', 'authorization',
                     'policy_fingerprint', 'scope_mask', 'rules_cid', 'out'),
    'opening-request': ('request', 'run_id', 'deal_id', 'comms_private_key', 'out'),
    'init-deposit-notice': ('manifest', 'private_key_hex', 'out'),
    'verify-message': ('message', 'run_id', 'deal_id', 'message_type', 'sender_pubkey'),
    'package-withdrawal': ('opening_package', 'private_state', 'comms_private_key', 'cell_pubkey', 'out'),
    'verify-withdrawal-result': ('opening_package', 'result', 'client_pubkey'),
}


def _retained_agreement(args, tools):
    from protocol.opening.atomic_protocol import parse_opening_request_v1
    from protocol.prc.lease import verify_agreement
    state = tools._private(args.private_state)
    request = parse_opening_request_v1(bytes.fromhex(state['opening_request_hex']))
    data = Path(args.out).read_bytes()
    if len(data) != 216:
        raise StoreError('retained agreement is malformed')
    agreement = verify_agreement(data[:152], data[152:], job_id=request.deal_id,
        customer_xy=request.client_authorization_public_key,
        policy_fingerprint=bytes.fromhex(args.policy_fingerprint))
    if agreement['scope_mask'] != args.scope_mask:
        raise StoreError('retained agreement has a different scope')
    return {'signed_agreement_sha256': hashlib.sha256(data).hexdigest(), 'deal_id': request.deal_id.hex()}


def _retained_opening(args):
    from protocol.setup.messages import verify_signed_message
    from protocol.setup.signing import private_key_to_public_key_hex
    from runtime.client.customer.common import _private_key_hex
    data = Path(args.out).read_bytes()
    message = json.loads(data)
    encoded = json.loads(Path(args.request).read_bytes())['opening_request_hex']
    verify_signed_message(message, expected_message_type='OpeningRequest', expected_run_id=args.run_id,
        expected_deal_id=args.deal_id.lower().removeprefix('0x'),
        expected_sender_pubkey=private_key_to_public_key_hex(_private_key_hex(args.comms_private_key)))
    if (message['opening_request_hex'] != encoded or
            message['opening_request_hash'] != hashlib.sha256(bytes.fromhex(encoded)).hexdigest()):
        raise StoreError('retained opening request differs from prepared request')
    return {'message_sha256': hashlib.sha256(data).hexdigest()}


def _deposit_notice(args):
    from protocol.setup.messages import verify_signed_message
    from protocol.setup.signing import private_key_to_public_key_hex
    from protocol.opening.open_flow import make_init_deposit_notice
    from runtime.client.customer.common import _hex32, _last_tx_hash, _private_key_hex
    from lab.lease_acceptance.actors.customer_protocol import _write_new
    manifest = json.loads(Path(args.manifest).read_bytes())
    run = manifest['run']
    deal = _hex32(run['deal_id_hex'], 'deal_id')
    channel = _hex32(manifest['deployed']['channel_address'], 'channel_address')
    terms = _hex32(manifest['deal_terms']['deal_terms_commitment'], 'deal_terms_commitment')
    tx = _last_tx_hash(manifest, 'init_and_deposit')
    private = _private_key_hex(args.private_key_hex)
    out = Path(args.out)
    if out.exists():
        message = json.loads(out.read_bytes())
        verify_signed_message(message, expected_message_type='InitDepositNotice', expected_run_id=run['run_id'],
                              expected_deal_id=deal, expected_sender_pubkey=private_key_to_public_key_hex(private))
        if (message['channel_address'], message['tx_hash'], message['deal_terms_commitment']) != (channel, tx, terms):
            raise StoreError('retained deposit notice differs from the manifest')
        digest = hashlib.sha256(out.read_bytes()).hexdigest()
    else:
        message = make_init_deposit_notice(run_id=run['run_id'], deal_id=deal, comms_private_key_hex=private,
            channel_address=channel, tx_hash=tx, deal_terms_commitment=terms)
        data = (json.dumps(message, sort_keys=True, separators=(',', ':')) + '\n').encode()
        digest = _write_new(args.out, data)
    return {'message_sha256': digest, 'deal_id': deal}


def _deal_for_tool(tool, values):
    if 'deal_id' in values:
        return str(values['deal_id']).lower().removeprefix('0x')
    if tool == 'init-deposit-notice':
        manifest = json.loads(Path(values['manifest']).read_bytes())
        return str(manifest['run']['deal_id_hex']).lower().removeprefix('0x')
    if tool in ('sign-agreement', 'export-terms'):
        from protocol.opening.atomic_protocol import parse_opening_request_v1
        from lab.lease_acceptance.actors.customer_protocol import _private
        state = _private(values['private_state'])
        return parse_opening_request_v1(bytes.fromhex(state['opening_request_hex'])).deal_id.hex()
    if tool in ('package-withdrawal', 'verify-withdrawal-result'):
        package = json.loads(Path(values['opening_package']).read_bytes())
        return str(package['deal_id']).lower().removeprefix('0x')
    return None


def _agreement(store, args, tools, deal_id):
    """Reuse the lease's original verified agreement across output paths."""
    from lab.lease_acceptance.actors.customer_protocol import _write_new
    canonical = store.canonical_lease_id(deal_id)
    rows = store.db.execute('SELECT path,sha256 FROM artifacts WHERE lease_id=? AND kind=? ORDER BY rowid',
                            (canonical, 'sign-agreement')).fetchall()
    retained = None
    result = None
    digests = {digest for _, digest in rows}
    if len(digests) > 1:
        raise StoreError('multiple distinct signed agreements were retained')
    for path, digest in rows:
        try:
            raw = Path(path).read_bytes()
        except FileNotFoundError:
            continue
        if hashlib.sha256(raw).hexdigest() != digest:
            raise StoreError('retained signed agreement changed')
        candidate = SimpleNamespace(**{**vars(args), 'out': path})
        result = _retained_agreement(candidate, tools)
        if retained is not None and retained != raw:
            raise StoreError('multiple distinct signed agreements were retained')
        retained = raw
    output = Path(args.out)
    if rows and retained is None:
        raise StoreError('retained signed agreement is unavailable')
    if retained is not None:
        if output.exists() and output.read_bytes() != retained:
            raise StoreError('output differs from retained signed agreement')
        if not output.exists():
            _write_new(str(output), retained)
        return result
    if output.exists():
        return _retained_agreement(args, tools)
    return tools.sign_agreement(args)


def _setup_envelope(store, tool, args, functions, deal_id):
    """Retain setup envelope bytes in SQLite before publishing an output file."""
    from lab.lease_acceptance.actors.customer_protocol import _write_new
    from protocol.setup.messages import message_hash_hex
    canonical = store.canonical_lease_id(deal_id)
    if not store.db.execute('SELECT 1 FROM leases WHERE lease_id=?', (canonical,)).fetchone():
        raise StoreError('lease not found for signed setup message')
    kind = 'OpeningRequest' if tool == 'opening-request' else 'InitDepositNotice'
    output = Path(args.out)
    rows = store.db.execute('SELECT envelope FROM requests WHERE lease_id=? ORDER BY rowid', (canonical,))
    candidates = [raw for (raw,) in rows if json.loads(raw).get('message_type') == kind]
    if kind == 'InitDepositNotice':
        from runtime.client.customer.common import _hex32, _last_tx_hash
        manifest = json.loads(Path(args.manifest).read_bytes())
        matching = (manifest['run']['run_id'], deal_id,
                    _hex32(manifest['deployed']['channel_address'], 'channel_address'),
                    _last_tx_hash(manifest, 'init_and_deposit'),
                    _hex32(manifest['deal_terms']['deal_terms_commitment'], 'deal_terms_commitment'))
        candidates = [raw for raw in candidates if (lambda msg: (msg.get('run_id'), msg.get('deal_id'),
            msg.get('channel_address'), msg.get('tx_hash'), msg.get('deal_terms_commitment')) == matching)(json.loads(raw))]
    if len(set(candidates)) > 1:
        raise StoreError('multiple distinct signed setup messages match these inputs')
    existing = candidates[0] if candidates else None

    def validate(path):
        saved_args = SimpleNamespace(**{**vars(args), 'out': str(path)})
        return _retained_opening(saved_args) if kind == 'OpeningRequest' else _deposit_notice(saved_args)

    with tempfile.TemporaryDirectory(prefix='protocol-', dir=store.root) as directory:
        candidate_path = Path(directory) / 'message'
        if existing is not None:
            _write_new(str(candidate_path), existing)
            result = validate(candidate_path)
            if output.exists() and output.read_bytes() != existing:
                raise StoreError('output differs from retained setup message')
            raw = existing
        elif output.exists():
            result = validate(output)
            raw = output.read_bytes()
        else:
            candidate_args = SimpleNamespace(**{**vars(args), 'out': str(candidate_path)})
            result = functions[tool](candidate_args)
            raw = candidate_path.read_bytes()
        if existing is None:
            message = json.loads(raw)
            with store.db:
                store.db.execute('INSERT INTO requests(message_hash,lease_id,envelope,delivery_state) VALUES(?,?,?,?)',
                    (message_hash_hex(message), canonical, raw, 'unsent'))
        if not output.exists():
            _write_new(str(output), raw)
    return result


def run_protocol_tool(store, tool, fields):
    """Run a named pure helper under its lease lock, retaining signed bytes."""
    if tool not in _FIELDS or not isinstance(fields, dict) or set(fields) != set(_FIELDS[tool]):
        raise StoreError('invalid protocol helper or arguments')
    values = dict(fields)
    for name in ('scope_mask', 'rules_cid'):
        if name in values:
            values[name] = int(values[name])
    deal_id = _deal_for_tool(tool, values)
    with store.lease_lock(deal_id) if deal_id else contextlib.nullcontext():
        return _run_protocol_tool_locked(store, tool, values, deal_id)


def _run_protocol_tool_locked(store, tool, values, deal_id):
    args = SimpleNamespace(**values)
    from lab.lease_acceptance.actors import customer_protocol as tools
    functions = {'sign-agreement': tools.sign_agreement, 'export-terms': tools.export_terms,
                 'opening-request': tools.opening_request,
                 'init-deposit-notice': _deposit_notice,
                 'verify-message': tools.verify_message, 'package-withdrawal': tools.package_withdrawal,
                 'verify-withdrawal-result': tools.verify_withdrawal_result}
    output = Path(args.out) if hasattr(args, 'out') else None
    if output is not None:
        output.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if tool in ('opening-request', 'init-deposit-notice'):
        result = _setup_envelope(store, tool, args, functions, deal_id)
    elif tool == 'sign-agreement':
        result = _agreement(store, args, tools, deal_id)
    elif output is not None and output.exists() and tool == 'export-terms':
        with tempfile.TemporaryDirectory(prefix='protocol-', dir=store.root) as directory:
            candidate = SimpleNamespace(**{**values, 'out': str(Path(directory) / 'result')})
            result = functions[tool](candidate)
            if Path(candidate.out).read_bytes() != output.read_bytes():
                raise StoreError('retained protocol artifact differs from current inputs')
    else:
        result = functions[tool](args)
    if output is not None:
        deal_id = result.get('deal_id') or deal_id
        if deal_id:
            canonical = store.canonical_lease_id(str(deal_id).lower().removeprefix('0x'))
            if store.db.execute('SELECT 1 FROM leases WHERE lease_id=?', (canonical,)).fetchone():
                digest = hashlib.sha256(output.read_bytes()).hexdigest()
                with store.db:
                    store.db.execute('INSERT OR REPLACE INTO artifacts(lease_id,path,sha256,kind) VALUES(?,?,?,?)',
                                     (canonical, str(output), digest, tool))
    return {'ok': True, **result}
