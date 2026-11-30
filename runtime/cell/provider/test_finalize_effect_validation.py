"""Interrupted finalize output must never be accepted on existence alone."""
import json

import pytest

from runtime.cell.provider.finalize_effect_validation import valid_finalize_effect

TX = '0x' + '12' * 32


def valid():
    return {'schema_version': 'distributed_deployment_manifest_v1', 'status': 'FINALIZED',
            'aztec_transactions': [{'label': 'finalize_live', 'tx_hash': TX,
                                    'execution_result': 'success', 'block_number': '41'}],
            'settlement': {'finalize_tx_hash': TX, 'settled_sequence': '2', 'finalize_actor': {
                'protocol_role': 'cell', 'wallet_alias': 'cell', 'caller_address': '0x123'}}}


def test_accepts_complete_finalization_with_captured_hash(tmp_path):
    effect = tmp_path / 'finalized.json'
    effect.write_text(json.dumps(valid()))
    assert valid_finalize_effect(str(effect), [TX])


@pytest.mark.parametrize('case', ['truncated', 'status', 'hash', 'sequence', 'role', 'schema',
                                 'no_tx', 'two_tx', 'no_metric', 'metric_tx', 'metric_failure', 'metric_block'])
def test_rejects_partial_wrong_or_unbound_effect(tmp_path, case):
    effect = tmp_path / 'finalized.json'
    value = valid()
    if case == 'status': value['status'] = 'OPEN_ACCEPTED'
    elif case == 'hash': value['settlement']['finalize_tx_hash'] = '0x' + '11' * 32
    elif case == 'sequence': value['settlement']['settled_sequence'] = 2
    elif case == 'role': value['settlement']['finalize_actor']['protocol_role'] = 'client'
    elif case == 'schema': del value['schema_version']
    elif case == 'no_metric': del value['aztec_transactions']
    elif case == 'metric_tx': value['aztec_transactions'][0]['tx_hash'] = '0x' + '11' * 32
    elif case == 'metric_failure': value['aztec_transactions'][0]['execution_result'] = 'reverted'
    elif case == 'metric_block': value['aztec_transactions'][0]['block_number'] = None
    effect.write_text('{"status":' if case == 'truncated' else json.dumps(value))
    sent = [] if case == 'no_tx' else [TX, TX] if case == 'two_tx' else [TX]
    assert not valid_finalize_effect(str(effect), sent)
