"""Fail closed on incomplete effects from an interrupted finalize actor."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Sequence


def valid_finalize_effect(path: str, sent: Sequence[str]) -> bool:
    """Check the actor's required public output against the captured send.

    This checks the on-disk effect only. The caller must separately establish
    that the captured transaction was mined successfully.
    """
    try:
        if len(sent) != 1:
            return False
        value = json.loads(Path(path).read_text())
        settlement = value['settlement']
        actor = settlement['finalize_actor']
        sequence = settlement['settled_sequence']
        transactions = value['aztec_transactions']
        return (value['schema_version'] == 'distributed_deployment_manifest_v1'
                and value['status'] == 'FINALIZED'
                and settlement['finalize_tx_hash'] == sent[0]
                and isinstance(sequence, str) and sequence.isascii() and sequence.isdigit()
                and isinstance(actor, dict) and actor.get('protocol_role') == 'cell'
                and isinstance(actor.get('wallet_alias'), str) and bool(actor['wallet_alias'])
                and isinstance(actor.get('caller_address'), str) and bool(actor['caller_address'])
                and isinstance(transactions, list)
                and any(isinstance(t, dict) and t.get('label') == 'finalize_live'
                        and t.get('tx_hash') == sent[0] and t.get('execution_result') == 'success'
                        and isinstance(t.get('block_number'), str) and t['block_number'].isdigit()
                        for t in transactions))
    except (OSError, ValueError, KeyError, TypeError):
        return False
