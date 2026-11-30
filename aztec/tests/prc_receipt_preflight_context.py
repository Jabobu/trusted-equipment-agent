"""Check a disposable authorization before funding with a labelled mock notice."""
import json
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from protocol.opening.open_flow import make_init_deposit_notice
from protocol.opening.coordinator_auth import build_authorization_context

role = Path(sys.argv[1])
opening = json.loads((role / 'python-opening.json').read_text())
authorization = json.loads((role / 'chain-authorization.json').read_text())
key = json.loads((role / 'client-comms-key.json').read_text())['private_key']
notice = make_init_deposit_notice(run_id=opening['run_id'], deal_id=opening['deal_id'],
    comms_private_key_hex=key, channel_address='01' * 32, tx_hash='02' * 32,
    deal_terms_commitment=authorization['deal_terms_commitment'])
build_authorization_context(opening, authorization, notice,
    expected_run_id=opening['run_id'], expected_deal_id=opening['deal_id'],
    expected_cell_comms_pubkey=opening['sender_pubkey'],
    expected_client_comms_pubkey=authorization['sender_pubkey'],
    coordinator_certificate_pem=(role / 'coordinator-tls.crt').read_text())
print('STRICT_CONTEXT_VERIFIED_WITH_MOCK_UNFUNDED_NOTICE')
