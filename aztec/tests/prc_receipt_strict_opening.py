"""Re-sign a disposable fixture with the ordinary Python opening builder."""
import json
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from protocol.opening.open_flow import make_opening_package, verify_opening_package

role = Path(sys.argv[1])
candidate = json.loads((role / 'chain-opening.json').read_text())
key = json.loads((role / 'client-comms-key.json').read_text())['private_key']
names = ('opening_request_hex', 'registry_root', 'admission_profile_commitment',
         'registered_cell_leaf', 'cell_commitment', 'device_binding_commitment',
         'availability_epoch_snapshot', 'session_receipt_key_hash', 'platform_evidence_hash',
         'cell_commitment_statement_hash', 'platform_attestation_evidence_hex',
         'cell_commitment_statement_hex', 'cell_commitment_statement_signature_hex',
         'commitment_epoch', 'chain_context', 'registry_address', 'coordinator_tls_host',
         'coordinator_tls_port', 'coordinator_tls_cert_pem', 'generated_at')
opening = make_opening_package(run_id=candidate['run_id'], comms_private_key_hex=key,
                               **{name: candidate[name] for name in names})
verify_opening_package(opening)
output = role / 'python-opening.json'
with output.open('x') as f:
    json.dump(opening, f, indent=2)
    f.write('\n')
output.chmod(0o600)
print('PYTHON_BUILDER_AND_STRICT_VERIFIER_OK')
