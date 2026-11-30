"""Real signatures exercise provider-result binding without a server."""
import json
import tempfile
import unittest
from types import SimpleNamespace

try:
    from .api_cli import _provider_messages
except ModuleNotFoundError as exc:
    if exc.name != 'http_message_signatures':
        raise
    _provider_messages = None

from protocol.setup.messages import make_unsigned_message, message_hash_hex, sign_message
from protocol.setup.signing import private_key_to_public_key_hex
from .store import CustomerStore, StoreError


@unittest.skipIf(_provider_messages is None, 'customer environment required')
class ProviderBindingTests(unittest.TestCase):
    def test_withdrawal_result_rejects_forgery_and_other_customer_or_package(self):
        cell_private, customer_private = '01' * 32, '02' * 32
        cell = private_key_to_public_key_hex(cell_private)
        customer = private_key_to_public_key_hex(customer_private)
        deal = '33' * 32
        package = {'message_type': 'OpeningPackage', 'opening_request_hash': '44' * 32}
        client = SimpleNamespace(cell_comms_key=cell, key_id=customer, endpoint={})
        def make(**changes):
            fields = {'opening_package_hash': message_hash_hex(package), 'opening_request_hash': '44' * 32,
                      'client_comms_pubkey': customer, 'withdrawal_hash': '55' * 32, 'outcome': 'withdrawn', 'reason': ''}
            fields.update(changes)
            return sign_message(make_unsigned_message('PackageWithdrawalResult', run_id='run', deal_id=deal,
                                                       sender_pubkey=cell, **fields), cell_private)
        good = make()
        with tempfile.TemporaryDirectory() as tmp, CustomerStore(tmp) as store:
            store.create_lease(deal, 'run')
            with store.db:
                store.db.execute('INSERT INTO provider_messages VALUES(?,?,?,?)',
                                 (message_hash_hex(package), deal, 'OpeningPackage', json.dumps(package)))
            for bad in ({**good, 'signature': '00' * 64}, make(opening_package_hash='22' * 32),
                        make(client_comms_pubkey=cell)):
                with self.assertRaises((ValueError, StoreError)):
                    _provider_messages(store, client, deal, 'run', [bad])
            self.assertEqual(_provider_messages(store, client, deal, 'run', [good]), [good])
            self.assertEqual(store.db.execute("SELECT count(*) FROM provider_messages WHERE message_type='PackageWithdrawalResult'").fetchone()[0], 1)


if __name__ == '__main__':
    unittest.main()
