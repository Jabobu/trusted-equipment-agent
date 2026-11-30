"""Provider API certificate and signed endpoint generation."""
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest


@unittest.skipUnless(importlib.util.find_spec('cryptography'), 'cryptography is not installed')
class EndpointTests(unittest.TestCase):
    def test_generated_endpoint_is_verifiable_and_private_key_is_restricted(self):
        from cryptography import x509
        from cryptography.hazmat.primitives import serialization
        from protocol.setup.messages import verify_provider_endpoint
        from protocol.setup.signing import private_key_to_public_key_hex
        from runtime.cell.provider.api_endpoint import generate_endpoint
        import hashlib
        import ipaddress

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cell = root / 'cell.key'
            cell.write_text(json.dumps({'private_key': '01' * 32}))
            config = {'api_bind_address': '127.0.0.1', 'api_port': 9444,
                      'api_private_key': str(root / 'private' / 'tls.key'),
                      'api_certificate': str(root / 'public' / 'tls.crt'),
                      'api_endpoint_record': str(root / 'public' / 'endpoint.json'),
                      'cell_comms_private_key': str(cell),
                      'cell_comms_pubkey': private_key_to_public_key_hex('01' * 32),
                      'cell_address': '0x' + '11' * 32, 'registry_address': '22' * 32}
            record = generate_endpoint(config)
            verify_provider_endpoint(record, expected_cell_comms_pubkey=config['cell_comms_pubkey'])
            self.assertEqual(record, json.loads(Path(config['api_endpoint_record']).read_text()))
            self.assertEqual(os.stat(config['api_private_key']).st_mode & 0o777, 0o600)
            cert = x509.load_pem_x509_certificate(Path(config['api_certificate']).read_bytes())
            san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
            self.assertEqual(san.get_values_for_type(x509.IPAddress), [ipaddress.ip_address('127.0.0.1')])
            public = cert.public_key().public_bytes(serialization.Encoding.DER,
                                                     serialization.PublicFormat.SubjectPublicKeyInfo)
            self.assertEqual(record['tls_spki_sha256'], hashlib.sha256(public).hexdigest())
            with self.assertRaises(FileExistsError):
                generate_endpoint(config)
            self.assertTrue(Path(config['api_private_key']).exists())


if __name__ == '__main__':
    unittest.main()
