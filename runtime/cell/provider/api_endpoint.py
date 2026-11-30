"""Generate the provider's TLS identity and signed public endpoint record.

Run once with ``python3 -m runtime.cell.provider.api_endpoint --config PATH``.
Existing files are never replaced; rotation uses fresh paths and a new record.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone
import hashlib
import ipaddress
import json
import os
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from protocol.setup.messages import make_unsigned_message, sign_message


def generate_endpoint(config):
    bind = config['api_bind_address']
    port = config['api_port']
    if not isinstance(bind, str) or not bind or type(port) is not int or not 1 <= port <= 65535:
        raise ValueError('invalid API bind address or port')
    try:
        address = ipaddress.ip_address(bind)
        san = x509.IPAddress(address)
        url_host = f'[{bind}]' if address.version == 6 else bind
    except ValueError:
        san = x509.DNSName(bind)
        url_host = bind
    paths = [Path(config[name]) for name in ('api_private_key', 'api_certificate', 'api_endpoint_record')]
    if any(not path.is_absolute() for path in paths) or len(set(paths)) != 3:
        raise ValueError('API identity paths must be distinct absolute paths')
    private = Path(config['cell_comms_private_key']).read_text().strip()
    if private.startswith('{'):
        data = json.loads(private)
        private = data.get('private_key') or data.get('privateKey')
    if not isinstance(private, str):
        raise ValueError('provider comms key file must contain a private key')
    private = private.removeprefix('0x').strip()
    now = datetime.now(timezone.utc).replace(microsecond=0)
    end = now + timedelta(days=365)
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, bind)])
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now).not_valid_after(end)
            .add_extension(x509.SubjectAlternativeName([san]), critical=False)
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(key, hashes.SHA256()))
    cert_pem = cert.public_bytes(serialization.Encoding.PEM).decode('ascii')
    spki = key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    stamp = lambda date: date.strftime('%Y-%m-%dT%H:%M:%SZ')
    message = make_unsigned_message(
        'ProviderEndpoint', run_id='provider-endpoint', deal_id='00' * 32,
        sender_pubkey=config['cell_comms_pubkey'], generated_at=stamp(now),
        api_url=f'https://{url_host}:{port}', tls_certificate_pem=cert_pem,
        tls_spki_sha256=hashlib.sha256(spki).hexdigest(), valid_from=stamp(now), valid_until=stamp(end),
        cell_address=config['cell_address'].removeprefix('0x'),
        registry_address=config['registry_address'].removeprefix('0x'))
    signed = sign_message(message, private)
    payloads = [key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                  serialization.NoEncryption()),
                cert_pem.encode('ascii'), (json.dumps(signed, sort_keys=True) + '\n').encode()]
    created = []
    try:
        for path, payload, mode in zip(paths, payloads, (0o600, 0o644, 0o644)):
            path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
            created.append(path)
            with os.fdopen(fd, 'wb') as out:
                out.write(payload)
                out.flush()
                os.fsync(out.fileno())
    except BaseException:
        for path in created:
            path.unlink(missing_ok=True)
        raise
    return signed


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config', required=True)
    args = parser.parse_args(argv)
    config = json.loads(Path(args.config).read_text(encoding='utf-8'))
    generate_endpoint(config)


if __name__ == '__main__':
    main()
