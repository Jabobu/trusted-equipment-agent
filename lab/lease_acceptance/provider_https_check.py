"""Signed HTTPS readiness check of the provider API, as the configured customer.

    <customer-python> -B -m lab.lease_acceptance.provider_https_check --site site.json --endpoint provider-endpoint.json

Run it with the customer's interpreter (the one that has the customer HTTPS
dependencies). It verifies the signed provider endpoint against the cell's comms
key, checks that it names the site's cell and Registry, then makes one
authenticated GET for a request ID that cannot exist. The expected answer is an
authenticated HTTP 404: the provider authenticated the customer and answered.
The provider records the request's replay nonce; no lease changes.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import secrets


class CheckFailed(SystemExit):
    pass


def require(condition, message):
    if not condition:
        raise CheckFailed(message)


def check(site, endpoint: Path, *, client_factory=None) -> dict:
    from protocol.setup.messages import verify_provider_endpoint
    from runtime.client.customer.https import ProviderAPIError, ProviderClient
    from runtime.client.customer.common import _private_key_hex

    require(endpoint.resolve(strict=True) == Path(site.require('provider.endpoint_file')).resolve(strict=True),
            'HTTPS check must use the endpoint configured for the customer')
    data = json.loads(endpoint.read_bytes())
    cell_key = site.require('cell.comms_public_key')
    pin = verify_provider_endpoint(data, expected_cell_comms_pubkey=cell_key)
    require(data['cell_address'] == site.require('cell.account.address').lower().removeprefix('0x') and
            data['registry_address'] == site.require('provider.registry_address').lower().removeprefix('0x'),
            'signed endpoint names a different cell or registry')
    # Use the existing customer identity. Its key stays in process memory.
    key = site.require('customer.comms_private_key')
    require(Path(key).is_file(), 'existing customer comms key file is missing')
    client = (client_factory or ProviderClient)(data, cell_key, _private_key_hex(key))
    require(client.key_id == site.require('customer.comms_public_key').lower().removeprefix('0x'),
            'configured customer key does not match the existing customer identity')
    try:
        client.get_request('readiness-probe-' + secrets.token_hex(16))
    except ProviderAPIError as error:
        require(error.status == 404 and error.body == {'error': 'not found'},
                f'expected authenticated provider HTTP 404, observed HTTP {error.status}')
    else:
        raise CheckFailed('unexpected existing provider request')
    return {'authenticated_http_status': 404, 'endpoint_digest': pin}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--site', type=Path, required=True)
    parser.add_argument('--endpoint', type=Path, required=True)
    args = parser.parse_args(argv)
    os.umask(0o077)
    from .site import load_site
    print(json.dumps(check(load_site(args.site), args.endpoint)))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
