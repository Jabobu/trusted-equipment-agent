"""Fail-closed controller source/profile/public identity checks before launch."""
import argparse
import json
from pathlib import Path
import subprocess

from .common import MANIFEST, digest, pinned_scene, trusted_identity_pins
from .network import physical_network


def validate_controller_setup(scene, keys, profile, manifest=MANIFEST):
    # pinned_scene requires the manifest's explicit v3 lease-binding selection.
    pinned_scene(scene, manifest)
    pins = json.loads(Path(manifest).read_bytes())
    identities = trusted_identity_pins(manifest)
    keys, profile = Path(keys), Path(profile)
    if digest(profile.read_bytes()) != pins['runtime']['dds_profile_sha256']['workstation']:
        raise ValueError('Workstation physical DDS profile differs from pin')
    for filename, field in [('authority.der', 'ta_command_public_der_sha256'),
                            ('evidence.der', 'controller_evidence_public_der_sha256')]:
        path = keys / filename
        if path.is_symlink() or digest(path.read_bytes()) != identities[field]:
            raise ValueError('Public identity differs from pin: ' + filename)
    private = keys / 'evidence.pem'
    if private.is_symlink() or not private.is_file() or private.stat().st_mode & 0o077:
        raise ValueError('Private controller key must be a regular file accessible only to its owner')
    # OpenSSL emits public SPKI only. Never read/log a private key in the agent.
    result = subprocess.run(['openssl', 'pkey', '-in', str(private), '-pubout', '-outform', 'DER'],
                            stdin=subprocess.DEVNULL, capture_output=True, timeout=5)
    if result.returncode or digest(result.stdout) != identities['controller_evidence_public_der_sha256']:
        raise ValueError('Controller private key does not match pinned public identity')
    return identities['controller_evidence_public_der_sha256']


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--scene', required=True)
    for name in ('keys', 'profile'):
        parser.add_argument('--' + name)
    parser.add_argument('--manifest', default=str(MANIFEST))
    parser.add_argument('--physical', action='store_true', help='Verify the explicitly configured workstation Ethernet link')
    parser.add_argument('--source-only', action='store_true',
                        help='Verify scene source only; no keys, deployment or runtime readiness claim')
    args = parser.parse_args()
    if args.source_only:
        if args.physical or args.keys or args.profile:
            parser.error('--source-only cannot be combined with deployment options')
        _, pin = pinned_scene(args.scene, args.manifest)
        print('PINNED_SCENE_SOURCE_OK', pin['commit'])
        return
    if not args.keys or not args.profile:
        parser.error('--keys and --profile are required for deployment setup')
    identity = validate_controller_setup(args.scene, args.keys, args.profile, args.manifest)
    if args.physical:
        physical_network(args.manifest, 'workstation', args.profile)
    print('PINNED_CONTROLLER_SETUP_OK', identity)


if __name__ == '__main__':
    main()
