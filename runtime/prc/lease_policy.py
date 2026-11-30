"""Generate a v3 lease profile from the pinned published scene.

Output is build input requiring independent authority review and actual key /
measurement attestation. This tool does not provision or authorize a device.
"""
from __future__ import annotations

import argparse
import importlib
import json
from pathlib import Path
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from .common import (MANIFEST, SCENARIOS, DYNAMIC_COMMAND_FIELDS, binding_version, digest, json_bytes,
                     modules, pinned_scene, require_compatible_config, source_inventory, write_new)


def command_template(program, operation_index, hello, fixture, scene):
    """The admitted command for one profile operation, before the dynamic fields are set."""
    trajectory, _ = scene.expand_operation(program, program['operations'][operation_index])
    command = fixture.command_for(hello, program['initial_target'] + [program['initial_target'][-1]],
                                  trajectory, hold_steps=program['hold_steps'])
    command['initial_tolerance'] = program['initial_tolerance']
    return command


def static_command(command):
    return {key: value for key, value in command.items() if key not in DYNAMIC_COMMAND_FIELDS}


def build_lease_descriptor(protocol, fixture, scene, records, evidence_der: bytes, command_der: bytes):
    """Reconstruct the complete descriptor from a verified scene and public pins.

    The caller must authenticate the key DER against its independent trusted
    setup before relying on this descriptor for a lease.
    """
    profile, program = scene.read_configuration()
    keys = []
    for raw in (evidence_der, command_der):
        if type(raw) is not bytes:
            raise ValueError('P-256 public identity must be DER bytes')
        key = serialization.load_der_public_key(raw)
        if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(key.curve, ec.SECP256R1):
            raise ValueError('Expected P-256 public identity')
        if protocol.public_bytes(key) != raw:
            raise ValueError('Public key must be canonical SPKI DER')
        keys.append((key, raw, protocol.key_id(key), key.public_bytes(
            serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)[1:]))
    if keys[0][1] == keys[1][1]:
        raise ValueError('Command and controller evidence identities must differ')
    security = importlib.import_module('tools.prc_security')
    checker = importlib.import_module('tools.scene_check')
    config = security.security_config(profile, checker.load_policy())
    require_compatible_config(config)
    security_hash = digest(protocol.encode(config))
    dummy_hello = {'boot_id': bytes(32), 'challenge': bytes(32), 'sequence_floor': 0, 'expires_ns': 1}
    commands = [static_command(command_template(program, i, dummy_hello, fixture, scene)) for i in range(2)]
    bindings = []
    for scenario in SCENARIOS:
        plan = records.scenario_operation_plan(program, scenario)
        record = {'run_id': scenario + '-' + '01' * 16, 'scenario': scenario,
                  'security_config_sha256': security_hash, 'model_sha256': profile['model']['sha256'],
                  'operation_plan_sha256': digest(protocol.encode(plan)), 'required_operations': plan,
                  'runtime_identity': {'synthetic': True}, 'runtime_metadata_sha256': '01' * 32}
        bindings.append([{k: v for k, v in records.segment_binding(record, i).items()
                          if k not in ('run_id', 'runtime_metadata_sha256')} for i in range(len(plan))])
    descriptor = {'domain': 'PRC-LEASE-PROFILE', 'schema_version': 3,
        'security_config': config, 'controller_evidence_public_der': keys[0][1],
        'controller_evidence_key_id': keys[0][2], 'ta_command_public_der': keys[1][1],
        'ta_command_key_id': keys[1][2], 'ta_uuid': '877663a7-e7d8-4e3d-82f9-0c1b078f3075',
        'scenarios': list(SCENARIOS), 'static_commands': [protocol.encode(c) for c in commands],
        'static_bindings': bindings}
    return descriptor, keys


def generate(scene_path, evidence_der, command_der, output, manifest=MANIFEST):
    document = json.loads(Path(manifest).read_bytes())
    if binding_version(document) != 3:
        raise ValueError('Lease profile requires an explicitly selected v3 scene binding')
    root, pin = pinned_scene(scene_path, manifest)
    protocol, _, fixture, scene, records, _ = modules()
    descriptor, keys = build_lease_descriptor(protocol, fixture, scene, records,
                                               Path(evidence_der).read_bytes(), Path(command_der).read_bytes())
    commands = descriptor['static_commands']
    bindings = descriptor['static_bindings']
    config = descriptor['security_config']
    descriptor_raw = protocol.encode(descriptor)
    fingerprint = digest(descriptor_raw)
    limits = config['protocol_limits']
    bound_names = (('COMMAND', 'ta_command_bytes'), ('REPORT', 'ta_report_bytes'), ('CONTEXT', 'ta_context_bytes'))
    if any(type(limits.get(k)) is not int or not 0 < limits[k] <= 0xffffffff for _, k in bound_names):
        raise ValueError('Invalid trusted policy bound')
    def array(raw): return '{' + ','.join('0x%02x' % value for value in raw) + '}'
    binding_hashes = [[bytes.fromhex(digest(protocol.encode(b))) for b in row] for row in bindings]
    binding_hashes = [row + [bytes(32)] * (2 - len(row)) for row in binding_hashes]
    header = ('/* Reviewed build input; public keys only. No device commissioning is implied. */\n#include <stdint.h>\n'
        + '#define PRC_POLICY_PROVISIONED 1\n#define PRC_POLICY_BINDING_VERSION 3\n'
        + ''.join(f'#define PRC_POLICY_{name}_MAX {limits[key]}u\n' for name, key in bound_names)
        + 'static const uint8_t PRC_POLICY_CONTROLLER_XY[64] = ' + array(keys[0][3]) + ';\n'
        + 'static const uint8_t PRC_POLICY_CONTROLLER_KID[32] = ' + array(keys[0][2]) + ';\n'
        + 'static const uint8_t PRC_POLICY_COMMAND_XY[64] = ' + array(keys[1][3]) + ';\n'
        + 'static const uint8_t PRC_POLICY_COMMAND_KID[32] = ' + array(keys[1][2]) + ';\n'
        + 'static const uint8_t PRC_POLICY_FINGERPRINT[32] = ' + array(bytes.fromhex(fingerprint)) + ';\n'
        + 'static const uint8_t PRC_POLICY_COMMAND_STATIC_SHA256[2][32] = {'
        + ','.join(array(bytes.fromhex(digest(c))) for c in commands) + '};\n'
        + 'static const uint8_t PRC_POLICY_BINDING_STATIC_SHA256[4][2][32] = {'
        + ','.join('{' + ','.join(array(h) for h in row) + '}' for row in binding_hashes) + '};\n')
    directory = Path(output)
    directory.mkdir(parents=True, exist_ok=False)
    write_new(directory / 'policy.json', json_bytes({'descriptor_cbor_hex': descriptor_raw.hex(),
                                                     'policy_fingerprint_sha256': fingerprint}))
    write_new(directory / 'prc_policy.h', header.encode())
    write_new(directory / 'release-provenance.json', json_bytes({'scene_commit': pin['commit'],
        'source_files': source_inventory(root), 'binding_version': 3,
        'scope': 'source/build input only; no device identity or runtime attestation'}))
    return fingerprint


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--scene', required=True)
    parser.add_argument('--controller-public-der', required=True)
    parser.add_argument('--command-public-der', required=True)
    parser.add_argument('--output', required=True)
    parser.add_argument('--manifest', default=str(MANIFEST))
    args = parser.parse_args()
    print('Lease profile SHA256:', generate(args.scene, args.controller_public_der, args.command_public_der,
                                            args.output, args.manifest))

if __name__ == '__main__': main()
