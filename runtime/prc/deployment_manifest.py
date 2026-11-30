"""Generate or check a commissioned PRC deployment manifest from public inputs.

    python -m runtime.prc.deployment_manifest generate --source-manifest integration/prc/dependencies.json \\
        --authority-der authority.der --evidence-der evidence.der --policy policy.json \\
        --workstation-dds-profile fastdds.workstation.xml --jetson-dds-profile fastdds.jetson.xml \\
        --runtime-json runtime-normal.json --commissioning commissioning.json --output deployment-final.json

    python -m runtime.prc.deployment_manifest --check deployment-final.json --policy policy.json \\
        --authority-der authority.der --evidence-der evidence.der \\
        --workstation-dds-profile fastdds.workstation.xml --jetson-dds-profile fastdds.jetson.xml \\
        [--runtime-json runtime-normal.json] [--expected-sha256 SHA256] \\
        [--source-manifest integration/prc/dependencies.json --commissioning commissioning.json]

``generate`` starts from the uncommissioned source manifest, adds the public
identity pins, the physical Ethernet identities, the DDS profile hashes, the
native runtime identity and the reviewed commissioning values, and writes one
new file (never overwriting). It prints the SHA-256 of the written bytes.
``--check`` recomputes every pin from the same public inputs and prints
``PRC_DEPLOYMENT_MANIFEST_OK <sha256>``; any difference exits non-zero. With the
source manifest and commissioning values it also requires byte-exact
regeneration, and ``--expected-sha256`` checks the site's file pin.

Neither mode reads a private key, contacts a device, or imports the pinned
scene. Scene reconstruction remains ``runtime.prc.setup`` in a fresh
interpreter. ``integration/prc/commissioning.example.json`` documents the
commissioning-values schema.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
from pathlib import Path
import re
import sys

from .common import MANIFEST, binding_version, digest, json_bytes, trusted_identity_pins, write_new
from .network import _check_profile

COMMISSIONING_SCHEMA = 'prc_commissioning_values/v1'
GENERATOR = 'runtime.prc.deployment_manifest'
ROLES = ('jetson', 'workstation')
MAX_INPUT_BYTES = 1 << 20
HEX64 = re.compile(r'[0-9a-f]{64}')
IMAGE_ID = re.compile(r'sha256:[0-9a-f]{64}')
IMAGE_PLATFORM = re.compile(r'linux/arm64(?:/v8)?')
UUID = re.compile(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}')
FIELD = re.compile(r'0x[0-9a-f]{64}')
INTERFACE = re.compile(r'[A-Za-z0-9_.:-]{1,15}')
MAC = re.compile(r'[0-9a-f]{2}(?::[0-9a-f]{2}){5}')
SOURCE_KEYS = frozenset(('binding_contract', 'controller_dependency', 'integration_source_inputs',
                         'integration_trusted_setup', 'runtime', 'schema_version', 'sources', 'status'))
SOURCE_SOURCES = frozenset(('lease_execution_ta', 'original_accountability_baseline', 'published_scene'))
GENERATED_KEYS = SOURCE_KEYS | {'deployment_provenance'}
OPTIONAL_GENERATED_KEYS = frozenset(('site_registration',))
TRUSTED_NULL_FIELDS = ('controller_evidence_public_der_sha256', 'policy_fingerprint_sha256',
                       'receipt_issuer_certification', 'receipt_issuer_uuid', 'ta_binary_sha256',
                       'ta_command_public_der_sha256', 'ta_uuid')
CERTIFICATION_FIELDS = ('certificate_sha256', 'measurement_policy_sha256', 'preserved_receipt_xy_sha256')
COMMISSIONING_REQUIRED = frozenset(('schema', 'ethernet', 'jetson_coordinator_image_id',
                                    'jetson_coordinator_image_platform', 'ta_binary_sha256', 'ta_uuid',
                                    'receipt_issuer_uuid', 'receipt_issuer_certification'))
COMMISSIONING_OPTIONAL = frozenset(('description', 'registration'))
REGISTRATION_FIELDS = {'registry_address': FIELD, 'cell_commitment': FIELD, 'registration_transaction': FIELD,
                       'registration_manifest_sha256': HEX64}
RUNTIME_KEYS = frozenset(('isaac_version', 'protocol_runtime', 'python', 'runtime_identity', 'runtime_image'))
POLICY_KEYS = frozenset(('descriptor_cbor_hex', 'policy_fingerprint_sha256'))
PROVENANCE_KEYS = frozenset(('commissioning_values_sha256', 'generator', 'lease_policy_sha256',
                             'runtime_metadata_sha256', 'source_manifest_sha256'))
CBOR2_VERSION = '6.1.5'


class ManifestError(ValueError):
    pass


def _require(condition, message):
    if not condition:
        raise ManifestError(message)


def _unique(pairs):
    out = {}
    for key, value in pairs:
        _require(key not in out, 'duplicate JSON key: ' + key)
        out[key] = value
    return out


def _read(path, label, limit=MAX_INPUT_BYTES):
    path = Path(path)
    try:
        info = path.stat()
    except OSError as e:
        raise ManifestError(f'{label}: cannot read {path}: {e.strerror or e}') from None
    _require(path.is_file(), f'{label}: {path} is not a regular file')
    _require(info.st_size <= limit, f'{label}: {path} exceeds {limit} bytes')
    data = path.read_bytes()
    _require(len(data) <= limit, f'{label}: {path} exceeds {limit} bytes')
    return data


def _no_constant(name):
    raise ManifestError(f'non-finite JSON number {name} is not allowed')


def parse_json(raw, label):
    try:
        value = json.loads(raw, object_pairs_hook=_unique, parse_constant=_no_constant)
    except ManifestError:
        raise
    except (ValueError, UnicodeDecodeError) as e:
        raise ManifestError(f'{label}: invalid JSON: {e}') from None
    _require(type(value) is dict, f'{label}: expected a JSON object')
    return value


def _hex64(value, label, *, placeholder_ok=False):
    _require(type(value) is str and HEX64.fullmatch(value) is not None, f'{label} must be 64 lowercase hex digits')
    _require(placeholder_ok or value != '0' * 64, f'{label} is still the all-zero placeholder')
    return value


# ------------------------------------------------------------------ shared checks

def check_ethernet(config, role):
    """The same shape rule as runtime/prc/network.py:physical_network."""
    _require(type(config) is dict and set(config) == {'interface', 'mac', 'ipv4'},
             f'{role} Ethernet needs exactly interface, mac and ipv4')
    name, mac, address = config['interface'], config['mac'], config['ipv4']
    _require(type(name) is str and INTERFACE.fullmatch(name) is not None, f'{role} Ethernet interface is invalid')
    _require(type(mac) is str and MAC.fullmatch(mac) is not None,
             f'{role} Ethernet MAC must be six lowercase hex octets separated by colons')
    _require(type(address) is str, f'{role} Ethernet ipv4 must be a string')
    try:
        ip = ipaddress.IPv4Address(address)
    except ValueError:
        raise ManifestError(f'{role} Ethernet ipv4 is not an IPv4 address') from None
    _require(str(ip) == address, f'{role} Ethernet ipv4 must be in canonical dotted form')
    _require(not (ip.is_loopback or ip.is_multicast or ip.is_unspecified or ip.is_link_local),
             f'{role} Ethernet ipv4 must be a unicast Ethernet address')
    return {'interface': name, 'ipv4': address, 'mac': mac}


def check_dds_profile(raw, address, role):
    try:
        _check_profile(raw, address)
    except ValueError as e:
        raise ManifestError(f'{role} DDS profile: {e}') from None
    except Exception as e:  # noqa: BLE001 - XML parse errors
        raise ManifestError(f'{role} DDS profile is not valid XML: {e}') from None


def check_runtime_metadata(document):
    """The scene's v3 runtime-metadata shape for a native controller."""
    _require(set(document) == RUNTIME_KEYS,
             'runtime JSON must have exactly the keys ' + ', '.join(sorted(RUNTIME_KEYS)))
    identity = document['runtime_identity']
    _require(type(identity) is dict and identity.get('kind') == 'native', 'runtime JSON must carry a native runtime_identity')
    _require(document['runtime_image'] is None and identity.get('image_id') is None,
             'a native runtime has no runtime_image / image_id')
    version = document['isaac_version']
    _require(type(version) is list and version and str(version[0]).startswith('6.0.0'),
             'runtime JSON isaac_version must be Isaac Sim 6.0.0')
    _require(type(document['python']) is str and document['python'].startswith('3.12.'),
             'runtime JSON python must be 3.12.x')
    probe = document['protocol_runtime']
    _require(type(probe) is dict and probe.get('strict_decode_probe') == 'OK',
             'runtime JSON protocol_runtime.strict_decode_probe must be OK')
    _require(probe.get('protocol_modified') is False, 'runtime JSON protocol_runtime.protocol_modified must be false')
    packages = probe.get('packages_at_import')
    _require(type(packages) is dict and packages.get('cbor2') == CBOR2_VERSION,
             f'runtime JSON protocol_runtime.packages_at_import.cbor2 must be {CBOR2_VERSION}')
    return identity


def _cbor_head(major, length):
    if length < 24:
        return bytes([major << 5 | length])
    for code, size in ((24, 1), (25, 2), (26, 4), (27, 8)):
        if length < 1 << (8 * size):
            return bytes([major << 5 | code]) + length.to_bytes(size, 'big')
    raise ManifestError('CBOR item too large')


def _cbor_field(name, value):
    key = name.encode()
    head = _cbor_head(2, len(value)) if type(value) is bytes else _cbor_head(3, len(value.encode()))
    return _cbor_head(3, len(key)) + key + head + (value if type(value) is bytes else value.encode())


def check_policy(raw, authority, evidence, ta_uuid=None):
    """policy.json shape, its descriptor fingerprint and the role of each public DER in it."""
    policy = parse_json(raw, 'policy')
    _require(set(policy) == POLICY_KEYS, 'policy must have exactly descriptor_cbor_hex and policy_fingerprint_sha256')
    fingerprint = _hex64(policy['policy_fingerprint_sha256'], 'policy_fingerprint_sha256')
    text = policy['descriptor_cbor_hex']
    _require(type(text) is str and text and re.fullmatch(r'(?:[0-9a-f]{2})+', text) is not None,
             'policy descriptor_cbor_hex must be lowercase hex')
    descriptor = bytes.fromhex(text)
    _require(digest(descriptor) == fingerprint, 'policy fingerprint does not match its descriptor')
    _require(_cbor_field('ta_command_public_der', authority) in descriptor,
             'policy descriptor does not carry authority.der as its TA command key')
    _require(_cbor_field('controller_evidence_public_der', evidence) in descriptor,
             'policy descriptor does not carry evidence.der as its controller evidence key')
    if ta_uuid is not None:
        _require(_cbor_field('ta_uuid', ta_uuid) in descriptor, 'policy descriptor names a different TA UUID')
    return fingerprint


def _check_ders(authority, evidence):
    _require(authority and evidence, 'public identity DERs must not be empty')
    _require(authority != evidence, 'command and controller evidence identities must differ')


# ------------------------------------------------------------------ generate

def check_commissioning(document, admitted_uuid):
    keys = set(document)
    _require(COMMISSIONING_REQUIRED <= keys, 'commissioning values lack: '
             + ', '.join(sorted(COMMISSIONING_REQUIRED - keys)))
    _require(keys <= COMMISSIONING_REQUIRED | COMMISSIONING_OPTIONAL, 'commissioning values have unknown keys: '
             + ', '.join(sorted(keys - COMMISSIONING_REQUIRED - COMMISSIONING_OPTIONAL)))
    _require(document['schema'] == COMMISSIONING_SCHEMA, f'commissioning schema must be {COMMISSIONING_SCHEMA}')
    _require(type(document.get('description', '')) is str, 'commissioning description must be text')
    ethernet = document['ethernet']
    _require(type(ethernet) is dict and set(ethernet) == set(ROLES), 'ethernet needs exactly workstation and jetson')
    links = {role: check_ethernet(ethernet[role], role) for role in ROLES}
    _require(links['jetson']['ipv4'] != links['workstation']['ipv4'], 'the two Ethernet ends need distinct IPv4s')
    _require(links['jetson']['mac'] != links['workstation']['mac'], 'the two Ethernet ends need distinct MACs')
    image = document['jetson_coordinator_image_id']
    _require(type(image) is str and IMAGE_ID.fullmatch(image) is not None,
             'jetson_coordinator_image_id must be sha256:<64 lowercase hex>')
    _require(image != 'sha256:' + '0' * 64, 'jetson_coordinator_image_id is still the all-zero placeholder')
    platform = document['jetson_coordinator_image_platform']
    _require(type(platform) is str and IMAGE_PLATFORM.fullmatch(platform) is not None,
             'jetson_coordinator_image_platform must be linux/arm64')
    _hex64(document['ta_binary_sha256'], 'ta_binary_sha256')
    for field in ('ta_uuid', 'receipt_issuer_uuid'):
        _require(type(document[field]) is str and UUID.fullmatch(document[field]) is not None,
                 f'{field} must be a lowercase UUID')
    _require(document['ta_uuid'] == admitted_uuid, 'ta_uuid differs from the source manifest Lease Execution TA')
    cert = document['receipt_issuer_certification']
    _require(type(cert) is dict and set(cert) == set(CERTIFICATION_FIELDS),
             'receipt_issuer_certification needs exactly ' + ', '.join(CERTIFICATION_FIELDS))
    for field in CERTIFICATION_FIELDS:
        _hex64(cert[field], 'receipt_issuer_certification.' + field)
    registration = document.get('registration')
    if registration is not None:
        _require(type(registration) is dict and registration, 'registration must be a nonempty object')
        allowed = set(REGISTRATION_FIELDS) | {'canonical_block'}
        _require(set(registration) <= allowed, 'registration has unknown keys: '
                 + ', '.join(sorted(set(registration) - allowed)))
        for field, pattern in REGISTRATION_FIELDS.items():
            if field in registration:
                _require(type(registration[field]) is str and pattern.fullmatch(registration[field]) is not None,
                         f'registration.{field} is malformed')
        if 'canonical_block' in registration:
            value = registration['canonical_block']
            _require(type(value) is int and value >= 0, 'registration.canonical_block must be a nonnegative integer')
    return links


def check_source(document):
    binding_version(document)
    _require(set(document) == SOURCE_KEYS, 'source manifest must be the uncommissioned template '
             '(unexpected or missing top-level keys: '
             + ', '.join(sorted(set(document) ^ SOURCE_KEYS)) + ')')
    sources = document['sources']
    _require(type(sources) is dict and set(sources) <= SOURCE_SOURCES, 'source manifest carries non-public source records')
    trusted = document['integration_trusted_setup']
    _require(type(trusted) is dict and trusted.get('commissioned') is False,
             'source manifest is already commissioned; start from the uncommissioned template')
    _require(all(trusted.get(field) is None for field in TRUSTED_NULL_FIELDS),
             'source manifest already carries identity pins; start from the uncommissioned template')
    runtime = document['runtime']
    _require(type(runtime) is dict and runtime.get('native_runtime_identity') is None,
             'source manifest already carries a runtime identity')
    admitted = (sources.get('lease_execution_ta') or {}).get('admitted_caller_uuid')
    _require(type(admitted) is str and UUID.fullmatch(admitted) is not None,
             'source manifest names no Lease Execution TA UUID')
    return admitted


def build(source_raw, *, authority, evidence, policy_raw, workstation_profile, jetson_profile, runtime_raw,
          commissioning_raw):
    """The commissioned manifest bytes for these inputs (pure; no file access)."""
    document = parse_json(source_raw, 'source manifest')
    admitted = check_source(document)
    _check_ders(authority, evidence)
    values = parse_json(commissioning_raw, 'commissioning values')
    links = check_commissioning(values, admitted)
    fingerprint = check_policy(policy_raw, authority, evidence, values['ta_uuid'])
    profiles = {'jetson': jetson_profile, 'workstation': workstation_profile}
    for role in ROLES:
        check_dds_profile(profiles[role], links[role]['ipv4'], role)
    identity = check_runtime_metadata(parse_json(runtime_raw, 'runtime JSON'))

    trusted = document['integration_trusted_setup']
    trusted.update(
        commissioned=True,
        ta_command_public_der_sha256=digest(authority),
        controller_evidence_public_der_sha256=digest(evidence),
        policy_fingerprint_sha256=fingerprint,
        ta_uuid=values['ta_uuid'],
        receipt_issuer_uuid=values['receipt_issuer_uuid'],
        ta_binary_sha256=values['ta_binary_sha256'],
        receipt_issuer_certification={**values['receipt_issuer_certification'],
                                      'scope': 'site admission certificate; not a registration transaction'},
        status='Commissioned from the source template by ' + GENERATOR + '; public pins only.')
    runtime = document['runtime']
    runtime['physical_ethernet'] = links
    runtime['dds_profile_sha256'] = {role: digest(profiles[role]) for role in ROLES}
    runtime['native_runtime_identity'] = identity
    runtime['normal_world_images'] = {'jetson': values['jetson_coordinator_image_id'], 'workstation': None}
    runtime['normal_world_image_platforms'] = {'jetson': values['jetson_coordinator_image_platform'],
                                               'workstation': None}
    runtime['scope'] = ('Site-commissioned: native workstation controller and ARM64 coordinator image. '
                        'Physical Ethernet and DDS profiles are this installation\'s.')
    document['deployment_provenance'] = {
        'commissioning_values_sha256': digest(commissioning_raw),
        'generator': GENERATOR,
        'lease_policy_sha256': digest(policy_raw),
        'runtime_metadata_sha256': digest(runtime_raw),
        'source_manifest_sha256': digest(source_raw)}
    if 'registration' in values:
        document['site_registration'] = dict(values['registration'])
    document['status'] = ('Commissioned deployment manifest. Positive leased work is evidenced separately '
                          'by acceptance runs.')
    return json_bytes(document)


def generate(*, source_manifest, authority_der, evidence_der, policy, workstation_dds_profile, jetson_dds_profile,
             runtime_json, commissioning, output):
    output = Path(output)
    _require(not output.exists() and not output.is_symlink(), f'{output} already exists; refusing to overwrite')
    raw = build(_read(source_manifest, 'source manifest'),
                authority=_read(authority_der, 'authority.der'), evidence=_read(evidence_der, 'evidence.der'),
                policy_raw=_read(policy, 'policy'),
                workstation_profile=_read(workstation_dds_profile, 'workstation DDS profile'),
                jetson_profile=_read(jetson_dds_profile, 'jetson DDS profile'),
                runtime_raw=_read(runtime_json, 'runtime JSON'),
                commissioning_raw=_read(commissioning, 'commissioning values'))
    try:
        write_new(output, raw)
    except FileExistsError:
        raise ManifestError(f'{output} already exists; refusing to overwrite') from None
    output.chmod(0o644)
    return digest(raw)


# ------------------------------------------------------------------ check

def verify_document(raw, *, authority, evidence, policy_raw, workstation_profile, jetson_profile, runtime_raw=None,
                    remote_profile_sha256=None):
    """Check commissioned manifest bytes against the public inputs (pure; no scene import).

    A profile given as ``None`` is the other host's: its manifest pin must then
    equal ``remote_profile_sha256[role]`` (that host checks its own bytes).
    Returns the parsed document. Raises ManifestError on any mismatch."""
    document = parse_json(raw, 'deployment manifest')
    binding_version(document)
    keys = set(document)
    _require(GENERATED_KEYS <= keys and keys <= GENERATED_KEYS | OPTIONAL_GENERATED_KEYS,
             'deployment manifest has unexpected or missing top-level keys: '
             + ', '.join(sorted((keys ^ GENERATED_KEYS) - OPTIONAL_GENERATED_KEYS)))
    sources = document['sources']
    _require(type(sources) is dict and set(sources) <= SOURCE_SOURCES, 'deployment manifest carries non-public source records')
    trusted = document['integration_trusted_setup']
    _require(type(trusted) is dict and trusted.get('commissioned') is True, 'deployment manifest is not commissioned')
    _check_ders(authority, evidence)
    pins = {'ta_command_public_der_sha256': trusted.get('ta_command_public_der_sha256'),
            'controller_evidence_public_der_sha256': trusted.get('controller_evidence_public_der_sha256')}
    for field, value in pins.items():
        _require(type(value) is str and HEX64.fullmatch(value) is not None and value != '0' * 64,
                 'Trusted public identity pin not configured: ' + field)
    _require(pins['ta_command_public_der_sha256'] == digest(authority),
             'manifest ta_command_public_der_sha256 differs from authority.der')
    _require(pins['controller_evidence_public_der_sha256'] == digest(evidence),
             'manifest controller_evidence_public_der_sha256 differs from evidence.der')
    ta_uuid = trusted.get('ta_uuid')
    _require(type(ta_uuid) is str and UUID.fullmatch(ta_uuid) is not None, 'manifest ta_uuid is not configured')
    fingerprint = check_policy(policy_raw, authority, evidence, ta_uuid)
    _require(trusted.get('policy_fingerprint_sha256') == fingerprint,
             'manifest policy_fingerprint_sha256 differs from the policy descriptor')
    runtime = document['runtime']
    _require(type(runtime) is dict, 'manifest runtime block is missing')
    ethernet = runtime.get('physical_ethernet')
    _require(type(ethernet) is dict and set(ethernet) == set(ROLES), 'manifest physical_ethernet needs both roles')
    profiles = {'jetson': jetson_profile, 'workstation': workstation_profile}
    hashes = runtime.get('dds_profile_sha256')
    _require(type(hashes) is dict and set(hashes) == set(ROLES), 'manifest dds_profile_sha256 needs both roles')
    _require(any(profiles[role] is not None for role in ROLES), 'at least one DDS profile is required')
    for role in ROLES:
        link = check_ethernet(ethernet[role], role)
        if profiles[role] is None:
            pin = (remote_profile_sha256 or {}).get(role)
            _require(type(pin) is str and HEX64.fullmatch(pin) is not None, f'{role} DDS profile pin is required')
            _require(hashes[role] == pin, f'{role} DDS profile pin differs from the manifest pin')
            continue
        _require(hashes[role] == digest(profiles[role]), f'{role} DDS profile differs from the manifest pin')
        check_dds_profile(profiles[role], link['ipv4'], role)
    image = (runtime.get('normal_world_images') or {}).get('jetson')
    platform = (runtime.get('normal_world_image_platforms') or {}).get('jetson')
    _require(type(image) is str and IMAGE_ID.fullmatch(image) is not None, 'manifest coordinator image ID is malformed')
    _require(type(platform) is str and IMAGE_PLATFORM.fullmatch(platform) is not None,
             'manifest coordinator image platform must be linux/arm64')
    provenance = document['deployment_provenance']
    _require(type(provenance) is dict and set(provenance) == PROVENANCE_KEYS
             and provenance.get('generator') == GENERATOR, 'manifest deployment_provenance is malformed')
    for field in PROVENANCE_KEYS - {'generator'}:
        _hex64(provenance[field], 'deployment_provenance.' + field)
    _require(provenance['lease_policy_sha256'] == digest(policy_raw),
             'manifest was generated from a different policy file')
    if runtime_raw is not None:
        identity = check_runtime_metadata(parse_json(runtime_raw, 'runtime JSON'))
        recorded = runtime.get('native_runtime_identity')
        if recorded is not None:
            _require(recorded == identity, 'manifest native_runtime_identity differs from the runtime JSON')
        _require(provenance['runtime_metadata_sha256'] == digest(runtime_raw),
                 'manifest was generated from a different runtime JSON')
    return document


def verify_deployment_manifest(manifest, *, policy, authority_der, evidence_der, workstation_dds_profile,
                               jetson_dds_profile, runtime_json=None, expected_sha256=None,
                               source_manifest=None, commissioning=None):
    """Check a commissioned manifest file against its public inputs, without importing the scene.

    With ``source_manifest`` and ``commissioning`` (and ``runtime_json``) the
    manifest must also equal its byte-exact regeneration, which covers the
    informational and prose fields too. Returns ``{'sha256', 'document',
    'policy_fingerprint'}``; raises ManifestError."""
    raw = _read(manifest, 'deployment manifest')
    sha = digest(raw)
    if expected_sha256 is not None:
        _require(sha == expected_sha256, f'deployment manifest SHA-256 {sha} differs from the pin {expected_sha256}')
    inputs = {'authority': _read(authority_der, 'authority.der'), 'evidence': _read(evidence_der, 'evidence.der'),
              'policy_raw': _read(policy, 'policy'),
              'workstation_profile': _read(workstation_dds_profile, 'workstation DDS profile'),
              'jetson_profile': _read(jetson_dds_profile, 'jetson DDS profile'),
              'runtime_raw': None if runtime_json is None else _read(runtime_json, 'runtime JSON')}
    document = verify_document(raw, **inputs)
    if source_manifest is not None or commissioning is not None:
        _require(source_manifest is not None and commissioning is not None and runtime_json is not None,
                 'regeneration needs the source manifest, commissioning values and runtime JSON together')
        regenerated = build(_read(source_manifest, 'source manifest'),
                            commissioning_raw=_read(commissioning, 'commissioning values'), **inputs)
        _require(regenerated == raw, 'deployment manifest differs from its regeneration from the given inputs')
    # The consumers' own pin reader must agree with what was checked above.
    try:
        consumer = trusted_identity_pins(manifest)
    except ValueError as e:
        raise ManifestError(str(e)) from None
    _require(consumer == {k: document['integration_trusted_setup'][k] for k in consumer},
             'deployment manifest changed while it was checked')
    return {'sha256': sha, 'document': document,
            'policy_fingerprint': document['integration_trusted_setup']['policy_fingerprint_sha256']}


# ------------------------------------------------------------------ CLI

_COMMON = ('authority-der', 'evidence-der', 'policy', 'workstation-dds-profile', 'jetson-dds-profile')


def _generate_parser():
    parser = argparse.ArgumentParser(prog='deployment_manifest generate', description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--source-manifest', default=str(MANIFEST))
    for name in _COMMON + ('runtime-json', 'commissioning', 'output'):
        parser.add_argument('--' + name, required=True)
    return parser


def _check_parser():
    parser = argparse.ArgumentParser(prog='deployment_manifest --check', description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--check', required=True, metavar='MANIFEST')
    for name in _COMMON:
        parser.add_argument('--' + name, required=True)
    parser.add_argument('--runtime-json')
    parser.add_argument('--expected-sha256')
    parser.add_argument('--source-manifest', help='with --commissioning: require byte-exact regeneration')
    parser.add_argument('--commissioning')
    return parser


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    try:
        if argv[:1] == ['generate']:
            a = _generate_parser().parse_args(argv[1:])
            print(generate(source_manifest=a.source_manifest, authority_der=a.authority_der,
                           evidence_der=a.evidence_der, policy=a.policy,
                           workstation_dds_profile=a.workstation_dds_profile,
                           jetson_dds_profile=a.jetson_dds_profile, runtime_json=a.runtime_json,
                           commissioning=a.commissioning, output=a.output))
            return 0
        if any(arg == '--check' or arg.startswith('--check=') for arg in argv):
            a = _check_parser().parse_args(argv)
            result = verify_deployment_manifest(
                a.check, policy=a.policy, authority_der=a.authority_der, evidence_der=a.evidence_der,
                workstation_dds_profile=a.workstation_dds_profile, jetson_dds_profile=a.jetson_dds_profile,
                runtime_json=a.runtime_json, expected_sha256=a.expected_sha256,
                source_manifest=a.source_manifest, commissioning=a.commissioning)
            print('PRC_DEPLOYMENT_MANIFEST_OK', result['sha256'])
            return 0
    except ValueError as e:
        print('ERROR:', e, file=sys.stderr)
        return 1
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == '__main__':
    raise SystemExit(main())
