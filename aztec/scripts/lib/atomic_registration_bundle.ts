/** Exact parser and proof-binding check for atomic registration bundle v1. */

import { Fr } from '@aztec-labs/aztec.js/fields';

export interface AtomicDeviceRegProof {
    vkAsFields: string[];
    vkHash: string;
    proofAsFields: string[];
    publicInputs: string[];
}

export interface AtomicRegistrationBundleV1 {
    schema_version: 'atomic_device_registration_bundle/v1';
    generated_at: string;
    device_admission_certificate_id: string;
    device_id: string;
    attestation_key_id: string;
    admission_authority_key_hash: string;
    hardware_profile_id: string;
    firmware_profile_id: string;
    attestation_profile_id: string;
    verification_policy_id: string;
    ta_shdr_measurement: string;
    ta_runtime_measurement: string;
    tee_runtime_measurement: string;
    registered_cell_leaf: string;
    registration_nullifier: string;
    admission_profile_commitment: string;
    cell_commitment: string;
    chain_context: string;
    registry_address: string;
    cell_operator_address: string;
    commitment_epoch: string;
    cell_commitment_statement_hash: string;
    deviceRegProof: AtomicDeviceRegProof;
}

export interface RegistrationProofBindingContext {
    registered_cell_leaf: unknown;
    registration_nullifier: unknown;
    admission_authority_key_hash: unknown;
    admission_profile_commitment: unknown;
    chain_context: unknown;
    registry_address_field: unknown;
    cell_operator_address_field: unknown;
}

const BUNDLE_KEYS = [
    'schema_version', 'generated_at', 'device_admission_certificate_id', 'device_id',
    'attestation_key_id', 'admission_authority_key_hash', 'hardware_profile_id',
    'firmware_profile_id', 'attestation_profile_id', 'verification_policy_id',
    'ta_shdr_measurement', 'ta_runtime_measurement', 'tee_runtime_measurement',
    'registered_cell_leaf', 'registration_nullifier', 'admission_profile_commitment',
    'cell_commitment', 'chain_context', 'registry_address', 'cell_operator_address',
    'commitment_epoch', 'cell_commitment_statement_hash', 'deviceRegProof',
] as const;

const PROOF_KEYS = ['vkAsFields', 'vkHash', 'proofAsFields', 'publicInputs'] as const;
const HASH64 = /^[0-9a-f]{64}$/;

function plain(value: unknown): value is Record<string, unknown> {
    return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function exactKeys(
    value: Record<string, unknown>,
    expected: readonly string[],
    label: string,
): void {
    const actual = Object.keys(value).sort();
    const wanted = [...expected].sort();
    if (actual.length !== wanted.length || actual.some((key, index) => key !== wanted[index])) {
        throw new Error(`${label} keys mismatch`);
    }
}

function stringValue(value: unknown, label: string): string {
    if (typeof value !== 'string' || value.length === 0) {
        throw new Error(`missing ${label}`);
    }
    return value;
}

function stringArray(value: unknown, label: string, length?: number): string[] {
    if (!Array.isArray(value) ||
        (length !== undefined && value.length !== length) ||
        value.some(item => typeof item !== 'string' || item.length === 0)) {
        throw new Error(`${label} must be an array${length === undefined ? '' : ` of ${length} fields`}`);
    }
    return value as string[];
}

export function parseAtomicRegistrationBundle(value: unknown): AtomicRegistrationBundleV1 {
    if (!plain(value)) throw new Error('registration bundle must be an object');
    exactKeys(value, BUNDLE_KEYS, 'registration bundle');
    if (value.schema_version !== 'atomic_device_registration_bundle/v1') {
        throw new Error('atomic registration bundle schema mismatch');
    }
    if (!plain(value.deviceRegProof)) throw new Error('registration bundle proof missing');
    exactKeys(value.deviceRegProof, PROOF_KEYS, 'registration bundle proof');

    const proof: AtomicDeviceRegProof = {
        vkAsFields: stringArray(value.deviceRegProof.vkAsFields, 'bundle VK fields'),
        vkHash: stringValue(value.deviceRegProof.vkHash, 'bundle VK hash'),
        proofAsFields: stringArray(value.deviceRegProof.proofAsFields, 'bundle proof fields'),
        publicInputs: stringArray(value.deviceRegProof.publicInputs, 'bundle public inputs', 8),
    };
    const statementHash = stringValue(
        value.cell_commitment_statement_hash,
        'bundle.cell_commitment_statement_hash',
    );
    if (!HASH64.test(statementHash)) {
        throw new Error('bundle.cell_commitment_statement_hash must be lowercase SHA-256 hex');
    }

    const parsed: Record<string, unknown> = { ...value, deviceRegProof: proof };
    for (const key of BUNDLE_KEYS) {
        if (key !== 'deviceRegProof') parsed[key] = stringValue(value[key], `bundle.${key}`);
    }
    return parsed as unknown as AtomicRegistrationBundleV1;
}

export function assertAtomicRegistrationProofBindings(
    bundle: AtomicRegistrationBundleV1,
    context: RegistrationProofBindingContext,
): void {
    const bundleFields = [
        bundle.registered_cell_leaf,
        bundle.registration_nullifier,
        bundle.admission_authority_key_hash,
        bundle.admission_profile_commitment,
        bundle.cell_commitment,
        bundle.chain_context,
        bundle.registry_address,
        bundle.cell_operator_address,
    ];
    const contextFields = [
        context.registered_cell_leaf,
        context.registration_nullifier,
        context.admission_authority_key_hash,
        context.admission_profile_commitment,
        undefined,
        context.chain_context,
        context.registry_address_field,
        context.cell_operator_address_field,
    ];
    for (let index = 0; index < 8; index++) {
        const proofField = Fr.fromString(bundle.deviceRegProof.publicInputs[index]);
        if (!proofField.equals(Fr.fromString(bundleFields[index]))) {
            throw new Error(`device_reg public_inputs[${index}] differs from registration bundle`);
        }
        const contextField = contextFields[index];
        if (contextField === undefined) continue;
        if (!proofField.equals(Fr.fromString(String(contextField)))) {
            throw new Error(`device_reg public_inputs[${index}] differs from registration context`);
        }
    }
}
