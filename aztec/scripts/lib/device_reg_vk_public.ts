import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';

import { Fr } from '@aztec-labs/aztec.js/fields';

import { hashVK } from './vk_whitelist_tree.js';

export const DEVICE_REG_VK_SCHEMA = 'device_reg_vk_public/v2';
export const DEVICE_REG_VERIFIER_TARGET = 'noir-recursive';
export const DEVICE_REG_PUBLIC_INPUT_COUNT = 8;
export const DEVICE_REG_VK_FIELD_COUNT = 115;

const EXACT_KEYS = [
    'schema_version',
    'circuit',
    'circuit_sha256',
    'verifier_target',
    'public_input_count',
    'vk_hash',
    'vk_as_fields',
] as const;
const FIELD_PATTERN = /^0x[0-9a-f]{64}$/;

export interface DeviceRegVkPublic {
    schema_version: typeof DEVICE_REG_VK_SCHEMA;
    circuit: 'device_reg';
    circuit_sha256: string;
    verifier_target: typeof DEVICE_REG_VERIFIER_TARGET;
    public_input_count: typeof DEVICE_REG_PUBLIC_INPUT_COUNT;
    vk_hash: string;
    vk_as_fields: string[];
}

export interface DeviceRegVkValidationOptions {
    expectedSha256?: string;
    circuitPath?: string;
}

export function validateDeviceRegVkPublicShape(value: unknown): DeviceRegVkPublic {
    if (!isPlainObject(value)) {
        throw new Error('public device_reg VK artifact must be a JSON object');
    }
    const keys = Object.keys(value).sort();
    const expectedKeys = [...EXACT_KEYS].sort();
    if (keys.length !== expectedKeys.length || keys.some((key, index) => key !== expectedKeys[index])) {
        throw new Error('public device_reg VK artifact must contain only the schema allowlist');
    }
    if (value.schema_version !== DEVICE_REG_VK_SCHEMA) {
        throw new Error(`public device_reg VK schema must be ${DEVICE_REG_VK_SCHEMA}`);
    }
    if (value.circuit !== 'device_reg') {
        throw new Error('public device_reg VK circuit must be device_reg');
    }
    const circuitSha256 = requireSha256(value.circuit_sha256, 'circuit_sha256');
    if (value.verifier_target !== DEVICE_REG_VERIFIER_TARGET) {
        throw new Error(
            `public device_reg VK verifier_target must be ${DEVICE_REG_VERIFIER_TARGET}`,
        );
    }
    if (value.public_input_count !== DEVICE_REG_PUBLIC_INPUT_COUNT) {
        throw new Error(
            `public device_reg VK public_input_count must be ${DEVICE_REG_PUBLIC_INPUT_COUNT}`,
        );
    }
    if (!Array.isArray(value.vk_as_fields) || value.vk_as_fields.length !== DEVICE_REG_VK_FIELD_COUNT) {
        throw new Error(
            `public device_reg VK must contain ${DEVICE_REG_VK_FIELD_COUNT} VK fields`,
        );
    }
    const vkHash = requireField(value.vk_hash, 'vk_hash');
    const vkAsFields = value.vk_as_fields.map((field, index) =>
        requireField(field, `vk_as_fields[${index}]`),
    );
    return {
        schema_version: DEVICE_REG_VK_SCHEMA,
        circuit: 'device_reg',
        circuit_sha256: circuitSha256,
        verifier_target: DEVICE_REG_VERIFIER_TARGET,
        public_input_count: DEVICE_REG_PUBLIC_INPUT_COUNT,
        vk_hash: vkHash,
        vk_as_fields: vkAsFields,
    };
}

export async function loadAndValidateDeviceRegVkPublic(
    artifactPath: string,
    options: DeviceRegVkValidationOptions = {},
): Promise<DeviceRegVkPublic> {
    const encoded = readFileSync(artifactPath);
    if (options.expectedSha256 !== undefined) {
        const expected = options.expectedSha256.toLowerCase();
        if (!/^[0-9a-f]{64}$/.test(expected)) {
            throw new Error('expected public device_reg VK SHA-256 must be 64 lowercase hex characters');
        }
        const actual = createHash('sha256').update(encoded).digest('hex');
        if (actual !== expected) {
            throw new Error(`public device_reg VK SHA-256 mismatch: expected ${expected}, got ${actual}`);
        }
    }

    const artifact = validateDeviceRegVkPublicShape(JSON.parse(encoded.toString('utf-8')));
    if (options.circuitPath !== undefined) {
        const circuitEncoded = readFileSync(options.circuitPath);
        const circuitSha256 = createHash('sha256').update(circuitEncoded).digest('hex');
        if (circuitSha256 !== artifact.circuit_sha256) {
            throw new Error(
                `compiled device_reg SHA-256 mismatch: artifact=${artifact.circuit_sha256}, circuit=${circuitSha256}`,
            );
        }
        const circuit = JSON.parse(circuitEncoded.toString('utf-8')) as unknown;
        const count = readCircuitPublicInputCount(circuit);
        if (count !== artifact.public_input_count) {
            throw new Error(
                `compiled device_reg public-input count mismatch: circuit=${count}, artifact=${artifact.public_input_count}`,
            );
        }
    }

    const fields = artifact.vk_as_fields.map(field => Fr.fromString(field));
    const computed = await hashVK(fields);
    if (!computed.equals(Fr.fromString(artifact.vk_hash))) {
        throw new Error(
            `public device_reg VK hash mismatch: artifact=${artifact.vk_hash}, computed=${computed.toString()}`,
        );
    }
    return artifact;
}

function readCircuitPublicInputCount(value: unknown): number {
    if (!isPlainObject(value) || !isPlainObject(value.abi)) {
        throw new Error('compiled device_reg artifact is missing abi');
    }
    const returnType = value.abi.return_type;
    if (!isPlainObject(returnType) || returnType.visibility !== 'public') {
        throw new Error('compiled device_reg return type must be public');
    }
    const abiType = returnType.abi_type;
    if (!isPlainObject(abiType) || abiType.kind !== 'tuple' || !Array.isArray(abiType.fields)) {
        throw new Error('compiled device_reg public return type must be a tuple');
    }
    if (abiType.fields.some(field => !isPlainObject(field) || field.kind !== 'field')) {
        throw new Error('compiled device_reg public return tuple must contain only fields');
    }
    return abiType.fields.length;
}

function requireField(value: unknown, label: string): string {
    if (typeof value !== 'string' || !FIELD_PATTERN.test(value)) {
        throw new Error(`${label} must be a 32-byte lowercase 0x field`);
    }
    Fr.fromString(value);
    return value;
}

function requireSha256(value: unknown, label: string): string {
    if (typeof value !== 'string' || !/^[0-9a-f]{64}$/.test(value)) {
        throw new Error(`${label} must be 64 lowercase hex characters`);
    }
    return value;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
    return typeof value === 'object' && value !== null && !Array.isArray(value);
}
