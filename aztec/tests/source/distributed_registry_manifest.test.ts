import { Fr } from '@aztec-labs/aztec.js/fields';
import { describe, expect, test } from 'vitest';

import { registryDeploymentFieldsFromManifest } from '../../scripts/lib/distributed_registry_manifest.js';

const hexField = (value: bigint): string => value.toString(16).padStart(64, '0');

function registrationManifestRegistry(): Record<string, string> {
    return {
        admission_authority_key_hash: hexField(1n),
        device_reg_vk_hash: hexField(2n),
        hardware_profile_id: hexField(3n),
        firmware_profile_id: hexField(4n),
        attestation_profile_id: hexField(5n),
        verification_policy_id: hexField(6n),
        chain_context: hexField(7n),
    };
}

describe('distributed Registry manifest handoff', () => {
    test('decodes the exact atomic-v1 fields emitted by registration', () => {
        const decoded = registryDeploymentFieldsFromManifest({
            registry: registrationManifestRegistry(),
        });

        expect(decoded.admissionAuthorityKeyHash).toEqual(new Fr(1n));
        expect(decoded.deviceRegVkHash).toEqual(new Fr(2n));
        expect(decoded.hardwareProfileId).toEqual(new Fr(3n));
        expect(decoded.firmwareProfileId).toEqual(new Fr(4n));
        expect(decoded.attestationProfileId).toEqual(new Fr(5n));
        expect(decoded.verificationPolicyId).toEqual(new Fr(6n));
        expect(decoded.chainContext).toEqual(new Fr(7n));
    });

    test('rejects an old-only Registry manifest', () => {
        const registry = registrationManifestRegistry();
        delete registry.admission_authority_key_hash;
        delete registry.verification_policy_id;
        registry.oem_ca_pubkey_hash = hexField(1n);
        registry.verification_policy_id_v0 = hexField(6n);

        expect(() => registryDeploymentFieldsFromManifest({ registry }))
            .toThrow('manifest.registry.admission_authority_key_hash');
    });

    test('rejects missing or non-canonical field encodings', () => {
        expect(() => registryDeploymentFieldsFromManifest({}))
            .toThrow('manifest.registry is missing');
        expect(() => registryDeploymentFieldsFromManifest({
            registry: {
                ...registrationManifestRegistry(),
                chain_context: '7',
            },
        })).toThrow('manifest.registry.chain_context must be a canonical 32-byte lowercase hex field');
        expect(() => registryDeploymentFieldsFromManifest({
            registry: {
                ...registrationManifestRegistry(),
                chain_context: `0x${hexField(7n)}`,
            },
        })).toThrow('manifest.registry.chain_context must be a canonical 32-byte lowercase hex field');
        expect(() => registryDeploymentFieldsFromManifest({
            registry: {
                ...registrationManifestRegistry(),
                chain_context: hexField(0xabn).toUpperCase(),
            },
        })).toThrow('manifest.registry.chain_context must be a canonical 32-byte lowercase hex field');
    });
});
