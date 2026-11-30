import { Fr } from '@aztec-labs/aztec.js/fields';

export interface RegistryDeploymentFields {
    admissionAuthorityKeyHash: Fr;
    deviceRegVkHash: Fr;
    hardwareProfileId: Fr;
    firmwareProfileId: Fr;
    attestationProfileId: Fr;
    verificationPolicyId: Fr;
    chainContext: Fr;
}

/**
 * Decode the Registry constructor pins written by distributed registration.
 *
 * Keep this handoff centralized: close/finalize and zero-work recovery deploy
 * throwaway Registry instances to advance blocks, and those deploys must use
 * the same atomic-v1 field names and encodings as registration.
 */
export function registryDeploymentFieldsFromManifest(
    manifest: Record<string, unknown>,
): RegistryDeploymentFields {
    const registry = manifest.registry;
    if (registry === null || typeof registry !== 'object' || Array.isArray(registry)) {
        throw new Error('manifest.registry is missing');
    }
    const fields = registry as Record<string, unknown>;
    const requiredField = (name: string): Fr => {
        const value = fields[name];
        if (typeof value !== 'string' || !/^[0-9a-f]{64}$/.test(value)) {
            throw new Error(`manifest.registry.${name} must be a canonical 32-byte lowercase hex field`);
        }
        return Fr.fromString(`0x${value}`);
    };

    return {
        admissionAuthorityKeyHash: requiredField('admission_authority_key_hash'),
        deviceRegVkHash: requiredField('device_reg_vk_hash'),
        hardwareProfileId: requiredField('hardware_profile_id'),
        firmwareProfileId: requiredField('firmware_profile_id'),
        attestationProfileId: requiredField('attestation_profile_id'),
        verificationPolicyId: requiredField('verification_policy_id'),
        chainContext: requiredField('chain_context'),
    };
}
