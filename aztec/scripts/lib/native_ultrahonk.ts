/** The baseline external-proof route: ZK UltraHonk, recursive verifier type 6. */
import { assertNativeWasmGuard } from './native_witness.js';
import { UltraHonkBackend, type UltraHonkBackendOptions } from '@aztec-foundation/bb.js';
export const NATIVE_ULTRAHONK_PROOF_FIELDS = 458;
export const NATIVE_ULTRAHONK_VK_FIELDS = 115;
export const NATIVE_ULTRAHONK_PROOF_TYPE = 6;

function requireZkRecursive(options?: UltraHonkBackendOptions) {
    assertNativeWasmGuard();
    if (options?.verifierTarget !== 'noir-recursive' ||
        options.keccak || options.keccakZK || options.starknet || options.starknetZK) {
        throw new Error('external lease proofs require ZK noir-recursive UltraHonk (proof type 6)');
    }
}

export class NativeUltraHonkBackend extends UltraHonkBackend {
    override async generateProof(witness: Uint8Array, options?: UltraHonkBackendOptions) {
        requireZkRecursive(options);
        const proof = await super.generateProof(witness, options);
        if (proof.proof.length !== NATIVE_ULTRAHONK_PROOF_FIELDS * 32) {
            throw new Error(`v6 ZK UltraHonk proof must contain ${NATIVE_ULTRAHONK_PROOF_FIELDS} fields, got ${proof.proof.length / 32}`);
        }
        return proof;
    }
    override async generateRecursiveProofArtifacts(proof: Uint8Array, count: number, options?: UltraHonkBackendOptions) {
        requireZkRecursive(options);
        const artifacts = await super.generateRecursiveProofArtifacts(proof, count, options);
        if (artifacts.vkAsFields.length !== NATIVE_ULTRAHONK_VK_FIELDS) {
            throw new Error(`v6 ZK UltraHonk VK must contain ${NATIVE_ULTRAHONK_VK_FIELDS} fields, got ${artifacts.vkAsFields.length}`);
        }
        return artifacts;
    }
}
