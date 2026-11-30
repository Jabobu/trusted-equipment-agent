// Static imports in the v6 SDK include browser execution helpers even in a
// native process. Satisfy linking while rejecting every attempted call.
function unavailable() { throw new Error('Noir WASM calls are disabled in native Aztec actors'); }
export default unavailable;
// AVM reverts carry a selector. The PXE already located the public function's
// artifact from the failing frame. Reading its static message needs no VM.
export function abiDecodeError(abi, payload) {
    const table = abi?.error_types;
    if (abi?.abi_version !== 1 || !table || !Object.hasOwn(table, payload?.selector)) {
        throw new Error('Unknown Noir assertion selector');
    }
    const entry = table[payload.selector];
    if (entry.error_kind !== 'string' || typeof entry.string !== 'string') {
        throw new Error('No static diagnostic for this Noir assertion');
    }
    return entry.string;
}
export {
    unavailable as abiDecode, unavailable as abiEncode,
    unavailable as compressWitnessStack, unavailable as decompressWitness, unavailable as deserializeWitness,
    unavailable as deserializeWitnessStack, unavailable as serializeWitness, unavailable as executeCircuit,
    unavailable as executeCircuitWithReturnWitness, unavailable as executeProgram, unavailable as blake2s256,
    unavailable as ecdsa_secp256r1_verify, unavailable as ecdsa_secp256k1_verify,
    unavailable as xor, unavailable as and,
};
