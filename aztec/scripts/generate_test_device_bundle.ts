/** Generate the single atomic registration fixture and public device_reg VK. */

import { BackendType } from '@aztec-foundation/bb.js';
import { Fr } from '@aztec-labs/aztec.js/fields';
import { createHash, createPublicKey } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { exit } from 'node:process';

import {
    createAtomicRegistrationFixtureMaterial,
    proveAtomicRegistrationFixture,
} from './lib/atomic_registration_fixture.js';
import { computeAttestationKeyId } from './lib/platform_attestation.js';

const CIRCUIT_PATH = 'circuit/target/device_reg.json';
const BUNDLE_PATH = 'data/test_device_bundle.json';
const VK_PATH = 'data/device_reg_vk_public.json';

async function main(argv = process.argv.slice(2)) {
    if (argv.includes('--help') || argv.includes('-h')) {
        console.log('Usage: scripts/run_tsx_aztec_runtime.sh scripts/generate_test_device_bundle.ts');
        return;
    }
    if (argv.length !== 0) throw new Error(`unknown argument: ${argv[0]}`);
    const material = createAtomicRegistrationFixtureMaterial();
    const fixture = await proveAtomicRegistrationFixture({
        material,
        chainContext: new Fr(31337n),
        registryAddress: new Fr(0x5245474953545259n),
        cellOperatorAddress: new Fr(0x43454c4cn),
        circuitPath: CIRCUIT_PATH,
        threads: 1,
        backend: BackendType.NativeUnixSocket,
    });
    const attestationPrivate = createPublicKey(material.attestationPrivateKeyPem)
        .export({ format: 'jwk' });
    const attestationPublicKey = Buffer.concat([
        Buffer.from(attestationPrivate.x!, 'base64url'),
        Buffer.from(attestationPrivate.y!, 'base64url'),
    ]);
    const bundle = {
        schemaVersion: 'atomic-test-device-bundle/v1',
        nativeProving: fixture.nativeProving,
        profile: 'platform-attestation-v1-test-fixture',
        deviceIdHex: material.deviceIdHex,
        attestationKeyIdHex: computeAttestationKeyId(attestationPublicKey).toString('hex'),
        attestationPrivateKeyPem: material.attestationPrivateKeyPem,
        admissionAuthorityKeyHash: fixture.admissionAuthorityKeyHash,
        taShdrMeasurementHex: material.taShdrMeasurementHex,
        taRuntimeMeasurementHex: material.taRuntimeMeasurementHex,
        teeRuntimeMeasurementHex: material.teeRuntimeMeasurementHex,
        hardwareProfileId: fixture.hardwareProfileId,
        firmwareProfileId: fixture.firmwareProfileId,
        attestationProfileId: fixture.attestationProfileId,
        verificationPolicyId: fixture.verificationPolicyId,
        admissionProfileCommitment: fixture.admissionProfileCommitment,
        registeredCellLeaf: fixture.registeredCellLeaf,
        registrationNullifier: fixture.registrationNullifier,
        cellCommitment: fixture.cellCommitment,
        commitmentEpoch: fixture.commitmentEpoch,
        chainContext: fixture.chainContext,
        registryAddress: fixture.registryAddress,
        cellOperatorAddress: fixture.cellOperatorAddress,
        cellCommitmentStatementHash: fixture.statementHash,
        certificate: fixture.certificate,
        atomicRegistrationFixture: material,
        deviceRegProof: fixture.proof,
    };
    const circuitBytes = readFileSync(CIRCUIT_PATH);
    const vkArtifact = {
        schema_version: 'device_reg_vk_public/v2',
        circuit: 'device_reg',
        circuit_sha256: createHash('sha256').update(circuitBytes).digest('hex'),
        verifier_target: 'noir-recursive',
        public_input_count: 8,
        vk_hash: fixture.proof.vkHash,
        vk_as_fields: fixture.proof.vkAsFields,
    };
    mkdirSync('data', { recursive: true });
    writeFileSync(BUNDLE_PATH, `${JSON.stringify(bundle, null, 2)}\n`);
    writeFileSync(VK_PATH, `${JSON.stringify(vkArtifact, null, 2)}\n`);
    console.log('ATOMIC_TEST_DEVICE_BUNDLE_READY');
    console.log(`BUNDLE=${BUNDLE_PATH}`);
    console.log(`VK=${VK_PATH}`);
    console.log(`PUBLIC_INPUTS=${fixture.proof.publicInputs.length}`);
}

main().catch(error => {
    console.error('Error:', error);
    exit(1);
});
