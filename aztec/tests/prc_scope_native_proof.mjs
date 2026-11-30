// Offline compatibility probe. All keys and attestation data are disposable test fixtures.
import assert from 'node:assert/strict';
import { createHash, createECDH, createPrivateKey, createPublicKey, sign } from 'node:crypto';
import { writeFileSync, readFileSync } from 'node:fs';
import { Fr } from '@aztec-labs/aztec.js/fields';
import { buildGoldenHeavyOpenPackage } from '../scripts/lib/accept_and_open_builder.ts';
import { buildAcceptAndOpenInputs, buildAcceptAndOpenProof } from '../scripts/generate_accept_and_open_proof.ts';
import { NativeNoir, assertNativeWasmGuard } from '../scripts/lib/native_witness.ts';
import { benchmarkRuntimeMetadata } from '../scripts/lib/proving_backend.ts';
import { digest, prcRulesCid, validateSignedAgreement, prcProfileTranscript } from '../scripts/lib/prc_lease.ts';
import { buildLiveAcceptAndOpenPackage, receipt0HashFieldBytes } from '../apps/cell/live_accept_and_open_builder.ts';
import { openingAuthorizationDigest } from '../scripts/lib/atomic_attestation_protocol.ts';
import { OFF_CLIENT_COSIG, OFF_JETSON_SIG, signReceipt, cosignReceipt } from '../scripts/lib/utils.ts';
import { dirname, join } from 'node:path';
assertNativeWasmGuard();
assert.throws(() => new WebAssembly.Module(new Uint8Array()), /WebAssembly execution is disabled/);
if (process.argv.length !== 4) {
    throw new Error('usage: prc_scope_native_proof.mjs EMULATED_RECEIPT_JSON FRESH_OUTPUT_JSON');
}
function keypair(scalar) {
    const ecdh = createECDH('prime256v1');
    const d = Buffer.alloc(32);
    d.writeUInt32BE(scalar, 28);
    ecdh.setPrivateKey(d);
    const xy = ecdh.getPublicKey(null, 'uncompressed').subarray(1);
    const privateKey = createPrivateKey({
        key: {
            kty: 'EC',
            crv: 'P-256',
            x: xy.subarray(0, 32).toString('base64url'),
            y: xy.subarray(32).toString('base64url'),
            d: d.toString('base64url')
        },
        format: 'jwk'
    });
    return {
        privateKey,
        publicKey: createPublicKey(privateKey),
        pubkeyX: xy.subarray(0, 32),
        pubkeyY: xy.subarray(32)
    };
}
const fixture = JSON.parse(readFileSync(process.argv[2], 'utf8'));
const client = keypair(fixture.customer_private_scalar);
const issuer = keypair(fixture.issuer_private_scalar);
const dealId = Fr.fromBuffer(Buffer.from(fixture.job_id, 'hex'));
const xy = Buffer.concat([client.pubkeyX, client.pubkeyY]);
const policy = Buffer.from(fixture.policy_fingerprint, 'hex');
const body = Buffer.from(fixture.agreement_hex, 'hex');
const signed = Buffer.concat([body, Buffer.from(fixture.agreement_signature_hex, 'hex')]);
validateSignedAgreement(signed, dealId.toBuffer(), xy, policy, 3);
assert.throws(() => validateSignedAgreement(signed, dealId.toBuffer(), xy, policy, 1));
const originalRules = new Fr(9n);
const rules = Fr.fromBuffer(prcRulesCid(originalRules.toBuffer(), body));
const receipt = Buffer.from(fixture.receipt0_hex, 'hex');
assert.equal(receipt.subarray(101, 133).toString('hex'), digest(body).toString('hex'));
const golden = await buildGoldenHeavyOpenPackage({
    dealId,
    rulesCid: rules,
    clientEcdsaKey: client,
    jetsonEcdsaKey: issuer,
    receipt0Bytes: receipt
});
const dir = dirname(process.argv[3]);
const hex = b => Buffer.from(b).toString('hex');
const field = v => v.toString();
const profileSig = sign('sha256', prcProfileTranscript(dealId.toBuffer(), golden.dealTermsCommitment.toBuffer()), {
    key: client.privateKey,
    dsaEncoding: 'ieee-p1363'
});
const order = BigInt('0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551');
const sv = BigInt('0x' + hex(profileSig.subarray(32)));
if (sv > order / 2n)
    Buffer.from((order - sv).toString(16).padStart(64, '0'), 'hex').copy(profileSig, 32);
const manifest = {
    execution_profile: 'prc_lease_v1',
    parties: {
        cell_address: golden.cellAddress.toString(),
        client_address: golden.clientAddress.toString()
    },
    deployed: {
        token_address: golden.tokenAddress.toString()
    },
    deal_terms: {
        rules_cid: field(rules),
        escrow_amount: field(golden.escrowAmount),
        max_transitions: field(golden.maxTransitions)
    }
};
const state = {
    cell_commitment: field(golden.cellCommitment),
    commitment_epoch: String(golden.commitmentEpoch)
};
const device = golden.testDevice;
const bundle = {
    schema_version: 'atomic_device_registration_bundle/v1',
    admission_authority_key_hash: field(device.admissionAuthorityKeyHash),
    device_id: hex(device.deviceId),
    attestation_key_id: hex(device.attestationKeyId),
    ta_shdr_measurement: hex(device.taShdrMeasurement),
    ta_runtime_measurement: hex(device.taRuntimeMeasurement),
    tee_runtime_measurement: hex(device.teeRuntimeMeasurement)
};
const opening = {
    schema_version: 'distributed_comms_v2',
    message_type: 'OpeningPackage',
    run_id: 'prc-lease-scope-emulated',
    deal_id: field(dealId),
    opening_request_hex: hex(golden.openingRequest),
    opening_request_hash: hex(golden.openingRequestHash),
    cell_commitment_statement_hex: hex(golden.commitmentStatement),
    cell_commitment_statement_signature_hex: hex(golden.commitmentStatementSignature),
    availability_epoch_snapshot: field(golden.availabilityEpochSnapshot),
    platform_attestation_evidence_hex: hex(golden.attestationEvidence),
    registry_root: field(golden.registryRoot),
    registered_cell_leaf: field(golden.registeredCellLeaf),
    admission_profile_commitment: field(golden.admissionProfileCommitment),
    cell_commitment: field(golden.cellCommitment),
    commitment_epoch: String(golden.commitmentEpoch),
    session_receipt_key_hash: field(golden.sessionReceiptKeyHash),
    device_binding_commitment: field(golden.deviceBindingCommitment),
    platform_evidence_hash: hex(digest(golden.attestationEvidence)),
    cell_commitment_statement_hash: hex(digest(golden.commitmentStatement))
};
const authorization = {
    schema_version: 'distributed_comms_v2',
    message_type: 'OpeningAuthorization',
    run_id: opening.run_id,
    deal_id: field(dealId),
    opening_authorization_hex: hex(golden.openingAuthorization),
    client_authorization_signature: hex(golden.openingAuthSignature),
    opening_authorization_digest: hex(openingAuthorizationDigest(golden.openingAuthorization)),
    opening_authorization_commitment: field(golden.openingAuthorizationHash),
    registry_merkle_path_json: JSON.stringify(golden.registryMerklePath.map(field)),
    registry_merkle_index_bits_json: JSON.stringify(golden.registryMerkleIndexBits),
    deal_terms_commitment: field(golden.dealTermsCommitment),
    execution_profile: 'prc_lease_v1',
    execution_profile_signature: hex(profileSig)
};
const ready = r => ({
    receipt_0_hex: hex(r),
    receipt_0_hash: hex(receipt0HashFieldBytes(r)),
    client_cosig: hex(r.subarray(OFF_CLIENT_COSIG, OFF_CLIENT_COSIG + 64)),
    client_authorization_pubkey: hex(xy)
});
const terms = {
    schema_version: 'prc_lease_terms_v1',
    signed_agreement_hex: hex(signed),
    policy_fingerprint_hex: hex(policy),
    scope_mask: 3,
    original_rules_cid: field(originalRules),
    rules_cid: field(rules)
};
const put = (name, obj) => {
    const path = join(dir, 'live-' + name + '.json');
    writeFileSync(path, JSON.stringify(obj, null, 2) + '\n', {
        mode: 0o600,
        flag: 'wx'
    });
    return path;
};
const paths = {
    manifestPath: put('manifest', manifest),
    privateStatePath: put('state', state),
    registrationBundlePath: put('bundle', bundle),
    openingPackagePath: put('opening', opening),
    openingAuthorizationPath: put('authorization', authorization),
    receipt0ReadyPath: put('receipt', ready(receipt)),
    prcTermsPath: put('terms', terms)
};
const live = await buildLiveAcceptAndOpenPackage(paths);
assert.equal(hex(live.receipt0Bytes), hex(receipt));
assert.equal(field(live.dealTermsCommitment), field(golden.dealTermsCommitment));
console.log('LIVE_BUILDER_SCOPED_RECEIPT_ACCEPTED');
await assert.rejects(buildLiveAcceptAndOpenPackage({
    ...paths,
    prcTermsPath: undefined
}), /PRC profile markers/);
await assert.rejects(buildLiveAcceptAndOpenPackage({
    ...paths,
    prcTermsPath: put('bad-terms', {
        ...terms,
        scope_mask: 1
    })
}), /agreement does not match/);
const foreign = Buffer.from(receipt);
foreign[101] ^= 1;
foreign.fill(0, OFF_JETSON_SIG, OFF_JETSON_SIG + 64);
foreign.fill(0, OFF_CLIENT_COSIG, OFF_CLIENT_COSIG + 64);
signReceipt(foreign, issuer.privateKey).copy(foreign, OFF_JETSON_SIG);
cosignReceipt(foreign, client.privateKey).copy(foreign, OFF_CLIENT_COSIG);
await assert.rejects(buildLiveAcceptAndOpenPackage({
    ...paths,
    receipt0ReadyPath: put('wrong-receipt', ready(foreign))
}), /Receipt0 does not bind PRC agreement/);
console.log('LIVE_BUILDER_REJECTED_MISSING_TERMS_CHANGED_SCOPE_AND_SIGNED_FOREIGN_RECEIPT');
const circuitPath = 'circuit/target/accept_and_open.json';
const tampered = buildAcceptAndOpenInputs(live);
tampered.receipt_0_bytes[101] = String(Number(tampered.receipt_0_bytes[101]) ^ 1);
await assert.rejects(new NativeNoir(JSON.parse(readFileSync(circuitPath, 'utf8'))).execute(tampered), /native noir-execute failed/);
console.log('TAMPERED_RECEIPT_REJECTED_IN_NATIVE_WITNESS');
const result = await buildAcceptAndOpenProof({
    golden: live,
    threads: 1,
    circuitPath
});
assert.equal(result.proofAsFields.length, 458);
assert.equal(result.vkAsFields.length, 115);
assert.equal(result.publicInputs.length, 14);
const summary = {
    marker: 'STAGE_C_EMULATED_TA_RECEIPT0_NATIVE_PROOF_PASS',
    trust: 'actual live cell builder; emulated TA issuer and customer test keys; synthetic attestation/registration; no hardware or chain',
    agreement_sha256: digest(body).toString('hex'),
    receipt0_sha256: createHash('sha256').update(receipt).digest('hex'),
    scope_mask: 3,
    rules_cid: rules.toString(),
    proof_fields: result.proofAsFields.length,
    vk_fields: result.vkAsFields.length,
    public_inputs: result.publicInputs.length,
    metrics: result.metrics,
    runtime: benchmarkRuntimeMetadata({
        circuitPath
    })
};
writeFileSync(process.argv[3], JSON.stringify({
    summary,
    proofAsFields: result.proofAsFields,
    vkAsFields: result.vkAsFields,
    publicInputs: result.publicInputs
}, null, 2) + '\n', {
    mode: 0o600,
    flag: 'wx'
});
console.log(JSON.stringify(summary, null, 2));
