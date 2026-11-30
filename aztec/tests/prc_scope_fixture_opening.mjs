// Disposable Stage C local-chain test fixture only. Never use with production keys or services.
import { createECDH, createPrivateKey, createPublicKey, generateKeyPairSync, sign } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { Fr } from '@aztec-labs/aztec.js/fields';
import { AztecAddress } from '@aztec-labs/aztec.js/addresses';
import { buildGoldenHeavyOpenPackage } from '../scripts/lib/accept_and_open_builder.ts';
import { bundleJsonToTestDeviceBundle } from '../scripts/lib/utils.ts';
import { digest, prcRulesCid } from '../scripts/lib/prc_lease.ts';
import { normalizeP256LowS } from '../scripts/lib/platform_attestation.ts';
if (![4, 5].includes(process.argv.length) || process.env.NATIVE_ACTOR_NODE_IS_HOST_LOCAL !== '1') {
    throw new Error('requires isolated actor and host-local disposable test node');
}
const dir = process.argv[2];
const source = process.argv[3];
const read = path => JSON.parse(readFileSync(path, 'utf8'));
const put = (name, value) => writeFileSync(`${dir}/${name}`, JSON.stringify(value, null, 2) + '\n', {
    mode: 0o600,
    flag: 'wx'
});
const hex = x => Buffer.from(x).toString('hex');
const field = x => x.toString().replace(/^0x/, '');
function keypair(scalar) {
    const ecdh = createECDH('prime256v1');
    const privateScalar = Buffer.alloc(32);
    privateScalar.writeUInt32BE(scalar, 28);
    ecdh.setPrivateKey(privateScalar);
    const xy = ecdh.getPublicKey(null, 'uncompressed').subarray(1);
    const key = createPrivateKey({
        key: {
            kty: 'EC',
            crv: 'P-256',
            x: xy.subarray(0, 32).toString('base64url'),
            y: xy.subarray(32).toString('base64url'),
            d: privateScalar.toString('base64url')
        },
        format: 'jwk'
    });
    return {
        privateKey: key,
        publicKey: createPublicKey(key),
        pubkeyX: xy.subarray(0, 32),
        pubkeyY: xy.subarray(32)
    };
}
const chain = read(`${dir}/chain-setup.json`);
const receipt = read(source);
const bundle = read(new URL('../data/test_device_bundle.json', import.meta.url));
const client = keypair(receipt.customer_private_scalar);
const issuer = keypair(receipt.issuer_private_scalar);
const dealId = Fr.fromBuffer(Buffer.from(receipt.job_id, 'hex'));
const agreement = Buffer.from(receipt.agreement_hex, 'hex');
const signed = Buffer.concat([agreement, Buffer.from(receipt.agreement_signature_hex, 'hex')]);
const originalRules = new Fr(9n);
const rules = Fr.fromBuffer(prcRulesCid(originalRules.toBuffer(), agreement));
const golden = await buildGoldenHeavyOpenPackage({
    dealId,
    operator: AztecAddress.fromStringUnsafe(chain.owner),
    cellAddress: AztecAddress.fromStringUnsafe(chain.owner),
    clientAddress: AztecAddress.fromStringUnsafe(chain.owner),
    tokenAddress: AztecAddress.fromStringUnsafe(chain.token),
    cellCommitment: Fr.fromString(chain.cellCommitment),
    chainContext: Fr.fromString(chain.chainContext),
    registryAddress: AztecAddress.fromStringUnsafe(chain.address).toField(),
    testDeviceBundle: bundleJsonToTestDeviceBundle(bundle),
    rulesCid: rules,
    clientEcdsaKey: client,
    jetsonEcdsaKey: issuer,
    receipt0Bytes: Buffer.from(receipt.receipt0_hex, 'hex')
});
const run = 'prc-lease-scope-local-synthetic';
const pair = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
const jwk = pair.privateKey.export({ format: 'jwk' });
const xy = Buffer.concat([Buffer.from(jwk.x, 'base64url'), Buffer.from(jwk.y, 'base64url')]);
const opening = {
    schema_version: 'distributed_comms_v2',
    message_type: 'OpeningPackage',
    run_id: run,
    from_role: 'cell',
    generated_at: new Date().toISOString().replace(/\.\d{3}Z$/, 'Z'),
    sender_pubkey: hex(xy),
    deal_id: hex(dealId.toBuffer()),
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
    chain_context: chain.chainContext.replace(/^0x/, ''),
    registry_address: chain.address.replace(/^0x/, ''),
    session_receipt_key_hash: field(golden.sessionReceiptKeyHash),
    device_binding_commitment: field(golden.deviceBindingCommitment),
    platform_evidence_hash: hex(digest(golden.attestationEvidence)),
    cell_commitment_statement_hash: hex(digest(golden.commitmentStatement)),
    coordinator_tls_host: '127.0.0.1',
    coordinator_tls_port: '9443',
    coordinator_tls_cert_pem: process.argv[4]
        ? readFileSync(process.argv[4], 'utf8').trim() + '\n'
        : '-----BEGIN CERTIFICATE-----\nLOCAL SYNTHETIC FIXTURE\n-----END CERTIFICATE-----'
};
const sorted = Object.fromEntries(Object.keys(opening).sort().map(k => [k, opening[k]]));
opening.signature = hex(normalizeP256LowS(sign('sha256', Buffer.from(JSON.stringify(sorted)), {
    key: pair.privateKey,
    dsaEncoding: 'ieee-p1363'
})));
const manifest = {
    schema_version: 'distributed_deployment_manifest_v1',
    status: 'PRE_DEAL_CLIENT_READY',
    execution_profile: 'prc_lease_v1',
    run: {
        run_id: run,
        deal_id_hex: hex(dealId.toBuffer())
    },
    parties: {
        cell_address: chain.owner,
        client_address: chain.owner,
        client_wallet_alias: 'prc-lease-scope-client'
    },
    deployed: {
        registry_address: chain.address,
        token_address: chain.token
    },
    registry: {
        admission_authority_key_hash: bundle.admissionAuthorityKeyHash.replace(/^0x/, ''),
        device_reg_vk_hash: chain.deviceRegVkHash.replace(/^0x/, ''),
        hardware_profile_id: bundle.hardwareProfileId.replace(/^0x/, ''),
        firmware_profile_id: bundle.firmwareProfileId.replace(/^0x/, ''),
        attestation_profile_id: bundle.attestationProfileId.replace(/^0x/, ''),
        verification_policy_id: bundle.verificationPolicyId.replace(/^0x/, ''),
        chain_context: chain.chainContext.replace(/^0x/, '')
    },
    deal_terms: {
        rules_cid: `0x${field(originalRules)}`,
        escrow_amount: `0x${field(golden.escrowAmount)}`,
        max_transitions: `0x${field(golden.maxTransitions)}`
    }
};
const state = {
    schema_version: 'client_private_state_v1',
    run_id: run,
    deal_id: hex(dealId.toBuffer()),
    opening_request_status: 'OUTSTANDING',
    opening_request_hex: hex(golden.openingRequest),
    opening_request_hash: hex(golden.openingRequestHash),
    client_authorization_private_key: receipt.customer_private_scalar.toString(16).padStart(64, '0')
};
put('chain-opening.json', opening);
put('chain-manifest.json', manifest);
put('chain-private-state.json', state);
put('client-comms-key.json', {
    private_key: hex(Buffer.from(jwk.d, 'base64url'))
});
writeFileSync(`${dir}/signed-agreement.bin`, signed, {
    mode: 0o600,
    flag: 'wx'
});
put('opening-builder-metadata.json', {
    synthetic: true,
    registry_root: field(golden.registryRoot),
    cell_leaf: field(golden.registeredCellLeaf),
    agreement_hash: hex(digest(agreement)),
    deal_id: hex(dealId.toBuffer()),
    policy: receipt.policy_fingerprint,
    scope: 3
});
console.log('CHAIN_BOUND_SYNTHETIC_OPENING_READY');
