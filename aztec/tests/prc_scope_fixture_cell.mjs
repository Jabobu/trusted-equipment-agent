// Disposable Stage C local-chain test fixture only. Never use with production keys or services.
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { OFF_CLIENT_COSIG } from '../scripts/lib/utils.ts';
import { receipt0HashFieldBytes } from '../apps/cell/live_accept_and_open_builder.ts';
import { digest, validateSignedAgreement } from '../scripts/lib/prc_lease.ts';
if (process.argv.length !== 4 || process.env.NATIVE_ACTOR_NODE_IS_HOST_LOCAL !== '1') {
    throw new Error('requires isolated actor and host-local disposable test node');
}
const [dir, receiptFile] = process.argv.slice(2);
const read = path => JSON.parse(readFileSync(path, 'utf8'));
const put = (name, data) => writeFileSync(join(dir, name), JSON.stringify(data, null, 2) + '\n', {
    mode: 0o600,
    flag: 'wx'
});
const setup = read(join(dir, 'chain-setup.json'));
const opening = read(join(dir, 'chain-opening.json'));
const state = read(join(dir, 'chain-private-state.json'));
const bundle = read(new URL('../data/test_device_bundle.json', import.meta.url));
const fixture = read(receiptFile);
const receipt = Buffer.from(fixture.receipt0_hex, 'hex');
const signed = Buffer.from(state.prc_lease.signed_agreement_hex, 'hex');
const customer = Buffer.from(fixture.agreement_hex, 'hex').subarray(55, 119);
const body = validateSignedAgreement(
    signed,
    Buffer.from(fixture.job_id, 'hex'),
    customer,
    Buffer.from(state.prc_lease.policy_fingerprint_hex, 'hex'),
    state.prc_lease.scope_mask,
);
if (receipt.length !== 334 || !receipt.subarray(0, 32).equals(Buffer.from(fixture.job_id, 'hex')) ||
    !receipt.subarray(101, 133).equals(digest(body)))
    throw new Error('receipt does not bind the funded agreement');
put('cell-private-state.json', {
    cell_commitment: setup.cellCommitment,
    commitment_epoch: opening.commitment_epoch,
    wallet_alias: 'prc-lease-scope-client'
});
put('cell-bundle.json', {
    schema_version: 'atomic_device_registration_bundle/v1',
    admission_authority_key_hash: bundle.admissionAuthorityKeyHash,
    device_id: bundle.deviceIdHex,
    attestation_key_id: bundle.attestationKeyIdHex,
    ta_shdr_measurement: bundle.taShdrMeasurementHex,
    ta_runtime_measurement: bundle.taRuntimeMeasurementHex,
    tee_runtime_measurement: bundle.teeRuntimeMeasurementHex
});
put('cell-terms.json', state.prc_lease);
put('receipt0-ready.json', {
    receipt_0_hex: receipt.toString('hex'),
    receipt_0_hash: receipt0HashFieldBytes(receipt).toString('hex'),
    client_cosig: receipt.subarray(OFF_CLIENT_COSIG, OFF_CLIENT_COSIG + 64).toString('hex'),
    client_authorization_pubkey: customer.toString('hex')
});
console.log('TEST_CELL_FIXTURES_READY');
