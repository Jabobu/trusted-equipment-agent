import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { createHash } from 'node:crypto';
import { createSyntheticV1Bundle, parsePlatformAttestationV1, parseReceiptV2, receiptV2FullHash,
  receiptV2SignableDigest, verifyExecutionReportBundle, verifyReceiptChain, verifyReceiptV2 } from '../src/v1-receipts.mjs';

const bundle = createSyntheticV1Bundle();
const [zero, one] = bundle.receipts.map(parseReceiptV2);
const evidence = parsePlatformAttestationV1(bundle.platform_attestation_evidence_hex);
const keys = { jetsonPubkeyHex: evidence.receipt_public_key, clientPubkeyHex: bundle.client_pubkey };
const digest = b => createHash('sha256').update(b).digest();
const N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
function highS(raw, index) {
  const bytes = Buffer.from(raw);
  const s = BigInt('0x' + bytes.subarray(index + 32, index + 64).toString('hex'));
  Buffer.from((N - s).toString(16).padStart(64, '0'), 'hex').copy(bytes, index + 32);
  return bytes;
}
test('receipt wire hashes include domain and customer co-signature', () => {
  assert.equal(zero.raw.length, 334);
  assert.equal(zero.sequence, 0);
  assert.equal(one.sequence, 1);
  assert.deepEqual(receiptV2SignableDigest(zero), digest(zero.raw.subarray(0, 206)));
  assert.deepEqual(receiptV2FullHash(zero), digest(zero.raw));
  assert.deepEqual(one.prev_hash, receiptV2FullHash(zero));
  assert.deepEqual(one.origin_hash, one.prev_hash);
  assert.deepEqual(verifyReceiptChain(bundle.receipts, keys), []);
  assert.equal(verifyExecutionReportBundle(bundle).valid, true);
});
test('detects high-S, missing co-signatures, tampered bytes and mismatched keys', () => {
  for (const index of [206, 270]) assert.equal(verifyReceiptV2(highS(zero.raw, index), keys), false);
  const unsigned = Buffer.from(zero.raw).fill(0, 270);
  assert.equal(verifyReceiptV2(unsigned, keys), false);
  assert.equal(verifyReceiptV2(unsigned, { ...keys, requireCosig: false }), true);
  const changed = Buffer.from(one.raw);
  changed[88] ^= 1;
  assert.equal(verifyReceiptV2(changed, keys), false);
  assert.equal(verifyReceiptV2(zero, { ...keys, clientPubkeyHex: keys.jetsonPubkeyHex }), false);
  assert.throws(() => parseReceiptV2('01'));
  assert.throws(() => parseReceiptV2(Buffer.from(zero.raw).fill(0, 142, 174)), /domain/);
});
test('bad sequence, broken links, changed job and origin are rejected', () => {
  for (const [index, reason] of [[0, /job/], [32, /sequence/], [36, /prev_hash/], [174, /origin_hash/]]) {
    const changed = Buffer.from(one.raw);
    changed[index] ^= 1;
    assert.match(verifyReceiptChain([zero, changed], keys)[0], reason);
  }
  assert.equal(verifyExecutionReportBundle({ ...bundle, lease_id: '00'.repeat(32) }).valid, false);
  assert.equal(verifyExecutionReportBundle({ ...bundle, receipts: [] }).valid, false);
});
test('platform evidence validates every header and binds the receipt key', () => {
  assert.equal(evidence.raw.length, 442);
  assert.equal(evidence.purpose, 3);
  assert.equal(evidence.transcript.length, 308);
  assert.throws(() => parsePlatformAttestationV1(highS(evidence.raw, 378)));
  for (const index of [0, 27, 29, 33, 34, 100, 196, 213, 309, 311, 377, 400]) {
    const changed = Buffer.from(evidence.raw);
    changed[index] ^= 0xff;
    assert.throws(() => parsePlatformAttestationV1(changed), 'offset ' + index);
  }
  const other = createSyntheticV1Bundle();
  assert.equal(verifyExecutionReportBundle({ ...bundle, platform_attestation_evidence_hex: other.platform_attestation_evidence_hex }).valid, false);
});
const venvPython = fileURLToPath(new URL('../.venv/bin/python', import.meta.url));
const python = process.env.V1_PYTHON || (spawnSync('python3', ['-c', 'import ecdsa']).status === 0 ? 'python3' :
  existsSync(venvPython) ? venvPython : 'python3');
const hasPythonEcdsa = spawnSync(python, ['-c', 'import ecdsa']).status === 0;
const pythonSkip = !hasPythonEcdsa && !process.env.V1_PYTHON ? 'Python ecdsa unavailable (set V1_PYTHON or install into concordium/.venv)' : false;
const bridge = fileURLToPath(new URL('../py/v1_bundle.py', import.meta.url));
test('both implementations verify each other and export coordinator confirmations', { skip: pythonSkip }, () => {
  const dir = mkdtempSync(join(tmpdir(), 'ccd-parity-'));
  function run(...args) {
    const result = spawnSync(python, [bridge, ...args], { encoding: 'utf8' });
    assert.equal(result.status, 0, result.stderr);
    return JSON.parse(result.stdout);
  }
  const fromPython = run('generate-fixture');
  assert.equal(verifyExecutionReportBundle(fromPython).valid, true);
  const path = join(dir, 'report.json');
  writeFileSync(path, JSON.stringify(bundle));
  assert.deepEqual(run('verify', path), verifyExecutionReportBundle(bundle));
  const log = join(dir, bundle.lease_id + '.jsonl');
  const events = [];
  for (const [i, receipt] of bundle.receipts.entries()) {
    events.push({ event: i === 0 ? 'begin_job' : 'prc_execution', receipt: receipt.slice(0, 540) + '00'.repeat(64),
      ...(i === 0 && { client_pubkey: bundle.client_pubkey }) });
    events.push({ event: 'confirm_state', receipt });
  }
  writeFileSync(log, events.map(e => JSON.stringify({ job_id: bundle.lease_id, ...e })).join('\n'));
  const exported = run('export', log, '--opening', path);
  assert.deepEqual(exported.receipts, bundle.receipts);
  assert.equal(exported.source, 'jetson_optee_live');
  assert.equal(verifyExecutionReportBundle(exported).valid, true);
  writeFileSync(path, JSON.stringify({ ...bundle, receipts: [highS(zero.raw, 270).toString('hex')] }));
  assert.notEqual(spawnSync(python, [bridge, 'verify', path]).status, 0);
});

test('receipt wrappers, noncanonical text and oversized receipt lists fail before verification', () => {
  for (const raw of [{ raw: bundle.receipts[0], privateAnnotation: 'secret' }, bundle.receipts[0].toUpperCase(),
    bundle.receipts[0] + '\n']) {
    assert.equal(verifyExecutionReportBundle({ ...bundle, receipts: [raw] }).valid, false);
  }
  const many = { ...bundle, receipts: Array(1025).fill(bundle.receipts[0]), platform_attestation_evidence_hex: '' };
  assert.match(verifyExecutionReportBundle(many).errors[0], /count/);
});
test('buyer anchors are independent of the claimed source and require all three measurements', () => {
  const report = { ...bundle, source: 'jetson_optee_live' };
  const anchors = { expectedDeviceId: evidence.device_id, expectedAttestationKeyId: evidence.attestation_key_id,
    expectedOpeningChallenge: evidence.challenge, expectedClientPubkey: bundle.client_pubkey,
    expectedAgreementHash: zero.sensor_digest, expectedMeasurements: Object.fromEntries(
      ['ta_shdr_measurement', 'ta_runtime_measurement', 'tee_runtime_measurement'].map(k => [k, evidence[k]])) };
  assert.equal(verifyExecutionReportBundle(report).verification_level, 'self_consistent_only');
  assert.equal(verifyExecutionReportBundle(report, anchors).verification_level, 'buyer_anchored');
  for (const field of Object.keys(anchors)) {
    const partial = { ...anchors };
    delete partial[field];
    assert.equal(verifyExecutionReportBundle(report, partial).verification_level, 'self_consistent_only');
    assert.equal(verifyExecutionReportBundle(report, { ...anchors, [field]: '00'.repeat(32) }).valid, false);
  }
  assert.equal(verifyExecutionReportBundle(report, { expectedMeasurements: {} }).valid, false);
});
test('normal close and pending abort export a separate signed terminal and omit abandoned work', { skip: pythonSkip }, () => {
  const dir = mkdtempSync(join(tmpdir(), 'ccd-closed-'));
  // Generate an actual TA signature for the terminal at each possible predecessor.
  const generate = spawnSync(python, ['-B', '-c', `
import json, sys
from unittest.mock import patch
sys.path.insert(0, sys.argv[1])
import v1_bundle as bridge
cp = bridge.cp
keys = [cp.generate_keypair() for _ in range(3)]
with patch.object(cp, 'generate_keypair', side_effect=keys):
    b = bridge.fixture(None, 3)
receipts = [cp.ReceiptV2.from_hex(raw) for raw in b['receipts']]
def terminal(last):
    r = cp.ReceiptV2(last.job_id, last.sequence + 1, cp.receipt_v2_full_hash(last),
                     bytes(32), 0, bytes(32), False, 0, cp.receipt_v2_full_hash(receipts[0]), bytes(64), bytes(64))
    r.jetson_sig = cp.normalize_low_s(keys[0][0].sign_digest(cp.receipt_v2_signable_hash(r)))
    return r.to_hex()
def signed_opening(**changes):
    from dataclasses import replace
    r = replace(receipts[0], **changes)
    r.jetson_sig = cp.normalize_low_s(keys[0][0].sign_digest(cp.receipt_v2_signable_hash(r)))
    r.client_cosig = cp.cosign_receipt_v2(r, keys[2][0])
    return {**b, 'receipts': [r.to_hex()]}
agreement = bytes(range(216))
valid = signed_opening(sensor_digest=cp.sha256(agreement[:152]))
invalid = [signed_opening(**{key: value}) for key, value in [
    ('command_digest', bytes(32)), ('post_fk_ok', True), ('sensor_digest', bytes(32)),
    ('policy_verdict', 1), ('sequence', 1), ('prev_hash', bytes([1])*32), ('origin_hash', bytes([1])*32)]]
print(json.dumps([b, *map(terminal, receipts), {**valid, 'prc_agreement': agreement.hex()}, invalid]))
`, fileURLToPath(new URL('../py/', import.meta.url))], { encoding: 'utf8' });
  assert.equal(generate.status, 0, generate.stderr);
  const [report, aborted, closed, agreementReport, invalidOpenings] = JSON.parse(generate.stdout);
  const verifyPath = join(dir, 'verify.json');
  for (const [input, valid] of [[agreementReport, true],
    [{ ...agreementReport, prc_agreement: '00'.repeat(216) }, false],
    ...invalidOpenings.map(input => [input, false])]) {
    writeFileSync(verifyPath, JSON.stringify(input));
    assert.equal(verifyExecutionReportBundle(input).valid, valid);
    assert.equal(spawnSync(python, [bridge, 'verify', verifyPath]).status === 0, valid);
  }
  const opening = join(dir, 'opening.json');
  writeFileSync(opening, JSON.stringify(report));
  const log = join(dir, report.lease_id + '.jsonl');
  for (const [name, terminal] of [['close_job', closed], ['prc_abort_pending_close', aborted]]) {
    const [r0, r1] = report.receipts;
    const events = [{ event: 'begin_job', result: 'begun', client_pubkey: report.client_pubkey,
      receipt: r0.slice(0, 540) + '00'.repeat(64) }, { event: 'confirm_state', client_cosig: r0.slice(540), receipt: r0 },
    { event: 'prc_execution', receipt: r1.slice(0, 540) + '00'.repeat(64) }];
    if (name === 'close_job') events.push({ event: 'prc_receipt_confirmed', sequence: 1, client_cosig: r1.slice(540), receipt: r1 });
    events.push({ event: name, receipt: terminal });
    writeFileSync(log, events.map(e => JSON.stringify({ job_id: report.lease_id, ...e })).join('\n'));
    const result = spawnSync(python, [bridge, 'export', log, '--opening', opening], { encoding: 'utf8' });
    assert.equal(result.status, 0, result.stderr);
    const exported = JSON.parse(result.stdout);
    assert.deepEqual(exported.receipts, name === 'close_job' ? [r0, r1] : [r0]);
    assert.equal(exported.terminal_receipt, terminal);
    const evidence = verifyExecutionReportBundle(exported);
    assert.equal(evidence.valid, true, evidence.errors.join(', '));
    assert.equal(evidence.latestReceiptHash, digest(Buffer.from(terminal, 'hex')).toString('hex'));
    assert.equal(verifyExecutionReportBundle({ ...exported, terminal_receipt: highS(Buffer.from(terminal, 'hex'), 206).toString('hex') }).valid, false);
    assert.equal(verifyExecutionReportBundle({ ...exported, receipts: [...exported.receipts, terminal] }).valid, false);
  }
});
