import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { deriveProfile, endorsedCard, profileFile, reportFile } from '../src/hardware-profile.mjs';
import { AGENT_CARD_TEXT, HARDWARE_PROFILE, HARDWARE_PROFILE_SHA256, INITIAL_REPORTS } from '../worker/src/assets.mjs';
import { extractCardHardwareProfile, hardwareProfileHash, parsePlatformAttestationV1, verifyPlatformAttestationV1 } from '../worker/src/browser/attestation.js';
import { hashJson, sessionPurchaseTerms, sessionPurchaseTermsV1 } from '../worker/src/browser/session-terms.js';

const report = JSON.parse(readFileSync(reportFile));
const evidence = report.platform_attestation_evidence_hex;
const pin = JSON.parse(readFileSync(profileFile));

test('public inputs reproduce the live report, commissioned hardware profile, exact card bytes and compiled pins', async () => {
  const fileHash = file => createHash('sha256').update(readFileSync(file)).digest('hex');
  assert.equal(fileHash(new URL('../data/agent-card.json', import.meta.url)),
    '99c9f1410343c023a8666db819e77762e3407f6ab0f4a9b1c4a95332cb40bb8f');
  assert.equal(fileHash(profileFile), '1b0a4e0ce54e33e331205cef95ae7bbd67c4fa7995039274da964bb316b48c73');
  assert.equal(await hardwareProfileHash(pin), 'f09a402cd545af45cd200a0f9e538e9989ab65c9635725f52ea390ea53de924c');
  const ref = pin.commissioning_reference;
  const commissioning = { ta_uuid: '877663a7-e7d8-4e3d-82f9-0c1b078f3075', ta_binary_sha256: ref.ta_binary_sha256,
    receipt_issuer_certification: ref };
  assert.deepEqual(await deriveProfile(report), pin);
  assert.deepEqual(await deriveProfile(report, commissioning), pin);
  for (const key of Object.keys(ref)) {
    const changed = structuredClone(commissioning);
    (key === 'ta_binary_sha256' ? changed : changed.receipt_issuer_certification)[key] = '00'.repeat(32);
    await assert.rejects(deriveProfile(report, changed), /Commissioning/);
  }
  await assert.rejects(deriveProfile(report, { ...commissioning, ta_uuid: pin.ta_uuid.replace(/^./, '0') }));
  assert.deepEqual(HARDWARE_PROFILE, pin);
  assert.deepEqual(INITIAL_REPORTS[0].bundle, report);
  const card = JSON.parse(AGENT_CARD_TEXT);
  assert.equal(AGENT_CARD_TEXT, readFileSync(new URL('../data/agent-card.json', import.meta.url), 'utf8'));
  assert.equal(await endorsedCard(card), AGENT_CARD_TEXT);
  assert.deepEqual(await extractCardHardwareProfile(card), { hardware_profile_sha256: HARDWARE_PROFILE_SHA256, profile: pin });
  assert.equal(await hardwareProfileHash(Object.fromEntries(Object.entries(pin).reverse())), HARDWARE_PROFILE_SHA256);
  card.capabilities.extensions.push(card.capabilities.extensions.at(-1));
  await assert.rejects(extractCardHardwareProfile(card));
});

test('WebCrypto checks the live opening signature, key ID, challenge, low-S and every transcript boundary', async () => {
  const options = { expectedChallengeHex: parsePlatformAttestationV1(evidence).challenge, hardwareProfile: pin };
  const att = await verifyPlatformAttestationV1(evidence, options);
  assert.equal(att.receipt_public_key, pin.receipt_public_key);
  const splice = (offset, value) => evidence.slice(0, offset * 2) + value + evidence.slice(offset * 2 + value.length);
  const n = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
  const highS = (n - BigInt('0x' + evidence.slice(-64))).toString(16).padStart(64, '0');
  for (const invalid of [evidence.slice(2), evidence + '00', evidence.toUpperCase(), splice(0,'00'), splice(27,'0002'),
    splice(29,'00000135'), splice(33,'02'), splice(34,'0001'), splice(100,'ff'.repeat(32)), splice(196,'ff'.repeat(16)),
    splice(308,'00030040'), splice(376,'003f'), splice(378,'00'.repeat(32)), splice(410,'00'.repeat(32)),
    splice(378,n.toString(16)), splice(410,highS), splice(378,'01'.repeat(32))])
    await assert.rejects(verifyPlatformAttestationV1(invalid, options));
  await assert.rejects(verifyPlatformAttestationV1(evidence, { ...options, expectedChallengeHex: 'ff'.repeat(32) }));
  for (const key of ['device_id', 'attestation_key_id', 'ta_uuid', 'receipt_public_key', 'attestation_public_key', ...Object.keys(pin.measurements)]) {
    const changed = structuredClone(pin);
    const object = key in changed ? changed : changed.measurements;
    object[key] = '0'.repeat(object[key].length);
    await assert.rejects(verifyPlatformAttestationV1(evidence, { ...options, hardwareProfile: changed }));
  }
  await assert.rejects(hardwareProfileHash({ ...pin, extra: true }));
});

test('v2 ordered memo fields commit to all three pins and v1 retains its archived encoding', async () => {
  const terms = { amount: '10000', asset: 'CCD', payTo: 'payee', extra: { feePayer: 'sponsor' } };
  const args = ['https://example.test','cell-1','session','job',3,19,terms];
  const pins = { opening_challenge: '01'.repeat(32), opening_attestation_hash: '02'.repeat(32), hardware_profile_sha256: HARDWARE_PROFILE_SHA256 };
  const v1 = sessionPurchaseTermsV1(...args);
  const v2 = sessionPurchaseTerms(...args, pins);
  assert.equal(v1.v, 1);
  assert.equal(v2.v, 2);
  assert.deepEqual(Object.keys(v2), [...Object.keys(v1).slice(0,9), ...Object.keys(pins), ...Object.keys(v1).slice(9)]);
  for (const k of Object.keys(pins)) {
    assert.ok(!(k in v1));
    assert.notEqual(await hashJson(v2), await hashJson(sessionPurchaseTerms(...args, { ...pins, [k]: '00'.repeat(32) })));
    assert.throws(() => sessionPurchaseTerms(...args, { ...pins, [k]: undefined }));
  }
});

test('the native Node verifier compares every hardware identity and measurement used by the session', async () => {
  const { verifyExecutionReportBundle } = await import('../src/v1-receipts.mjs');
  assert.equal(verifyExecutionReportBundle(report, { hardwareProfile: pin }).valid, true);
  for (const key of ['device_id', 'ta_uuid', 'attestation_key_id', 'attestation_public_key', 'receipt_public_key',
    ...Object.keys(pin.measurements)]) {
    const altered = structuredClone(pin);
    const object = key in altered ? altered : altered.measurements;
    object[key] = '00'.repeat(object[key].length / 2);
    assert.equal(verifyExecutionReportBundle(report, { hardwareProfile: altered }).valid, false);
  }
  assert.equal(verifyExecutionReportBundle({ ...report, platform_attestation_evidence_hex: evidence.toUpperCase() },
    { hardwareProfile: pin }).valid, false);
});

test('the public card identifies this registry badge, owner and payment wallet', async () => {
  const { validateCard } = await import('../src/limits.mjs');
  const { checkCardIdentity } = await import('../worker/src/browser/attestation.js');
  const card = validateCard(AGENT_CARD_TEXT);
  const identity = { origin: 'https://trusted-equipment-agent.jabobu.workers.dev', badge: 'JyP9W8fzBUqMm3agL4cpQ',
    tokenId: '1655', owner: '3t5ZygKT7hodMz2hSTVC3tS6xbGRsp7w2x9j8DZtdmpKgyjL4w',
    wallet: '3t5ZygKT7hodMz2hSTVC3tS6xbGRsp7w2x9j8DZtdmpKgyjL4w' };
  checkCardIdentity(card, identity);
  for (const key of Object.keys(identity)) assert.throws(() => checkCardIdentity(card, { ...identity, [key]: 'different' }));
  assert.throws(() => checkCardIdentity({ ...card, registrations: [] }, identity));
});

test('the public data exceptions keep relay credentials and runtime files ignored', async t => {
  const { spawnSync } = await import('node:child_process');
  const { copyFile, mkdir, mkdtemp, rm } = await import('node:fs/promises');
  const { tmpdir } = await import('node:os');
  const { join } = await import('node:path');
  const cwd = await mkdtemp(join(tmpdir(), 'cell-gitignore-'));
  t.after(() => rm(cwd, { recursive: true, force: true }));
  const git = args => spawnSync('git', args, { cwd }).status;
  assert.equal(git(['init', '--quiet']), 0);
  await mkdir(join(cwd, 'concordium'));
  await copyFile(new URL('../../.gitignore', import.meta.url), join(cwd, '.gitignore'));
  await copyFile(new URL('../.gitignore', import.meta.url), join(cwd, 'concordium/.gitignore'));
  const ignored = path => git(['check-ignore', '-q', '--no-index', path]);
  for (const prefix of ['', 'concordium/', 'concordium/worker/', 'concordium/data/step1-20261202-214853/']) {
    for (const name of ['.secrets/wallet', '.env', '.env.local', '.environment', '.dev.vars.local', 'buyer.export',
      'relay.token', 'relay.env', 'buyer.env.backup', 'evidence.pem', 'signing.key', '.wrangler/tmp/state',
      'commands.sqlite', 'commands.sqlite-wal', 'commands.sqlite-shm', 'commands.sqlite-journal', 'sponsor.db-wal'])
      assert.equal(ignored(prefix + name), 0, prefix + name);
  }
  for (const path of ['concordium/.env.example', 'concordium/facilitator/.env.example',
    'concordium/data/agent-card.json', 'concordium/data/hardware-profile.cell-1.json',
    'concordium/data/step1-20261202-214853/report.json', 'protocol/receipts/client_protocol.py'])
    assert.equal(ignored(path), 1, path);
  for (const path of ['data/sessions/local.json', 'data/agent-card.json', 'concordium/data/sessions/local.json',
    'concordium/data/step1-20261202-214853/controller.json', 'concordium/data/other/report.json'])
    assert.equal(ignored(path), 0, path);
});
