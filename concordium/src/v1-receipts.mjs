import { createHash, createPublicKey, generateKeyPairSync, randomBytes, sign, verify } from 'node:crypto';
const sha256 = bytes => createHash('sha256').update(bytes).digest();
function check(condition, reason) {
  if (!condition) throw new Error(reason);
}

export const RECEIPT_V2_SIZE = 334;
export const RECEIPT_V2_DOMAIN = sha256('JETSON_MFG_RECEIPT_V2');
export const TRANSCRIPT_SIZE = 308;
export const EVIDENCE_SIZE = 442;
const DOMAIN = Buffer.from('MFG_PLATFORM_ATTESTATION_V1');
const UUID = Buffer.from('877663a7e7d84e3d82f90c1b078f3075', 'hex');
const ALGORITHM_KEY_LENGTH = Buffer.from([0, 2, 0, 64]);
const ZERO = Buffer.alloc(32);
const N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;

function bytes(value, length) {
  if (typeof value === 'string') {
    check(value.length === length * 2 && /^[0-9a-f]+$/i.test(value), 'Invalid hex encoding');
    value = Buffer.from(value, 'hex');
  }
  check(value instanceof Uint8Array && value.length === length, 'Invalid binary length');
  return Buffer.from(value);
}
function publicKey(value) {
  const xy = bytes(value, 64);
  return createPublicKey({ format: 'jwk', key: { kty: 'EC', crv: 'P-256',
    x: xy.subarray(0, 32).toString('base64url'), y: xy.subarray(32).toString('base64url') } });
}
const integer = buffer => BigInt('0x' + buffer.toString('hex'));
function signatureValid(message, signature, key) {
  const r = integer(signature.subarray(0, 32));
  const s = integer(signature.subarray(32));
  return r > 0n && r < N && s > 0n && s <= N / 2n &&
    verify('sha256', message, { key, dsaEncoding: 'ieee-p1363' }, signature);
}
function lowSign(message, key) {
  const sig = sign('sha256', message, { key, dsaEncoding: 'ieee-p1363' });
  const s = integer(sig.subarray(32));
  if (s > N / 2n) Buffer.from((N - s).toString(16).padStart(64, '0'), 'hex').copy(sig, 32);
  return sig;
}
export function parseReceiptV2(input) {
  const raw = bytes(input, RECEIPT_V2_SIZE);
  const part = (start, end) => raw.subarray(start, end);
  check(part(142, 174).equals(RECEIPT_V2_DOMAIN), 'ReceiptV2 domain mismatch');
  check(raw[133] <= 1, 'Noncanonical post_fk_ok byte');
  return { raw, job_id: part(0, 32), sequence: raw.readUInt32LE(32), prev_hash: part(36, 68),
    command_digest: part(68, 100), policy_verdict: raw[100], sensor_digest: part(101, 133),
    post_fk_ok: Boolean(raw[133]), timestamp_ms: raw.readBigUInt64LE(134),
    origin_hash: part(174, 206), jetson_sig: part(206, 270), client_cosig: part(270, 334) };
}
const receipt = input => parseReceiptV2(input?.raw ?? input);
export const receiptV2SignableDigest = input => sha256(receipt(input).raw.subarray(0, 206));
export const receiptV2FullHash = input => sha256(receipt(input).raw);
function cosignMessage(raw) {
  const copy = Buffer.from(raw);
  return copy.fill(0, 270);
}
export function verifyReceiptV2(input, { jetsonPubkeyHex, clientPubkeyHex, requireCosig = true }) {
  const r = receipt(input);
  if (!signatureValid(r.raw.subarray(0, 206), r.jetson_sig, publicKey(jetsonPubkeyHex))) return false;
  if (!requireCosig && r.client_cosig.equals(Buffer.alloc(64))) return true;
  return signatureValid(cosignMessage(r.raw), r.client_cosig, publicKey(clientPubkeyHex));
}
export function verifyReceiptChain(inputs, keys) {
  const errors = [];
  try {
    check(Array.isArray(inputs) && inputs.length, 'Empty receipt chain');
    let job, origin, previous = ZERO;
    for (const [i, input] of inputs.entries()) {
      const r = receipt(input);
      job ??= r.job_id;
      check(r.sequence === i && r.job_id.equals(job), 'Receipt sequence or job mismatch at ' + i);
      check(r.prev_hash.equals(previous), 'Receipt prev_hash mismatch at ' + i);
      check(r.origin_hash.equals(origin ?? ZERO), 'Receipt origin_hash mismatch at ' + i);
      check(verifyReceiptV2(r, { ...keys, requireCosig: true }), 'Receipt signature invalid at ' + i);
      previous = receiptV2FullHash(r);
      origin ??= previous;
    }
  } catch (error) { errors.push(error.message); }
  return errors;
}
const keyId = xy => sha256(Buffer.concat([Buffer.from('MFG_ATTESTATION_KEY_V1'), ALGORITHM_KEY_LENGTH, xy]));
export function parsePlatformAttestationV1(input) {
  const raw = bytes(input, EVIDENCE_SIZE);
  const part = (start, end) => raw.subarray(start, end);
  check(part(0, 27).equals(DOMAIN) && raw.readUInt16BE(27) === 1 &&
    raw.readUInt32BE(29) === TRANSCRIPT_SIZE && [1, 2, 3].includes(raw[33]) &&
    raw.readUInt16BE(34) === 0, 'Invalid platform attestation header');
  check(part(196, 212).equals(UUID), 'Lease Execution TA UUID mismatch');
  check(part(308, 312).equals(ALGORITHM_KEY_LENGTH) && raw.readUInt16BE(376) === 64,
    'Invalid platform attestation algorithm or length');
  const attestation_public_key = part(312, 376);
  const receipt_public_key = part(132, 196);
  publicKey(receipt_public_key);
  check(part(100, 132).equals(keyId(attestation_public_key)), 'Attestation key ID mismatch');
  check(signatureValid(part(0, 308), part(378), publicKey(attestation_public_key)), 'Platform signature invalid');
  return { raw, purpose: raw[33], challenge: part(36, 68), device_id: part(68, 100),
    attestation_key_id: part(100, 132), receipt_public_key, ta_uuid: part(196, 212),
    ta_shdr_measurement: part(212, 244), ta_runtime_measurement: part(244, 276),
    tee_runtime_measurement: part(276, 308), attestation_public_key, signature: part(378),
    transcript: part(0, 308) };
}
export function verifySessionAgreement(bundle, jobId, scopeMask) {
  const agreement = bytes(bundle.prc_agreement, 216);
  const customer = bytes(bundle.client_pubkey, 64);
  const domain = Buffer.from('PRC-LEASE-AGREEMENT-V1\0');
  return agreement.subarray(0, 23).equals(domain) && agreement.subarray(23, 55).equals(bytes(jobId, 32)) &&
    agreement.subarray(55, 119).equals(customer) && agreement[151] === scopeMask &&
    signatureValid(agreement.subarray(0, 152), agreement.subarray(152), publicKey(customer));
}

function keypair() {
  const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const { x, y } = publicKey.export({ format: 'jwk' });
  return { key: privateKey, xy: Buffer.concat([Buffer.from(x, 'base64url'), Buffer.from(y, 'base64url')]) };
}
export function createSyntheticHardware() {
  return { ta: keypair(), att: keypair(), device: randomBytes(32), measurements: randomBytes(96) };
}
export function createSyntheticV1Bundle({ hardware = createSyntheticHardware(), challenge = randomBytes(32), leaseIdHex = randomBytes(32).toString('hex'), scopeMask = 3, includeMoveB = false, closed = false, includeAgreement = false } = {}) {
  const job = bytes(leaseIdHex, 32);
  check([1, 2, 3].includes(scopeMask), 'Invalid fixture scope mask');
  const { ta, att, device, measurements } = hardware;
  const customer = keypair();
  const transcript = Buffer.concat([DOMAIN, Buffer.from([0, 1, 0, 0, 1, 52, 3, 0, 0]),
    bytes(challenge, 32), device, keyId(att.xy), ta.xy, UUID, measurements]);
  const evidence = Buffer.concat([transcript, ALGORITHM_KEY_LENGTH, att.xy, Buffer.from([0, 64]), lowSign(transcript, att.key)]);
  const receipts = [];
  const agreement = Buffer.concat([Buffer.from('PRC-LEASE-AGREEMENT-V1\0'), job, customer.xy, randomBytes(32), Buffer.from([scopeMask])]);
  let previous = ZERO;
  for (let i = 0; i < (includeMoveB ? 3 : 2); i++) {
    const raw = Buffer.alloc(RECEIPT_V2_SIZE);
    job.copy(raw);
    raw.writeUInt32LE(i, 32);
    previous.copy(raw, 36);
    const command = i === 0 ? Buffer.concat([job, customer.xy]) : Buffer.from([scopeMask, i]);
    sha256(command).copy(raw, 68);
    (i === 0 ? sha256(agreement) : randomBytes(32)).copy(raw, 101);
    raw[133] = Number(i > 0 && !includeAgreement); // PRC moves bind the verified report in sensor_digest.
    raw.writeBigUInt64LE(BigInt(Date.now()), 134);
    RECEIPT_V2_DOMAIN.copy(raw, 142);
    if (i) receiptV2FullHash(receipts[0]).copy(raw, 174);
    lowSign(raw.subarray(0, 206), ta.key).copy(raw, 206);
    lowSign(raw, customer.key).copy(raw, 270);
    previous = sha256(raw);
    receipts.push(raw.toString('hex'));
  }
  let terminal;
  if (closed) {
    const raw = Buffer.alloc(RECEIPT_V2_SIZE);
    job.copy(raw);
    raw.writeUInt32LE(receipts.length, 32);
    previous.copy(raw, 36);
    RECEIPT_V2_DOMAIN.copy(raw, 142);
    receiptV2FullHash(receipts[0]).copy(raw, 174);
    lowSign(raw.subarray(0, 206), ta.key).copy(raw, 206);
    terminal = raw.toString('hex');
  }
  return { ...(closed && { terminal_receipt: terminal }),
    ...(includeAgreement && { prc_agreement: Buffer.concat([agreement, lowSign(agreement, customer.key)]).toString('hex') }), source: 'synthetic_v1_fixture', lease_id: job.toString('hex'), scope_mask: scopeMask,
    platform_attestation_evidence_hex: evidence.toString('hex'), client_pubkey: customer.xy.toString('hex'), receipts };
}
const publicReceipt = raw => typeof raw === 'string' && raw.length === 668 && /^[a-f0-9]+$/.test(raw);
export function verifyExecutionReportBundle(bundle, anchors = {}) {
  const result = { valid: false, leaseId: null, receiptCount: 0, latestSequence: null,
    latestReceiptHash: null, taUuid: null, attestationHash: null, claimed_source: null, verification_level: null, errors: [] };
  try {
    check(['synthetic_v1_fixture', 'jetson_optee_live'].includes(bundle?.source), 'Unknown evidence source');
    result.claimed_source = bundle.source;
    check(Array.isArray(bundle.receipts) && bundle.receipts.length > 0 &&
      bundle.receipts.length + Number(Object.hasOwn(bundle, 'terminal_receipt')) <= 1024, 'Invalid receipt count');
    check(bundle.receipts.every(publicReceipt) && (!Object.hasOwn(bundle, 'terminal_receipt') ||
      publicReceipt(bundle.terminal_receipt)), 'Expected lowercase public receipt hex');
    result.leaseId = bytes(bundle.lease_id, 32).toString('hex');
    const evidence = parsePlatformAttestationV1(bundle.platform_attestation_evidence_hex);
    check(evidence.purpose === 3, 'Expected opening attestation');
    result.taUuid = evidence.ta_uuid.toString('hex');
    result.attestationHash = sha256(evidence.raw).toString('hex');
    result.errors = verifyReceiptChain(bundle.receipts, { jetsonPubkeyHex: evidence.receipt_public_key, clientPubkeyHex: bundle.client_pubkey });
    if (result.errors.length) return result;
    const first = receipt(bundle.receipts[0]);
    const client = bytes(bundle.client_pubkey, 64);
    check(first.command_digest.equals(sha256(Buffer.concat([first.job_id, client]))) &&
      first.policy_verdict === 0 && !first.sensor_digest.equals(ZERO) && !first.post_fk_ok, 'Invalid receipt-0 opening');
    for (const supplied of [bundle.prc_agreement, anchors.prcAgreement]) {
      if (supplied === undefined) continue;
      const agreement = bytes(supplied, 216);
      check(first.sensor_digest.equals(sha256(agreement.subarray(0, 152))), 'PRC agreement mismatch');
    }
    if (anchors.hardwareProfile !== undefined) {
      check(typeof bundle.platform_attestation_evidence_hex === 'string' &&
        bundle.platform_attestation_evidence_hex === evidence.raw.toString('hex'), 'Expected canonical opening evidence');
      const profile = anchors.hardwareProfile;
      for (const key of ['ta_uuid', 'device_id', 'attestation_key_id', 'attestation_public_key', 'receipt_public_key'])
        check(profile?.[key] === evidence[key].toString('hex'), 'Hardware profile mismatch: ' + key);
      for (const key of ['ta_shdr_measurement', 'ta_runtime_measurement', 'tee_runtime_measurement'])
        check(profile?.measurements?.[key] === evidence[key].toString('hex'), 'Measurement mismatch: ' + key);
    }
    const expected = [
      [anchors.expectedDeviceId, evidence.device_id], [anchors.expectedAttestationKeyId, evidence.attestation_key_id],
      [anchors.expectedOpeningChallenge, evidence.challenge], [anchors.expectedClientPubkey, client],
      [anchors.expectedAgreementHash, first.sensor_digest],
    ];
    const measurements = ['ta_shdr_measurement', 'ta_runtime_measurement', 'tee_runtime_measurement'];
    if (anchors.expectedMeasurements !== undefined) {
      for (const field of measurements) {
        check(anchors.expectedMeasurements?.[field] !== undefined, 'Missing expected measurement ' + field);
        expected.push([anchors.expectedMeasurements[field], evidence[field]]);
      }
    }
    for (const [anchor, actual] of expected) {
      if (anchor !== undefined) check(actual.equals(bytes(anchor, actual.length)), 'Buyer anchor mismatch');
    }
    let last = receipt(bundle.receipts.at(-1));
    if (bundle.terminal_receipt) {
      const end = receipt(bundle.terminal_receipt);
      check(end.sequence === last.sequence + 1 && end.job_id.equals(last.job_id) &&
        end.prev_hash.equals(receiptV2FullHash(last)) && end.origin_hash.equals(receiptV2FullHash(first)) &&
        end.command_digest.equals(ZERO) && end.client_cosig.equals(Buffer.alloc(64)) &&
        end.policy_verdict === 0 && end.sensor_digest.equals(ZERO) && !end.post_fk_ok &&
        signatureValid(end.raw.subarray(0, 206), end.jetson_sig, publicKey(evidence.receipt_public_key)),
        'Invalid terminal receipt');
      last = end;
    }
    check(last.job_id.toString('hex') === result.leaseId, 'Lease ID differs from signed job');
    result.receiptCount = bundle.receipts.length;
    result.latestSequence = last.sequence;
    result.latestReceiptHash = receiptV2FullHash(last).toString('hex');
    result.verification_level = anchors.expectedMeasurements !== undefined && expected.every(([v]) => v !== undefined)
      ? 'buyer_anchored' : 'self_consistent_only';
    result.valid = true;
  } catch (error) { result.errors.push(error.message); }
  return result;
}
