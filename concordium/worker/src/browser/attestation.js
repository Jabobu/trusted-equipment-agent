import { digest, hex } from './session-terms.js';

export const extensionUri = 'https://trusted-equipment-agent.jabobu.workers.dev/extensions/hardware-attestation/v1';
const uuid = '877663a7e7d84e3d82f90c1b078f3075';
const order = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
const encoder = new TextEncoder();
export const measurements = ['ta_shdr_measurement', 'ta_runtime_measurement', 'tee_runtime_measurement'];
const identity = ['device_id', 'attestation_key_id', 'attestation_public_key', 'receipt_public_key', 'ta_uuid'];
const references = ['ta_binary_sha256', 'certificate_sha256', 'measurement_policy_sha256', 'preserved_receipt_xy_sha256'];

function requireValue(condition, message) {
  if (!condition) throw Error(message);
}
function requireHex(value, length) {
  requireValue(typeof value === 'string' && value.length === length && /^[0-9a-f]+$/.test(value), 'Invalid hardware evidence hex');
}
const bytes = value => Uint8Array.from(value.match(/../g), pair => parseInt(pair, 16));
const canonical = value => value && typeof value === 'object' ?
  Object.fromEntries(Object.keys(value).sort().map(key => [key, canonical(value[key])])) : value;

function keys(value, names) {
  requireValue(value && typeof value === 'object' && !Array.isArray(value) &&
    names.length === Object.keys(value).length && names.every(k => Object.hasOwn(value, k)), 'Invalid hardware profile schema');
}
const keyId = xy => digest(bytes(hex(encoder.encode('MFG_ATTESTATION_KEY_V1')) + '00020040' + xy));
async function importPoint(xy) {
  const coordinate = value => btoa(String.fromCharCode(...bytes(value))).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
  return crypto.subtle.importKey('jwk', { kty: 'EC', crv: 'P-256', x: coordinate(xy.slice(0,64)), y: coordinate(xy.slice(64)) },
    { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
}

export async function hardwareProfileHash(profile) {
  keys(profile, ['v', 'robot_id', 'endorsement', ...identity, 'measurements', 'commissioning_reference']);
  requireValue(profile.v === 1 && profile.robot_id === 'cell-1' && profile.endorsement === 'operator_cis8004_pin' &&
    profile.ta_uuid === uuid, 'Invalid hardware profile identity');
  keys(profile.measurements, measurements);
  keys(profile.commissioning_reference, references);
  for (const key of identity) requireHex(profile[key], key === 'ta_uuid' ? 32 : key.endsWith('public_key') ? 128 : 64);
  for (const key of measurements) requireHex(profile.measurements[key], 64);
  for (const key of references) requireHex(profile.commissioning_reference[key], 64);
  requireValue(await keyId(profile.attestation_public_key) === profile.attestation_key_id &&
    await digest(bytes(profile.receipt_public_key)) === profile.commissioning_reference.preserved_receipt_xy_sha256,
    'Hardware profile commissioning or key ID mismatch');
  await Promise.all([importPoint(profile.attestation_public_key), importPoint(profile.receipt_public_key)]);
  return digest(encoder.encode(JSON.stringify(canonical(profile))));
}

export function checkCardIdentity(card, { origin, badge, tokenId, owner, wallet }) {
  const network = 'ccd:4221332d34e1694168c2a0c0b3fd0f27';
  const registry = network + ':12802.0';
  const badges = card.capabilities?.extensions?.filter(e =>
    e.uri === 'https://docs.concordium.com/a2a-extensions/concordium-badge/v1');
  const params = badges?.[0]?.params;
  requireValue(new URL(card.url).origin === origin && badges?.length === 1 &&
    params?.tokenAddress === network + '/cis-2:' + badge && params.owner?.account === network + ':' + owner &&
    (params.agentWallet == null || params.agentWallet === network + ':' + wallet) &&
    params.contracts?.cis8004 === registry && params.contracts.cis8 === network + ':12801.0' &&
    typeof params.verify === 'string' && !!params.verify.trim() && card.registrations?.some(r =>
      r.agentRegistry === registry && r.agentId === Number(tokenId)), 'Agent Card registry identity mismatch');
}

export async function extractCardHardwareProfile(card) {
  const extensions = card.capabilities?.extensions?.filter(e => e.uri === extensionUri);
  requireValue(extensions?.length === 1, 'Expected one card hardware profile');
  const params = extensions[0].params;
  requireValue(await hardwareProfileHash(params.profile) === params.hardware_profile_sha256, 'Card hardware profile hash mismatch');
  return params;
}

function requireLowS(signature) {
  const r = BigInt('0x' + signature.slice(0,64)), s = BigInt('0x' + signature.slice(64));
  requireValue(r > 0n && r < order && s > 0n && s <= order / 2n, 'Noncanonical P-256 signature');
}

async function verifySignature(key, message, signature) {
  requireLowS(signature);
  return crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, key, bytes(signature), bytes(message));
}

export function parsePlatformAttestationV1(evidence) {
  requireHex(evidence, 884);
  const part = (from, to) => evidence.slice(from * 2, to * 2);
  requireValue(part(0,27) === hex(encoder.encode('MFG_PLATFORM_ATTESTATION_V1')) &&
    part(27,36) === '000100000134030000' && part(196,212) === uuid &&
    part(308,312) === '00020040' && part(376,378) === '0040', 'Invalid opening attestation header');
  const signature = part(378,442);
  requireLowS(signature);
  return { purpose: 3, challenge: part(36,68), device_id: part(68,100), attestation_key_id: part(100,132),
    receipt_public_key: part(132,196), ta_uuid: part(196,212), ta_shdr_measurement: part(212,244),
    ta_runtime_measurement: part(244,276), tee_runtime_measurement: part(276,308),
    attestation_public_key: part(312,376), transcript: part(0,308), signature };
}

export async function verifyPlatformAttestationV1(evidence, { expectedChallengeHex, hardwareProfile } = {}) {
  const att = parsePlatformAttestationV1(evidence);
  requireValue(expectedChallengeHex === undefined || expectedChallengeHex === att.challenge, 'Opening challenge mismatch');
  requireValue(await keyId(att.attestation_public_key) === att.attestation_key_id, 'Attestation key ID mismatch');
  await importPoint(att.receipt_public_key);
  requireValue(await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, await importPoint(att.attestation_public_key),
    bytes(att.signature), bytes(att.transcript)), 'Invalid platform signature');
  if (hardwareProfile !== undefined) {
    await hardwareProfileHash(hardwareProfile);
    for (const k of identity) requireValue(att[k] === hardwareProfile[k], 'Hardware profile mismatch: ' + k);
    for (const k of measurements) requireValue(att[k] === hardwareProfile.measurements[k], 'Measurement mismatch: ' + k);
  }
  return { ...att, opening_attestation_hash: await digest(bytes(evidence)) };
}

export async function verifyOpeningQuote(q, challenge, { profile, hardware_profile_sha256 }) {
  requireHex(challenge, 64);
  requireValue(q.attestation_state === 'verified' && q.opening_challenge === challenge &&
    q.hardware_profile_sha256 === hardware_profile_sha256, 'Opening quote hardware profile or challenge mismatch');
  const att = await verifyPlatformAttestationV1(q.opening_attestation_hex, { expectedChallengeHex: challenge, hardwareProfile: profile });
  requireValue(att.opening_attestation_hash === q.opening_attestation_hash, 'Opening attestation hash mismatch');
  return att;
}

export async function verifyRelayBundle(bundle, session, profile) {
  const dispatch = await verifyPlatformAttestationV1(bundle.platform_attestation_evidence_hex, { hardwareProfile: profile });
  const same = bundle.platform_attestation_evidence_hex === session.opening_attestation_hex;
  requireValue(bundle.source === 'jetson_optee_live' && bundle.lease_id === session.job_id &&
    dispatch.receipt_public_key === session.attested_receipt_public_key &&
    (bundle.receipt_public_key === undefined || bundle.receipt_public_key === dispatch.receipt_public_key) &&
    ((same && bundle.prepayment_attestation_hex === undefined && bundle.prepayment_challenge_hex === undefined) ||
      (bundle.prepayment_attestation_hex === session.opening_attestation_hex &&
       bundle.prepayment_challenge_hex === session.opening_challenge && (same || dispatch.challenge !== session.opening_challenge))),
    'Dispatch evidence differs from paid opening');

  const zero = '00'.repeat(32);
  requireHex(bundle.client_pubkey, 128);
  requireHex(bundle.prc_agreement, 432);
  const customer = await importPoint(bundle.client_pubkey);
  const cell = await importPoint(dispatch.receipt_public_key);
  const agreement = bundle.prc_agreement.slice(0, 304);
  requireValue(agreement.startsWith(hex(encoder.encode('PRC-LEASE-AGREEMENT-V1\0')) + session.job_id + bundle.client_pubkey) &&
    parseInt(agreement.slice(-2), 16) === session.scope_mask &&
    await verifySignature(customer, agreement, bundle.prc_agreement.slice(304)), 'Invalid session agreement');

  const domain = await digest(encoder.encode('JETSON_MFG_RECEIPT_V2'));
  const openingCommand = await digest(bytes(session.job_id + bundle.client_pubkey));
  const agreementHash = await digest(bytes(agreement));
  const receipts = bundle.terminal_receipt ? [...bundle.receipts, bundle.terminal_receipt] : bundle.receipts;
  let previous = zero, origin = zero;
  for (const [i, raw] of receipts.entries()) {
    requireHex(raw, 668);
    const command = raw.slice(136, 200), sensor = raw.slice(202, 266);
    const terminal = i === bundle.receipts.length;
    requireValue(raw.startsWith(session.job_id + i.toString(16).padStart(2, '0') + '000000' + previous) &&
      raw.slice(284, 412) === domain + origin && raw.slice(200, 202) === '00' && raw.slice(266, 268) === '00' &&
      await verifySignature(cell, raw.slice(0, 412), raw.slice(412, 540)), 'Invalid hardware receipt');
    if (i === 0) requireValue(command === openingCommand && sensor === agreementHash, 'Invalid opening receipt');
    if (terminal) requireValue(command === zero && sensor === zero && raw.slice(540) === zero + zero, 'Invalid terminal receipt');
    else {
      requireValue(command !== zero && sensor !== zero &&
        await verifySignature(customer, raw.slice(0, 540) + zero + zero, raw.slice(540)), 'Invalid co-signed receipt');
    }
    previous = await digest(bytes(raw));
    if (i === 0) origin = previous;
  }
}
