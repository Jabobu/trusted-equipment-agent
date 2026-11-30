/** Canonical PRC lease agreement / immutable pre-HELLO intent (Stage C). */
import { createHash, createPublicKey, verify as cryptoVerify } from 'node:crypto';

const AGREEMENT_DOMAIN = Buffer.from('PRC-LEASE-AGREEMENT-V1\0', 'ascii');
const INTENT_DOMAIN = Buffer.from('PRC-LEASE-INTENT-V1\0', 'ascii');
const N = BigInt('0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551');

function fixed(value: Uint8Array, size: number, name: string): Buffer {
  if (!(value instanceof Uint8Array) || value.length !== size || !value.some(x => x !== 0))
    throw new Error(`invalid ${name}`);
  return Buffer.from(value);
}
function uint(value: bigint, size: number, name: string): Buffer {
  if (typeof value !== 'bigint' || value < 1n || value >= (1n << BigInt(8 * size)))
    throw new Error(`invalid ${name}`);
  const out = Buffer.alloc(size);
  if (size === 4) out.writeUInt32BE(Number(value)); else out.writeBigUInt64BE(value);
  return out;
}
export interface Agreement {
  jobId: Uint8Array; customerXy: Uint8Array; policyFingerprint: Uint8Array; scopeMask: number;
}
export function encodeAgreement(a: Agreement): Buffer {
  if (!Number.isInteger(a.scopeMask) || a.scopeMask < 1 || a.scopeMask > 3) throw new Error('invalid scope');
  return Buffer.concat([AGREEMENT_DOMAIN, fixed(a.jobId,32,'job'), fixed(a.customerXy,64,'customer'),
    fixed(a.policyFingerprint,32,'policy'), Buffer.from([a.scopeMask])]);
}
export interface Intent {
  jobId: Uint8Array; receipt0Hash: Uint8Array; customerXy: Uint8Array; policyFingerprint: Uint8Array;
  agreementHash: Uint8Array; receiptSequence: bigint; operationId: Uint8Array; runNonce: Uint8Array;
  scenario: number; operationIndex: number; staticCommandSha256: Uint8Array; bindingSha256: Uint8Array;
  controllerSeqMin: bigint; controllerSeqMax: bigint; maxExpiryNs: bigint;
}
export function deriveOperationId(jobId: Uint8Array, receipt0Hash: Uint8Array, receiptSequence: bigint): Buffer {
  if (typeof receiptSequence !== 'bigint' || receiptSequence < 1n || receiptSequence >= 0xffffffffn)
    throw new Error('invalid receipt sequence');
  const result = createHash('sha256').update(Buffer.concat([
    Buffer.from('PRC-LEASE-OPERATION-ID-V1\0', 'ascii'), fixed(jobId,32,'job'),
    fixed(receipt0Hash,32,'receipt0'), uint(receiptSequence,4,'receipt sequence')])).digest().subarray(0,16);
  if (!result.some(x => x !== 0)) throw new Error('invalid zero operation ID');
  return result;
}
export function deriveExecutionId(intentBody: Uint8Array): Buffer {
  if (!(intentBody instanceof Uint8Array) || intentBody.length !== 338) throw new Error('invalid intent body');
  const intentHash = createHash('sha256').update(intentBody).digest();
  const result = createHash('sha256').update(Buffer.concat([Buffer.from('PRC-LEASE-EXECUTION-ID-V1\0','ascii'),intentHash])).digest().subarray(0,16);
  if (!result.some(x => x !== 0)) throw new Error('invalid zero execution ID');
  return result;
}
export function encodeIntent(i: Intent): Buffer {
  if (!Number.isInteger(i.scenario) || i.scenario < 0 || i.scenario > 3 ||
      !Number.isInteger(i.operationIndex) || i.operationIndex < 0 || i.operationIndex > 1 ||
      (i.scenario !== 0 && i.operationIndex !== 0)) throw new Error('invalid scenario or operation');
  if (i.controllerSeqMin > i.controllerSeqMax || i.controllerSeqMax > 0x7fffffffffffffffn) throw new Error('invalid sequence bounds');
  if (typeof i.receiptSequence !== 'bigint' || i.receiptSequence >= 0xffffffffn) throw new Error('receipt sequence cannot advance safely');
  if (!fixed(i.operationId,16,'operation ID').equals(deriveOperationId(i.jobId,i.receipt0Hash,i.receiptSequence)))
    throw new Error('operation ID does not match lease receipt slot');
  return Buffer.concat([INTENT_DOMAIN, fixed(i.jobId,32,'job'), fixed(i.receipt0Hash,32,'receipt0'),
    fixed(i.customerXy,64,'customer'), fixed(i.policyFingerprint,32,'policy'), fixed(i.agreementHash,32,'agreement'),
    uint(i.receiptSequence,4,'receipt sequence'), fixed(i.operationId,16,'operation ID'), fixed(i.runNonce,16,'run nonce'),
    Buffer.from([i.scenario,i.operationIndex]), fixed(i.staticCommandSha256,32,'static command'),
    fixed(i.bindingSha256,32,'scene binding'), uint(i.controllerSeqMin,8,'controller sequence minimum'),
    uint(i.controllerSeqMax,8,'controller sequence maximum'), uint(i.maxExpiryNs,8,'maximum expiry')]);
}
export const digest = (raw: Uint8Array): Buffer => createHash('sha256').update(raw).digest();
/** Verify SHA-256 P-256 IEEE P1363 signature; reject malleable high-S signatures. */
export function verifyCustomer(raw: Uint8Array, signature: Uint8Array, xy: Uint8Array): boolean {
  try {
    const sig = fixed(signature,64,'signature');
    const r = BigInt('0x' + sig.subarray(0,32).toString('hex'));
    const s = BigInt('0x' + sig.subarray(32).toString('hex'));
    if (r <= 0n || r >= N || s <= 0n || s > N / 2n) return false;
    const point = fixed(xy,64,'customer');
    const publicKey = createPublicKey({key: {kty:'EC', crv:'P-256',
      x:point.subarray(0,32).toString('base64url'), y:point.subarray(32).toString('base64url')}, format:'jwk'});
    return cryptoVerify('sha256', raw, {key:publicKey, dsaEncoding:'ieee-p1363'}, sig);
  } catch { return false; }
}

const BN254 = BigInt('0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001');
const RULES_DOMAIN = Buffer.from('PRC-LEASE-RULES-V1\0', 'ascii');
/** Private terms wrapper retains the original rules CID and commits to the signed agreement body. */
export function prcRulesCid(originalRulesCid: Uint8Array, agreementBody: Uint8Array): Buffer {
  if (!(originalRulesCid instanceof Uint8Array) || originalRulesCid.length !== 32 ||
      BigInt('0x' + Buffer.from(originalRulesCid).toString('hex')) >= BN254) throw new Error('invalid original rules field');
  const body = Buffer.from(agreementBody);
  if (body.length !== 152 || !body.subarray(0,23).equals(AGREEMENT_DOMAIN)) throw new Error('invalid agreement');
  const reduced = BigInt('0x' + digest(Buffer.concat([RULES_DOMAIN, Buffer.from(originalRulesCid), digest(body)])).toString('hex')) % BN254;
  return Buffer.from(reduced.toString(16).padStart(64,'0'),'hex');
}
/** Verify the customer's exact signed opening agreement against independently selected terms. */
export function validateSignedAgreement(signed: Uint8Array, jobId: Uint8Array, customerXy: Uint8Array,
  policyFingerprint: Uint8Array, scopeMask: number): Buffer {
  const raw = Buffer.from(signed);
  if (raw.length !== 216) throw new Error('signed PRC agreement must be exactly 216 bytes');
  const body = raw.subarray(0,152), sig = raw.subarray(152);
  const expected = encodeAgreement({jobId, customerXy, policyFingerprint, scopeMask});
  if (!body.equals(expected) || !verifyCustomer(body,sig,customerXy)) throw new Error('PRC agreement does not match selected opening terms');
  return body;
}

/** Authentication for the optional profile marker on the opening envelope. */
export function prcProfileTranscript(jobId: Uint8Array, dealTermsCommitment: Uint8Array): Buffer {
  return Buffer.concat([Buffer.from('PRC-LEASE-PROFILE-V1\0','ascii'), fixed(jobId,32,'job'), fixed(dealTermsCommitment,32,'deal terms commitment')]);
}

/** Fail closed if the authenticated PRC marker, local profile pin, or terms is missing. */
export function validateProfileSelection(manifestProfile: unknown, signedProfile: unknown,
  termsPresent: boolean, profileSignature: Uint8Array | undefined, jobId: Uint8Array,
  dealTermsCommitment: Uint8Array, customerXy: Uint8Array): void {
  const prc = manifestProfile === 'prc_lease_v1';
  if (manifestProfile !== undefined && !prc) throw new Error('unsupported execution profile');
  if (signedProfile !== undefined && signedProfile !== 'prc_lease_v1') throw new Error('unsupported signed profile');
  if (prc !== (signedProfile === 'prc_lease_v1') || prc !== termsPresent)
    throw new Error('PRC profile markers and role-owned terms must agree');
  if (!prc) {
    if (profileSignature !== undefined) throw new Error('unexpected PRC profile signature');
    return;
  }
  if (!profileSignature || !verifyCustomer(prcProfileTranscript(jobId,dealTermsCommitment),profileSignature,customerXy))
    throw new Error('invalid customer-signed PRC profile');
}
