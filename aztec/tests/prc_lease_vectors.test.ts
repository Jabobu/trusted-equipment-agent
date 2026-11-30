import { readFileSync } from 'node:fs';
import { createPrivateKey, sign } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { digest, deriveOperationId, deriveExecutionId, encodeAgreement, encodeIntent, verifyCustomer, prcProfileTranscript, prcRulesCid, validateProfileSelection, validateSignedAgreement } from '../scripts/lib/prc_lease.js';

const path = fileURLToPath(new URL('../../integration/prc-lease-scope/lease-v1-vectors.json', import.meta.url));
const v = JSON.parse(readFileSync(path, 'utf8'));
const b = (s: string) => Buffer.from(s, 'hex');
const af = v.agreement.fields, inf = v.intent.fields;
const agreement = {jobId:b(af.job_id), customerXy:b(af.customer_xy), policyFingerprint:b(af.policy_fingerprint), scopeMask:af.scope_mask};
const intent = {jobId:b(inf.job_id), receipt0Hash:b(inf.receipt0_hash), customerXy:b(inf.customer_xy),
  policyFingerprint:b(inf.policy_fingerprint), agreementHash:b(inf.agreement_hash), receiptSequence:BigInt(inf.receipt_sequence),
  operationId:b(inf.operation_id), runNonce:b(inf.run_nonce), scenario:inf.scenario, operationIndex:inf.operation_index,
  staticCommandSha256:b(inf.static_command_sha256), bindingSha256:b(inf.binding_sha256),
  controllerSeqMin:BigInt(inf.controller_seq_min), controllerSeqMax:BigInt(inf.controller_seq_max), maxExpiryNs:BigInt(inf.max_expiry_ns)};
describe('PRC lease cross-language vectors', () => {
  it('encodes and authenticates Python agreement and intent', () => {
    expect(deriveOperationId(intent.jobId,intent.receipt0Hash,intent.receiptSequence)).toEqual(intent.operationId);
    expect(deriveExecutionId(encodeIntent(intent)).toString('hex')).toBe(v.intent.execution_id_hex);
    for (const [raw, expected] of [[encodeAgreement(agreement),v.agreement],[encodeIntent(intent),v.intent]] as const) {
      expect(raw.toString('hex')).toBe(expected.encoded_hex);
      expect(digest(raw).toString('hex')).toBe(expected.sha256);
      expect(verifyCustomer(raw,b(expected.signature_hex),agreement.customerXy)).toBe(true);
      expect(verifyCustomer(Buffer.concat([raw,Buffer.from([0])]),b(expected.signature_hex),agreement.customerXy)).toBe(false);
    }
  });
  it('binds selected signed scope and original rules before deposit', () => {
    const body = encodeAgreement(agreement);
    const signed = Buffer.concat([body,b(v.agreement.signature_hex)]);
    const original = Buffer.alloc(32); original[31] = 9;
    expect(validateSignedAgreement(signed,agreement.jobId,agreement.customerXy,agreement.policyFingerprint,3)).toEqual(body);
    const wrapped = prcRulesCid(original,body);
    expect(wrapped).toHaveLength(32);
    expect(prcRulesCid(Buffer.alloc(32),body)).not.toEqual(wrapped);
    expect(prcRulesCid(original,encodeAgreement({...agreement,scopeMask:1}))).not.toEqual(wrapped);
    expect(() => validateSignedAgreement(signed,agreement.jobId,agreement.customerXy,agreement.policyFingerprint,1)).toThrow();
    expect(() => validateSignedAgreement(signed,Buffer.alloc(32,9),agreement.customerXy,agreement.policyFingerprint,3)).toThrow();
    expect(() => validateSignedAgreement(signed,agreement.jobId,agreement.customerXy,Buffer.alloc(32,9),3)).toThrow();
    const changed = Buffer.from(signed); changed[151] = 1;
    expect(() => validateSignedAgreement(changed,agreement.jobId,agreement.customerXy,agreement.policyFingerprint,1)).toThrow();
    expect(() => validateSignedAgreement(signed.subarray(0,215),agreement.jobId,agreement.customerXy,agreement.policyFingerprint,3)).toThrow();
    expect(() => prcRulesCid(Buffer.alloc(32,255),body)).toThrow();
  });
  it('rejects stripped, unpaired or altered PRC profile before deposit', () => {
    const xy = agreement.customerXy;
    const key = createPrivateKey({key:{kty:'EC',crv:'P-256',x:xy.subarray(0,32).toString('base64url'),
      y:xy.subarray(32).toString('base64url'),d:b(v.customer_test_private_scalar_hex).toString('base64url')},format:'jwk'});
    const terms = Buffer.alloc(32,7);
    const sig = sign('sha256',prcProfileTranscript(agreement.jobId,terms),{key,dsaEncoding:'ieee-p1363'});
    const order = BigInt('0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551');
    const scalar = BigInt('0x'+sig.subarray(32).toString('hex'));
    if (scalar > order/2n) Buffer.from((order-scalar).toString(16).padStart(64,'0'),'hex').copy(sig,32);
    const check = (manifest: unknown, signed: unknown, present: boolean, signature: Uint8Array | undefined, t=terms) =>
      validateProfileSelection(manifest,signed,present,signature,agreement.jobId,t,agreement.customerXy);
    expect(() => check('prc_lease_v1','prc_lease_v1',true,sig)).not.toThrow();
    expect(() => check(undefined,'prc_lease_v1',true,sig)).toThrow();
    expect(() => check('prc_lease_v1',undefined,true,undefined)).toThrow();
    expect(() => check('prc_lease_v1','prc_lease_v1',false,sig)).toThrow();
    expect(() => check('prc_lease_v1','prc_lease_v1',true,undefined)).toThrow();
    expect(() => check('prc_lease_v1','prc_lease_v1',true,sig,Buffer.alloc(32,8))).toThrow();
    expect(() => check(undefined,undefined,false,undefined)).not.toThrow();
  });
  it('rejects invalid encodings and changed signatures', () => {
    expect(() => encodeAgreement({...agreement,scopeMask:4})).toThrow();
    expect(() => encodeIntent({...intent,receiptSequence:0n})).toThrow();
    expect(() => encodeIntent({...intent,receiptSequence:0xffffffffn})).toThrow();
    expect(() => encodeIntent({...intent,controllerSeqMax:0x8000000000000000n})).toThrow();
    expect(encodeIntent({...intent,receiptSequence:0xfffffffen,operationId:deriveOperationId(intent.jobId,intent.receipt0Hash,0xfffffffen),controllerSeqMin:0x7fffffffffffffffn,controllerSeqMax:0x7fffffffffffffffn}).length).toBe(338);
    expect(() => encodeIntent({...intent,operationId:Buffer.alloc(16,1)})).toThrow();
    expect(() => encodeIntent({...intent,controllerSeqMin:20n})).toThrow();
    expect(() => encodeIntent({...intent,scenario:1})).toThrow();
    const altered = b(v.intent.signature_hex); altered[0] ^= 1;
    expect(verifyCustomer(encodeIntent(intent),altered,agreement.customerXy)).toBe(false);
  });
});
