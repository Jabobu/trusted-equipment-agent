// In-memory finalized chain boundary. Signatures, SDK encoding, SQLite and recovery are real.
import { createHmac, createPublicKey, createPrivateKey } from 'node:crypto';
import { AccountAddress, BlockHash, CcdAmount, SequenceNumber, TransactionHash, buildBasicAccountSigner } from '@concordium/web-sdk';
import { AccountTransactionV1, Transaction } from '@concordium/web-sdk/transactions';
import { readFileSync, writeFileSync } from 'node:fs';
import { NETWORK, SPONSOR, sha256 } from '../src/config.mjs';
import { signSessionPurchase } from '../src/payment.mjs';
import { policyConfig } from '../facilitator/policy.mjs';
import { sponsorSigner } from '../facilitator/prepare.mjs';
import { SponsorStore } from '../facilitator/store.mjs';
import { Recovery, SponsorChain, blockHash } from '../facilitator/recover.mjs';
import { sponsorService } from '../facilitator/server.mjs';
import { hashJson, quoteUrl, sessionPurchaseTerms } from '../worker/src/browser/session-terms.js';
import { payer, payTo } from './registry-fixture.mjs';

import { createSyntheticHardware, createSyntheticV1Bundle, parsePlatformAttestationV1 } from '../src/v1-receipts.mjs';
import { profileFile } from '../src/hardware-profile.mjs';
import { hardwareProfileHash, measurements } from '../worker/src/browser/attestation.js';

export const hardware = createSyntheticHardware();
export const pin = JSON.parse(readFileSync(profileFile));
const sample = parsePlatformAttestationV1(createSyntheticV1Bundle({ hardware }).platform_attestation_evidence_hex);
for (const k of ['attestation_key_id','attestation_public_key','receipt_public_key','device_id']) pin[k] = sample[k].toString('hex');
for (const k of measurements) pin.measurements[k] = sample[k].toString('hex');
pin.commissioning_reference.preserved_receipt_xy_sha256 = sha256(sample.receipt_public_key).toString('hex');
export const pinHash = await hardwareProfileHash(pin);
export const testHoldKey = 'a5'.repeat(32);
export const holdMac = fields => createHmac('sha256', Buffer.from(testHoldKey, 'hex'))
  .update('concordium-rental-hold-v1\0').update(JSON.stringify(fields)).digest('hex');

export function sponsorFixture({ path = ':memory:', origin = 'https://lab.test', profile = pin, profileHash = pinHash, overrides = {} } = {}) {
  const config = Object.assign(policyConfig({ SERVER_URL: origin, PAY_TO: payTo, RENTAL_FEE_PAYER: SPONSOR,
    RENTAL_HOLD_KEY: testHoldKey }, profileHash, profile), overrides);
  const store = new SponsorStore(path);
  const tip = { blockHeight: 100n, blockHash: BlockHash.fromHexString('bb'.repeat(32)), blockSlotTime: new Date() };
  const wallet = { accountAddress: AccountAddress.fromBase58(payer), signer: buildBasicAccountSigner('11'.repeat(32)) };
  const key = createPrivateKey({ key: Buffer.from('302e020100300506032b657004220420' + '11'.repeat(32), 'hex'), format: 'der', type: 'pkcs8' });
  const verifyKey = Buffer.from(createPublicKey(key).export({ format: 'jwk' }).x, 'base64url').toString('hex');
  const info = { accountAddress: wallet.accountAddress, accountThreshold: 1, accountCredentials: {
    0: { value: { contents: { credentialPublicKeys: { threshold: 1, keys: { 0: { verifyKey } } } } } } },
    accountNonce: SequenceNumber.create(1), accountAvailableBalance: CcdAmount.fromMicroCcd(1000000n) };
  const state = { signs: 0, submissions: [], charges: new Map(), finalize: true, allFinal: true, balance: 100000000n };
  function land(bytes) {
    const hash = blockHash(bytes);
    if (!state.charges.has(hash)) {
      const tx = AccountTransactionV1.deserialize(Uint8Array.from(bytes.subarray(1)).buffer);
      if (info.accountNonce.value !== tx.header.nonce.value) throw Error('Duplicate nonce');
      info.accountNonce = SequenceNumber.create(tx.header.nonce.value + 1n);
      state.charges.set(hash, { bytes: Buffer.from(bytes), tx });
      tip.transactionCount = state.charges.size;
    }
    return hash;
  }
  const node = {
    getBlockInfo: async () => tip,
    getBlockChainParameters: async () => ({ euroPerEnergy: { numerator: 1n, denominator: 3n }, microGTUPerEuro: { numerator: 5n, denominator: 1n } }),
    getBlockPendingUpdates: () => [],
    getAccountInfo: async a => AccountAddress.toBase58(a) === SPONSOR ? { accountAvailableBalance: CcdAmount.fromMicroCcd(state.balance) } : info,
    getNextAccountNonce: async () => ({ nonce: info.accountNonce, allFinal: state.allFinal }),
    getBlockItemStatus: async txHash => {
      const hash = TransactionHash.toHexString(txHash);
      if (!state.charges.has(hash)) throw Object.assign(Error('not found'), { code: 'NOT_FOUND' });
      return { status: 'finalized', outcome: { blockHash: tip.blockHash, summary: { hash: txHash, type: 'accountTransaction',
        transactionType: state.reject ? 'failed' : 'transferWithMemo', sponsor: { sponsor: AccountAddress.fromBase58(SPONSOR),
          cost: CcdAmount.fromMicroCcd(450n) } } } };
    },
    findEarliestFinalized: async predicate => predicate({ hash: tip.blockHash }),
    client: {
      sendBlockItem: ({ blockItem: { rawBlockItem: bytes } }) => {
        state.submissions.push(Buffer.from(bytes));
        if (state.finalize) land(bytes);
        return { response: Promise.resolve({ value: Buffer.from(blockHash(bytes), 'hex') }) };
      },
      getBlockItems: () => ({ responses: Array.from(state.charges, ([hash, { bytes }]) => ({
        hash: { value: Buffer.from(hash, 'hex') }, blockItem: { rawBlockItem: bytes } })) }),
    },
  };
  const chain = new SponsorChain(node, SPONSOR);
  const recovery = new Recovery(store, chain), signer = sponsorSigner('22'.repeat(32));
  const service = sponsorService({ store, chain, config, recovery, waitMs: 0,
    signSponsor: tx => { state.signs++; return signer(tx); } });
  async function requests(id = '01'.repeat(32)) {
    const terms = { scheme: 'exact', network: NETWORK, asset: 'CCD', amount: config.priceMicroCcd,
      payTo, maxTimeoutSeconds: 120, extra: { feePayer: SPONSOR } };
    const opening_challenge = sha256(id).toString('hex');
    const { platform_attestation_evidence_hex: opening_attestation_hex } = createSyntheticV1Bundle({ hardware, challenge: opening_challenge });
    const opening_attestation_hash = sha256(Buffer.from(opening_attestation_hex, 'hex')).toString('hex');
    const fields = sessionPurchaseTerms(origin, 'cell-1', id, 'aa'.repeat(32), 3, Date.now() + 120000, terms,
      { opening_challenge, opening_attestation_hash, hardware_profile_sha256: profileHash });
    const resource = { url: origin + '/v1/robots/cell-1/sessions/' + id + '/pay' };
    const signed = await signSessionPurchase(wallet, info.accountNonce, fields, terms, resource);
    const evidence = { fields, opening_attestation_hex, hold_mac: holdMac(fields) };
    return { cli: { ...evidence, paymentRequirements: terms, paymentPayload: signed.payment, x402Version: 2 },
      browser: { ...evidence, paymentRequirements: terms, sender: payer, resource: quoteUrl(fields, await hashJson(fields)) } };
  }
  async function approve(prepared) {
    const signed = await Transaction.sign(Transaction.signableFromJSON(prepared.transaction), wallet.signer);
    return land(Transaction.serializeBlockItem(Transaction.finalize(signed)));
  }
  return { service, chain, node, config, info, state, recovery, requests, store, approve, tip };
}

// Exit abruptly inside the live settlement wait, before it can return a response.
if (['--crash-after-commit','--crash-mid-wait'].includes(process.argv[2])) {
  const profile = JSON.parse(process.argv[4]);
  const fixture = sponsorFixture({ path: process.argv[3], profile, profileHash: await hardwareProfileHash(profile) });
  if (process.argv[2] === '--crash-after-commit') fixture.chain.submitTransaction = () => process.exit(73);
  else {
    fixture.state.finalize = false;
    const original = fixture.chain.outcome.bind(fixture.chain);
    fixture.chain.outcome = hash => {
      if (fixture.state.submissions.length) {
        writeFileSync(process.argv[3] + '.submitted', fixture.state.submissions[0]);
        process.exit(74);
      }
      return original(hash);
    };
  }
  await fixture.service('/settle', JSON.parse(readFileSync(0, 'utf8')));
}
