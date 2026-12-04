import { createHash } from 'node:crypto';
import { AccountAddress, BlockItemKind, TransactionHash, isSuccessTransaction } from '@concordium/web-sdk';
import { Refusal } from './policy.mjs';
import { getBlockHashInput } from '@concordium/web-sdk/grpc';
import { AccountTransactionV0, AccountTransactionV1, Payload, Transaction } from '@concordium/web-sdk/transactions';

export const blockHash = bytes => createHash('sha256').update(bytes).digest('hex');
const notFound = e => e.code === 'NOT_FOUND' || e.code === 5;

function usesNonce(item, sender, nonce) {
  if (item.rawBlockItem) {
    const raw = item.rawBlockItem;
    const type = raw[0] === BlockItemKind.AccountTransactionKind ? AccountTransactionV0 :
      raw[0] === BlockItemKind.AccountTransactionV1Kind ? AccountTransactionV1 : null;
    if (!type) return false;
    let header;
    try { ({ header } = type.deserialize(Uint8Array.from(raw.subarray(1)).buffer)); }
    catch { return false; } // An unknown payload cannot establish which transaction consumed this nonce.
    return header.nonce.value === nonce && AccountAddress.isAlias(header.sender, sender);
  }
  const header = (item.accountTransactionV1 ?? item.accountTransaction)?.header;
  return header && BigInt(header.sequenceNumber.value) === nonce &&
    AccountAddress.isAlias(AccountAddress.fromBuffer(header.sender.value), sender);
}

// The browser adds the only missing signature. Match the complete block-item hash
// using the stored header, payload and sponsor signature, even for rejected transfers.
function preparedMatches(item, final, payload, hash) {
  const raw = item.rawBlockItem;
  if (raw) {
    if (raw[0] !== BlockItemKind.AccountTransactionV1Kind || !Buffer.from(raw.subarray(-payload.length)).equals(payload))
      return false;
    final.signatures.sender = AccountTransactionV1.deserialize(Uint8Array.from(raw.subarray(1)).buffer).signatures.sender;
  } else {
    if (!item.accountTransactionV1) return false;
    const sigs = item.accountTransactionV1.signatures.senderSignatures.signatures;
    final.signatures.sender = Object.fromEntries(Object.entries(sigs).map(([i, keys]) => [i,
      Object.fromEntries(Object.entries(keys.signatures).map(([k, sig]) => [k, Buffer.from(sig.value).toString('hex')]))]));
  }
  return blockHash(Transaction.serializeBlockItem(final)) === hash;
}

export class SponsorChain {
  constructor(node, sponsorAddress) { this.node = node; this.sponsor = AccountAddress.fromBase58(sponsorAddress); }
  async snapshot() {
    const tip = await this.node.getBlockInfo(); // SDK default is last finalized
    const [info, rates] = await Promise.all([this.node.getAccountInfo(this.sponsor, tip.blockHash),
      this.node.getBlockChainParameters(tip.blockHash)]);
    const pendingRates = [];
    for await (const { effectiveTime, effect } of this.node.getBlockPendingUpdates(tip.blockHash)) {
      if (effect?.updateType === 'euroPerEnergy' || effect?.updateType === 'microGtuPerEuro')
        pendingRates.push({ effectiveTime: effectiveTime.value, type: effect.updateType, rate: effect.update });
    }
    return { tip, height: tip.blockHeight, balance: info.accountAvailableBalance.microCcdAmount, rates, pendingRates };
  }
  async sender(account, snapshot) {
    try { return await Promise.all([this.node.getAccountInfo(account, snapshot.tip.blockHash), this.node.getNextAccountNonce(account)]); }
    catch (error) { if (notFound(error)) throw new Refusal('invalid_sender'); throw error; }
  }
  async submitTransaction(bytes) {
    const response = await this.node.client.sendBlockItem({ blockItem: { oneofKind: 'rawBlockItem', rawBlockItem: bytes } }).response;
    if (Buffer.from(response.value).toString('hex') !== blockHash(bytes)) throw Error('Node returned unexpected hash');
  }
  async outcome(hash) {
    let state;
    try { state = await this.node.getBlockItemStatus(TransactionHash.fromHexString(hash)); }
    catch (e) { if (notFound(e)) return null; throw e; }
    if (!state) return null;
    if (state.status !== 'finalized') return { status: 'pending' };
    const summary = state.outcome.summary;
    if (summary?.type !== 'accountTransaction' || TransactionHash.toHexString(summary.hash) !== hash ||
        !summary.sponsor || !AccountAddress.isAlias(this.sponsor, summary.sponsor.sponsor))
      throw Error('Unexpected finalized summary');
    const block = await this.node.getBlockInfo(state.outcome.blockHash);
    return { status: isSuccessTransaction(summary) ? 'settled' : 'failed', transaction: hash,
      cost: summary.sponsor.cost.microCcdAmount, height: block.blockHeight };
  }
  async afterExpiry(row, tip) {
    const sender = AccountAddress.fromBase58(row.sender), nonce = BigInt(row.nonce);
    const unused = { status: 'expired', cost: 0, height: tip.blockHeight };
    if ((await this.node.getAccountInfo(sender, tip.blockHash)).accountNonce.value <= nonce) return unused;
    // At admission this account already existed and its finalized next nonce was
    // exactly the reserved nonce. Missing history inside this range is inconclusive.
    const block = await this.node.findEarliestFinalized(async ({ hash }) => {
      if (!hash) throw Error('Missing finalized block');
      return (await this.node.getAccountInfo(sender, hash)).accountNonce.value > nonce ? hash : undefined;
    }, BigInt(row.admitted_height), tip.blockHeight);
    if (!block) throw Error('Finalized nonce history unavailable');
    const final = row.status === 'prepared' && Transaction.finalize(Transaction.signableFromJSON(JSON.parse(row.transaction_json)));
    const payload = final && Buffer.from(Payload.serialize(final.payload));
    const items = this.node.client.getBlockItems(getBlockHashInput(block), { timeout: 15000 }).responses;
    for await (const item of items) {
      if (!usesNonce(item.blockItem, sender, nonce)) continue;
      const hash = Buffer.from(item.hash.value).toString('hex');
      if (item.blockItem.rawBlockItem && blockHash(item.blockItem.rawBlockItem) !== hash)
        throw Error('Block item hash mismatch');
      if (final ? preparedMatches(item.blockItem, final, payload, hash) : hash === row.transaction_hash)
        return this.outcome(hash);
      return unused;
    }
    throw Error('Finalized nonce-consuming transaction unavailable');
  }
}

export class Recovery {
  constructor(store, chain) {
    this.store = store;
    this.chain = chain;
    this.active = new Map();
  }
  step(row, finalizedTip) {
    if (!this.active.has(row.session_id)) {
      this.active.set(row.session_id, this.process(row, finalizedTip).finally(() => this.active.delete(row.session_id)));
    }
    return this.active.get(row.session_id);
  }
  async process(row, finalizedTip) {
    const signed = row.status === 'signed';
    let outcome = signed && await this.chain.outcome(row.transaction_hash);
    if (!outcome || outcome.status === 'pending') {
      const tip = finalizedTip ?? await this.chain.node.getBlockInfo();
      if (Math.floor(tip.blockSlotTime.getTime() / 1000) > row.expiry)
        outcome = await this.chain.afterExpiry(row, tip);
      else if (signed && !outcome) {
        // Rejection, duplicate submission and transport failure are ambiguous until finality.
        try { await this.chain.submitTransaction(row.signed_bytes); }
        catch { /* A duplicate or lost acknowledgement can already be final. Look up our persisted hash. */ }
        outcome = await this.chain.outcome(row.transaction_hash);
      }
    }
    if (outcome && outcome.status !== 'pending') this.store.finish(row.status, row, outcome);
  }
  async sweep() {
    if (this.sweeping) return this.sweeping;
    this.sweeping = (async () => {
      const { signed, prepared } = this.store.pending();
      const tip = prepared.length ? await this.chain.node.getBlockInfo() : undefined;
      const finalizedTime = tip && Math.floor(tip.blockSlotTime.getTime() / 1000);
      for (const row of [...signed, ...prepared]) {
        if (row.status === 'prepared' && finalizedTime <= row.expiry) continue;
        try { await this.step(row, tip); } catch { console.error('Rental sponsor recovery pending', row.session_id); }
      }
    })().finally(() => { this.sweeping = null; });
    return this.sweeping;
  }
}
