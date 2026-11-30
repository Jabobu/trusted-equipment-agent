// Guards installed around an actor run.

// Use only the existing account for this role: refuse to create one, and
// refuse an alias that resolves to a different or uninitialized address.
export function installExistingAccountGuard({EmbeddedWallet, alias, address}) {
  if (!/^[a-z0-9-]+$/.test(alias) || !/^0x[0-9a-f]{64}$/.test(address)) throw Error('invalid account identity');
  const get = EmbeddedWallet.prototype.getAccounts, create = EmbeddedWallet.prototype.createSchnorrAccount;
  const metadata = EmbeddedWallet.prototype.getContractMetadata;
  if (typeof get !== 'function' || typeof create !== 'function' || typeof metadata !== 'function') throw Error('SDK account guard unavailable');
  let checked = false;
  EmbeddedWallet.prototype.getAccounts = async function (...args) {
    const all = await get.apply(this, args);
    if (!Array.isArray(all)) throw Error('bad wallet accounts');
    const matching = all.filter(x => x.alias === alias);
    if (matching.length !== 1 || String(matching[0].item).toLowerCase() !== address) throw Error(`account ${alias} does not resolve to ${address}`);
    checked = true;
    return all;
  };
  EmbeddedWallet.prototype.createSchnorrAccount = async () => { throw Error('account creation is not allowed in this step'); };
  EmbeddedWallet.prototype.getContractMetadata = async function (target, ...rest) {
    const m = await metadata.call(this, target, ...rest);
    if (String(target).toLowerCase() === address && m?.initializationStatus !== 'INITIALIZED') throw Error('account is not initialized');
    return m;
  };
  // checked(): the actor's wallet listed its accounts through this guard at least once.
  return {checked: () => checked, restore() {
    EmbeddedWallet.prototype.getAccounts = get;
    EmbeddedWallet.prototype.createSchnorrAccount = create;
    EmbeddedWallet.prototype.getContractMetadata = metadata;
  }};
}

// Sequential readiness: transaction 1 may be sent only while the chain head
// is still the one observed at the start of the step and the pool is empty;
// transaction n only once n-1 succeeded and nothing else has landed since.
// The step's own start is the observation point, so no separately reviewed
// head can go stale.
// Node getBlock() returns BlockResponse with a hash value; L2Block has hash().
export async function blockHash(block) {
  if (!block) throw Error('chain block unavailable');
  const value = typeof block.hash === 'function' ? await block.hash() : block.hash;
  if (value == null || String(value).length === 0) throw Error('chain block hash unavailable');
  return String(value).toLowerCase();
}

export async function observeChain(node, anchor) {
  const height = await node.getBlockNumber('proposed');
  const [head, pending, anchorBlock] = await Promise.all([
    node.getBlock(height), node.getPendingTxs(), anchor ? node.getBlock(anchor.number) : null]);
  const headHash = await blockHash(head);
  if (anchor && await blockHash(anchorBlock) !== anchor.hash) throw Error(`anchor block ${anchor.number} does not match: the chain is not the expected one`);
  if (!Array.isArray(pending) || pending.length) throw Error(`transaction pool is not empty (${pending?.length})`);
  return {head_number: String(height), head_hash: headHash, observed_unix: Date.now() / 1000};
}

export function makeSequentialReadiness({node, start, count, anchor, readCapturedHash, txHash, extraReady = () => true,
  validSeconds = 300, now = () => Date.now() / 1000, sleep = ms => new Promise(r => setTimeout(r, ms))}) {
  if (!Number.isInteger(count) || count < 1 || count > 16) throw Error('invalid transaction count');
  const validUntil = start.observed_unix + validSeconds;
  return async ({stage, ordinal}) => {
    if (!['capture', 'forward'].includes(stage) || !Number.isInteger(ordinal) || ordinal < 1 || ordinal > count || !extraReady()) return false;
    while (true) {
      if (now() >= validUntil) return false;
      let expectedNumber, expectedHash;
      if (ordinal === 1) { expectedNumber = start.head_number; expectedHash = start.head_hash; }
      else {
        const hash = readCapturedHash(ordinal - 1);
        if (!/^0x[0-9a-f]{64}$/.test(hash)) throw Error('invalid captured predecessor hash');
        const receipt = await node.getTxReceipt(txHash(hash));
        if (!receipt?.blockHash || !receipt.hasExecutionSucceeded()) { await sleep(1000); continue; }
        expectedNumber = String(receipt.blockNumber); expectedHash = String(receipt.blockHash).toLowerCase();
      }
      const height = await node.getBlockNumber('proposed');
      const [block, pending, anchorBlock] = await Promise.all([node.getBlock(height), node.getPendingTxs(),
        anchor ? node.getBlock(anchor.number) : null]);
      const hash = await blockHash(block);
      const anchorHash = anchor ? await blockHash(anchorBlock) : null;
      const t = now();  // time is checked after every awaited read
      return t < validUntil && String(height) === expectedNumber && hash === expectedHash &&
        (!anchor || anchorHash === anchor.hash) &&
        Array.isArray(pending) && pending.length === 0 && extraReady();
    }
  };
}
