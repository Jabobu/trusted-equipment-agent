// Durable capture of every transaction an actor sends, before it is forwarded.
//
// The captured proved Tx bytes and the exact RPC body are fsynced before the
// node sees them. If a send is interrupted, the run directory holds exactly
// what may have reached the chain, so the outcome can be reconciled from the
// tx hash instead of guessed. Any deviation (a second concurrent send, a
// changed body on retry, a send outside the allowed count) poisons the hook
// and fails the actor.
//
// Ported from the per-case capture module of the first Jetson acceptance
// attempt, generalized to any actor and transaction count.
import {createHash} from 'node:crypto';
import {openSync, closeSync, writeFileSync, fsyncSync, fchmodSync, lstatSync, realpathSync, constants} from 'node:fs';
import {join} from 'node:path';

const sha = b => createHash('sha256').update(b).digest('hex');
const hex32 = /^0x[0-9a-f]{64}$/;

export function createDurableWriter(dir) {
  const st = lstatSync(dir);
  if (!st.isDirectory() || st.isSymbolicLink() || st.uid !== process.getuid() || (st.mode & 0o777) !== 0o700 || realpathSync(dir) !== dir)
    throw Error(`unsafe capture directory ${dir}`);
  return (name, raw) => {
    if (!/^[a-z0-9][a-z0-9.-]*$/.test(name) || !Buffer.isBuffer(raw)) throw Error('invalid capture output');
    const fd = openSync(join(dir, name), constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600);
    try { fchmodSync(fd, 0o600); writeFileSync(fd, raw); fsyncSync(fd); } finally { closeSync(fd); }
    const parent = openSync(dir, constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW);
    try { fsyncSync(parent); } finally { closeSync(parent); }
  };
}

// Records a newly deployed channel's seed and instance before registration,
// so a channel created by an interrupted deploy can still be recovered.
export function installSeedCapture({BaseWallet, channelArtifact, channelClassId, isSeed, serializeInstance, write}) {
  const original = BaseWallet.prototype.registerContract;
  if (typeof original !== 'function' || !channelArtifact || !hex32.test(channelClassId)) throw Error('invalid seed hook configuration');
  let captured = false, attempted = false, address;
  BaseWallet.prototype.registerContract = async function (instance, artifact, secret, ...rest) {
    const sameArtifact = artifact === channelArtifact;
    const current = String(instance?.currentContractClassId ?? '').toLowerCase();
    const initial = String(instance?.originalContractClassId ?? '').toLowerCase();
    if (current === channelClassId || initial === channelClassId || sameArtifact) {
      if (current !== channelClassId || initial !== channelClassId || (artifact !== undefined && !sameArtifact)) throw Error('channel class or artifact mismatch');
      const instanceAddress = String(instance?.address ?? '').toLowerCase();
      if (!hex32.test(instanceAddress)) throw Error('invalid channel address');
      if (secret !== undefined) {
        if (attempted || !sameArtifact || !isSeed(secret)) throw Error('duplicate or invalid channel seed');
        attempted = true;
        const seed = secret.toBuffer(), serialized = serializeInstance(instance);
        if (!Buffer.isBuffer(seed) || seed.length !== 32 || seed.every(x => x === 0) || !Buffer.isBuffer(serialized) || !serialized.length)
          throw Error('invalid channel seed or instance');
        write('channel-seed.json', Buffer.from(JSON.stringify({schema: 'lease-acceptance-channel-seed/v1', channel_address: instanceAddress,
          class_id: channelClassId, seed_hex: seed.toString('hex'), instance_hex: serialized.toString('hex')}) + '\n'));
        address = instanceAddress;
        const result = await original.call(this, instance, artifact, secret, ...rest);
        captured = true;
        return result;
      } else if (!captured || instanceAddress !== address) throw Error('channel registration without prior captured seed');
    }
    return await original.call(this, instance, artifact, secret, ...rest);
  };
  return {isCaptured: () => captured, restore: () => { BaseWallet.prototype.registerContract = original; }};
}

// `ready({stage, ordinal})` is awaited before capturing and again before
// forwarding each transaction; returning false or throwing aborts the send.
export function installTransactionCapture({BaseWallet, nodeUrl, serializeTx, isTx, write, ready, maxTransactions}) {
  if (typeof BaseWallet.prototype.sendTx !== 'function' || !/^https?:\/\/[^\s/]+(?:\/[^\s]*)?$/.test(nodeUrl) ||
      !Number.isInteger(maxTransactions) || maxTransactions < 0 || maxTransactions > 16)
    throw Error('invalid transaction capture configuration');
  const originalSend = BaseWallet.prototype.sendTx, originalFetch = globalThis.fetch;
  if (typeof originalFetch !== 'function') throw Error('fetch unavailable');
  let active = null, busy = false, poisoned = false, ordinal = 0;
  const sent = [];
  globalThis.fetch = async function (input, options = {}) {
    const target = String(input);
    let request;
    try {
      const method = String(options.method ?? 'GET').toUpperCase();
      if (method === 'POST' && target === nodeUrl && typeof options.body !== 'string') throw Error('node RPC POST body must be a string');
      if (method === 'POST' && typeof options.body === 'string') { try { request = JSON.parse(options.body); } catch { if (target === nodeUrl) throw Error('malformed node RPC body'); } }
      const batch = Array.isArray(request) ? request : request ? [request] : [];
      const sends = batch.filter(x => typeof x?.method === 'string' && /(?:^|_)sendTx$/i.test(x.method));
      if (!sends.length) return originalFetch(input, options);
      if (poisoned) throw Error('transaction capture is poisoned');
      if (target !== nodeUrl || !active || batch.length !== 1 || sends.length !== 1 || sends[0].method !== 'aztec_sendTx' ||
          !Array.isArray(sends[0].params) || sends[0].params.length !== 1) throw Error('unexpected send route or RPC shape');
      if (JSON.stringify(sends[0].params[0]) !== active.serializedTx) throw Error('RPC transaction does not match captured proved Tx');
      const raw = Buffer.from(options.body, 'utf8'), rawHash = sha(raw);
      if (active.rpcHash && active.rpcHash !== rawHash) throw Error('changed request on retry');
      if (!active.rpcHash) {
        write(`tx-${active.ordinal}-rpc.json`, raw);
        write(`tx-${active.ordinal}-rpc-meta.json`, Buffer.from(JSON.stringify({tx_hash: active.hash, rpc_body_sha256: rawHash, retry_policy: 'same-exact-body-only'}) + '\n'));
        active.rpcHash = rawHash;
      }
      active.attempts++;
      write(`tx-${active.ordinal}-forward-${active.attempts}.json`, Buffer.from(JSON.stringify({tx_hash: active.hash, rpc_body_sha256: rawHash, attempt: active.attempts}) + '\n'));
      if (!await ready({stage: 'forward', ordinal: Number(active.ordinal)})) throw Error('transaction no longer ready at forward boundary');
    } catch (error) { poisoned = true; throw error; }
    // Network errors alone may be retried by the SDK, with the identical body only.
    return await originalFetch(input, options);
  };
  BaseWallet.prototype.sendTx = async function (...args) {
    if (busy || poisoned) throw Error('concurrent or ambiguous transaction phase');
    busy = true;
    const node = this.aztecNode;
    try {
      this.aztecNode = new Proxy(node, {get(target, key) {
        if (key === 'sendTx') return async tx => {
          if (active || ordinal >= maxTransactions || !isTx(tx) || !await ready({stage: 'capture', ordinal: ordinal + 1}))
            throw Error('transaction outside capture boundary');
          if (!await tx.validateTxHash()) throw Error('proved Tx hash mismatch');
          const hash = String(tx.getTxHash()).toLowerCase(), binary = tx.toBuffer(), serializedTx = serializeTx(tx);
          if (!hex32.test(hash) || !Buffer.isBuffer(binary) || !binary.length || typeof serializedTx !== 'string') throw Error('invalid proved Tx');
          const number = String(++ordinal).padStart(2, '0');
          write(`tx-${number}.bin`, binary);
          write(`tx-${number}-meta.json`, Buffer.from(JSON.stringify({ordinal, tx_hash: hash, tx_binary_sha256: sha(binary),
            serialized_tx_sha256: sha(Buffer.from(serializedTx)), retry_policy: 'same-exact-body-only'}) + '\n'));
          active = {ordinal: number, hash, serializedTx, rpcHash: null, attempts: 0};
          try {
            const result = await target.sendTx(tx);
            if (!active.rpcHash || !active.attempts) throw Error('no captured network send');
            sent.push(hash);
            return result;
          } finally { active = null; }
        };
        const value = Reflect.get(target, key, target);
        return typeof value === 'function' ? value.bind(target) : value;
      }});
      return await originalSend.apply(this, args);
    } catch (error) { poisoned = true; throw error; }
    finally { this.aztecNode = node; busy = false; active = null; }
  };
  return {restore: () => { BaseWallet.prototype.sendTx = originalSend; globalThis.fetch = originalFetch; },
          count: () => ordinal, sent: () => [...sent], poisoned: () => poisoned};
}
