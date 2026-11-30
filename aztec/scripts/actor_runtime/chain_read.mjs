// Read-only provider chain views. Run under run_actor.mjs with zero sends.
import {writeFileSync} from 'node:fs';
import {createRequire} from 'node:module';
import {join} from 'node:path';
import {pathToFileURL} from 'node:url';
import {blockHash} from './guards.mjs';

const HASH = /^0x[0-9a-f]{64}$/;
const LEASE_ID = /^[0-9a-f]{64}$/;
const MAX_TERMINAL_CHANNELS = 16;

export async function readChannelViews(node, channel, account, fieldFromAny) {
  const before = await node.getBlockNumber('proposed');
  const firstBlock = await node.getBlock(before);
  const firstHash = await blockHash(firstBlock);
  const names = ['status', 'acceptance_deadline_block', 'challenge_window', 'deal_terms_commitment',
    'latest_receipt_hash', 'settled_sequence', 'final_receipt_hash'];
  const result = {block: Number(before)};
  for (const name of names) {
    const value = (await channel.methods[`get_${name}`]().simulate({from: account})).result;
    // The same decoder used by the project's on-chain preflight supports Fr,
    // bigint and the SDK's other field representations.
    result[name] = fieldFromAny(value, name).toString();
  }
  const after = await node.getBlockNumber('proposed');
  const lastBlock = await node.getBlock(after);
  const lastHash = await blockHash(lastBlock);
  if (String(before) !== String(after) || firstHash !== lastHash)
    throw Error('chain head changed during channel read');
  return result;
}

async function finalizedHead(node, minimumBlock) {
  const number = await node.getBlockNumber('proposed');
  if (!Number.isSafeInteger(number) || number < minimumBlock) throw Error('invalid finalized channel read height');
  const hash = await blockHash(await node.getBlock(number));
  if (!HASH.test(hash)) throw Error('invalid finalized channel read head');
  return {number, hash};
}

export async function readRetiredChannelObservation(channel, account, fieldFromAny) {
  const read = async name => {
    const {result} = await channel.methods[`get_${name}`]().simulate({from: account});
    return fieldFromAny(result, name).toBigInt();
  };
  const status = await read('status');
  const latest = await read('latest_receipt_hash');
  const final = await read('final_receipt_hash');
  const sequence = await read('settled_sequence');
  return {status: Number(status), latest_receipt_hash: '0x' + latest.toString(16).padStart(64, '0'),
    final_receipt_hash: '0x' + final.toString(16).padStart(64, '0'), settled_sequence: Number(sequence)};
}

export async function readFinalizedChannels(node, requests, minimumBlock, channelStatus, TxHash) {
  const retired = row => row.kind === 'retired_unopened';
  if (!Number.isSafeInteger(minimumBlock) || minimumBlock < 0 || !Array.isArray(requests) ||
      requests.length < 1 || requests.length > MAX_TERMINAL_CHANNELS ||
      !requests.every(row => row && Object.keys(row).length === 3 &&
        typeof row.lease_id === 'string' && LEASE_ID.test(row.lease_id) &&
        typeof row.channel === 'string' && HASH.test(row.channel) &&
        (retired(row) || typeof row.open_tx === 'string' && HASH.test(row.open_tx))) ||
      ['lease_id', 'channel'].some(key => new Set(requests.map(row => row[key])).size !== requests.length) ||
      new Set(requests.filter(row => !retired(row)).map(row => row.open_tx)).size !== requests.filter(row => !retired(row)).length)
    throw Error('invalid finalized channel requests');

  const before = await finalizedHead(node, minimumBlock);
  const rows = [];
  for (const request of requests) {
    if (retired(request)) {
      let observation = {status: null, latest_receipt_hash: null, final_receipt_hash: null, settled_sequence: null};
      try {
        const value = await channelStatus(request.channel, request.kind);
        if (value && Object.keys(value).length === 4 &&
            Number.isInteger(value.status) && value.status >= 0 && value.status <= 4 &&
            typeof value.latest_receipt_hash === 'string' && HASH.test(value.latest_receipt_hash) &&
            typeof value.final_receipt_hash === 'string' && HASH.test(value.final_receipt_hash) &&
            Number.isSafeInteger(value.settled_sequence) && value.settled_sequence >= 0)
          observation = value;
      } catch {
        // Unknown evidence is not a terminal observation.
      }
      rows.push({...request, ...observation});
      continue;
    }
    let status = null;
    let open_mined = false;
    try {
      status = await channelStatus(request.channel);
      if (!Number.isInteger(status) || status < 0 || status > 4) status = null;
      if (status === 4) {
        const receipt = await node.getTxReceipt(TxHash.fromString(request.open_tx));
        open_mined = receipt?.isMined() === true && receipt.hasExecutionSucceeded() === true &&
          String(receipt.txHash) === request.open_tx &&
          Number.isSafeInteger(receipt.blockNumber) && receipt.blockNumber >= 0 &&
          receipt.blockNumber <= before.number;
      }
    } catch {
      // The ordinary watcher will reobserve any lease without positive evidence.
      open_mined = false;
    }
    rows.push({...request, status, open_mined});
  }
  const after = await finalizedHead(node, minimumBlock);
  if (before.number !== after.number || before.hash !== after.hash)
    throw Error('chain head changed during finalized channel read');
  return {schema: 'provider_finalized_channels/v1', before, after, rows};
}

export async function main(argv) {
  const a = {};
  for (let i = 0; i < argv.length; i += 2) {
    if (!argv[i]?.startsWith('--') || argv[i + 1] === undefined) throw Error('bad argument');
    a[argv[i].slice(2)] = argv[i + 1];
  }
  if (!a.node || !a.mode || !a.out) throw Error('node, mode and out are required');
  const az = process.env.LEASE_ACCEPTANCE_AZTEC_DIR;
  if (!az) throw Error('LEASE_ACCEPTANCE_AZTEC_DIR is required');
  const req = createRequire(join(az, 'package.json'));
  const load = n => import(pathToFileURL(req.resolve(n)).href);
  const imp = p => import(pathToFileURL(join(az, p)).href);
  const api = await load('@aztec-labs/aztec.js/node');
  const node = api.createAztecNodeClient(a.node);
  let result;
  if (a.mode === 'block') {
    result = {block: Number(await node.getBlockNumber('proposed'))};
  } else if (a.mode === 'transaction') {
    const {TxHash} = await load('@aztec-labs/stdlib/tx');
    const receipt = await node.getTxReceipt(TxHash.fromString(a.hash));
    let status = 'unknown';
    if (receipt?.isMined?.()) {
      if (receipt.hasExecutionSucceeded()) status = 'mined';
      else if (receipt.hasExecutionReverted()) status = 'reverted';
    }
    // A dropped receipt does not establish that this transaction was never sent.
    result = {status};
  } else if (a.mode === 'channel' || a.mode === 'finalized-channels') {
    if (!a['wallet-alias'] || (a.mode === 'channel' && !a.channel))
      throw Error('channel and wallet alias required');
    const [addresses, native, channelApi, checks, preflight] = await Promise.all([
      load('@aztec-labs/aztec.js/addresses'), imp('scripts/lib/native_wallet.ts'),
      imp('contract/artifacts/ManufacturingChannel.ts'), imp('scripts/lib/contract_instance_checks.ts'),
      imp('scripts/lib/onchain_preflight.ts')]);
    const wallet = await native.createNativeWallet(node, {ephemeral: false});
    try {
      const accounts = (await wallet.getAccounts()).filter(x => x.alias === a['wallet-alias']);
      if (accounts.length !== 1) throw Error('wallet alias not found exactly once');
      const account = accounts[0].item;
      const openChannel = async channelAddress => {
        const address = addresses.AztecAddress.fromStringUnsafe(channelAddress);
        await checks.registerAndVerifyPublishedContractInstance({address, artifact: channelApi.ManufacturingChannelContract.artifact,
          wallet, aztecNode: node, assertions: {requireSuppliedInstance: false, requireComputedAddressMatch: false, requireInitialized: true}});
        return channelApi.ManufacturingChannelContract.at(address, wallet);
      };
      if (a.mode === 'channel') {
        result = await readChannelViews(node, await openChannel(a.channel), account, preflight.fieldFromAny);
      } else {
        if (!/^(0|[1-9][0-9]*)$/.test(a['minimum-block'])) throw Error('invalid minimum block number');
        const {TxHash} = await load('@aztec-labs/stdlib/tx');
        result = await readFinalizedChannels(node, JSON.parse(a.requests), Number(a['minimum-block']), async (address, kind) => {
          const channel = await openChannel(address);
          if (kind === 'retired_unopened')
            return readRetiredChannelObservation(channel, account, preflight.fieldFromAny);
          const {result: status} = await channel.methods.get_status().simulate({from: account});
          return Number(preflight.fieldFromAny(status, 'status').toString());
        }, TxHash);
      }
    } finally { await wallet.stop?.(); }
  } else throw Error('unknown mode');
  writeFileSync(a.out, JSON.stringify(result) + '\n', {mode: 0o600});
}
