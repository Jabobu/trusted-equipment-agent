// Check that the cell's owned availability note is AVAILABLE at the expected
// epoch, by simulating registry.occupy_for_open. Nothing is sent.
//
//   main(['--node', URL, '--wallet-alias', ALIAS, '--registry', ADDRESS,
//         '--cell-commitment', HEX, '--epoch', HEX, '--out', FILE])
//
// occupy_for_open consumes the caller's AvailabilityNote for the commitment
// and asserts O2 (epoch equals the snapshot) and O3 (mode AVAILABLE), so the
// simulation passes only if the next lease could really open. The deal terms
// commitment is a random nonzero field: it only has to be nonzero here.
// Run it through run_actor.mjs as the cell with `transactions: 0`, inside the
// Jetson's actor container. Ported from the first Jetson acceptance attempt's
// availability probe.
import {writeFileSync} from 'node:fs';
import {createRequire} from 'node:module';
import {join} from 'node:path';
import {pathToFileURL} from 'node:url';

const REQUIRED = ['node', 'wallet-alias', 'registry', 'cell-commitment', 'epoch', 'out'];
const hex = x => '0x' + String(x).toLowerCase().replace(/^0x/, '').padStart(64, '0');

function parse(argv) {
  const out = {};
  for (let i = 0; i < argv.length; i += 2) {
    if (!argv[i]?.startsWith('--') || argv[i + 1] === undefined) throw Error(`bad argument ${argv[i]}`);
    out[argv[i].slice(2)] = argv[i + 1];
  }
  for (const k of REQUIRED) if (!out[k]) throw Error(`--${k} is required`);
  for (const k of ['registry', 'cell-commitment', 'epoch']) {
    if (!/^(0x)?[0-9a-fA-F]{1,64}$/.test(out[k])) throw Error(`--${k} is not a field or address`);
  }
  return out;
}

export async function main(argv) {
  const a = parse(argv);
  const az = process.env.LEASE_ACCEPTANCE_AZTEC_DIR;
  if (!az) throw Error('LEASE_ACCEPTANCE_AZTEC_DIR is not set (run_actor.mjs sets it)');
  const req = createRequire(join(az, 'package.json'));
  const load = n => import(pathToFileURL(req.resolve(n)).href);
  const imp = p => import(pathToFileURL(join(az, p)).href);
  const [api, addresses, fields, native, registryApi] = await Promise.all([
    load('@aztec-labs/aztec.js/node'), load('@aztec-labs/aztec.js/addresses'), load('@aztec-labs/aztec.js/fields'),
    imp('scripts/lib/native_wallet.ts'), imp('registry_contract/artifacts/DeviceRegistry.ts')]);
  const node = api.createAztecNodeClient(a.node);
  const head = await node.getBlockNumber('proposed');
  const wallet = await native.createNativeWallet(node, {ephemeral: false});
  try {
    const accounts = (await wallet.getAccounts()).filter(x => x.alias === a['wallet-alias']);
    if (accounts.length !== 1) throw Error(`wallet alias ${a['wallet-alias']} not found exactly once`);
    const account = accounts[0].item;
    const registry = await registryApi.DeviceRegistryContract.at(addresses.AztecAddress.fromStringUnsafe(a.registry), wallet);
    let terms;
    do { terms = fields.Fr.random(); } while (terms.isZero());
    let available = true, reason = null;
    try {
      await registry.methods.occupy_for_open(fields.Fr.fromString(hex(a['cell-commitment'])), fields.Fr.fromString(hex(a.epoch)), terms)
        .simulate({from: account});
    } catch (e) {
      // O1/O2/O3 are the contract's availability assertions; anything else is an environment error.
      const m = String(e?.message || e);
      if (!/O1: no availability note|O2: stale availability epoch|O3: availability mode not AVAILABLE/.test(m)) throw e;
      available = false;
      reason = m.match(/O[123]: [^"'\n]*/)[0];
    }
    const after = await node.getBlockNumber('proposed');
    writeFileSync(a.out, JSON.stringify({schema: 'lease_acceptance_cell_availability/v1', alias: a['wallet-alias'],
      account: String(account).toLowerCase(), registry: String(a.registry).toLowerCase(), cell_commitment: hex(a['cell-commitment']),
      availability_epoch: hex(a.epoch), available, reason, head_number: Number(head), head_after: Number(after),
      read_unix: Date.now() / 1000}, null, 2) + '\n', {mode: 0o600});
  } finally {
    await wallet.stop?.();
  }
}
