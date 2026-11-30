// Lab chain control: spend the customer's lab account on throwaway Registry
// deployments, under run_actor's account, transaction and chain guards.
import {readFileSync, writeFileSync} from 'node:fs';
import {join} from 'node:path';
import {pathToFileURL} from 'node:url';

export function parseArgs(argv) {
  const a = {};
  for (let i = 0; i < argv.length; i += 2) {
    const name = argv[i];
    if (!name?.startsWith('--') || argv[i + 1] === undefined || name in a) throw Error(`bad argument ${name}`);
    a[name] = argv[i + 1];
  }
  const fields = ['--node', '--manifest', '--wallet-alias', '--count', '--out'];
  // Optional: the proposed head the caller computed the count from. The actor then
  // refuses before any send unless the chain is still at exactly that head.
  const optional = '--expected-head' in a ? 1 : 0;
  if (Object.keys(a).length !== fields.length + optional || fields.some(k => !a[k])) throw Error('invalid or missing argument');
  if (!/^(0|[1-9][0-9]*)$/.test(a['--count']) || Number(a['--count']) > 16) throw Error('count must be 0..16');
  if (optional && !/^(0|[1-9][0-9]*)$/.test(a['--expected-head'])) throw Error('expected head must be a block number');
  return a;
}

// Injectable dependencies keep the send loop testable without a wallet or chain.
export async function advance(a, {node, createTestWallet, advanceBlocksByDeploy, registryFields, DeviceRegistryContract, write = writeFileSync}) {
  const manifest = JSON.parse(readFileSync(a['--manifest'], 'utf8'));
  const fields = registryFields(manifest);
  const {wallet, sendOpts} = await createTestWallet(a['--node'],
    {alias: a['--wallet-alias'], ephemeral: false, reuseExisting: true});
  try {
    const start = Number(await node.getBlockNumber('proposed'));
    if ('--expected-head' in a && start !== Number(a['--expected-head'])) {
      throw Error(`chain head ${start} is not the expected head ${a['--expected-head']}; nothing sent`);
    }
    await advanceBlocksByDeploy({n: Number(a['--count']), DeviceRegistryContract, wallet, sendOpts, ...fields});
    const end = Number(await node.getBlockNumber('proposed'));
    if (!Number.isSafeInteger(start) || !Number.isSafeInteger(end) || end < start + Number(a['--count'])) {
      throw Error('chain did not advance by the requested number of blocks');
    }
    write(a['--out'], JSON.stringify({schema: 'lease_acceptance_l2_advance/v1', count: Number(a['--count']),
      start_block: start, end_block: end}) + '\n', {mode: 0o600});
  } finally {
    await wallet.stop?.();
  }
}

export async function main(argv) {
  const a = parseArgs(argv);
  const az = process.env.LEASE_ACCEPTANCE_AZTEC_DIR;
  if (!az) throw Error('LEASE_ACCEPTANCE_AZTEC_DIR is not set');
  const imp = p => import(pathToFileURL(join(az, p)).href);
  const [api, registry, utils, manifest] = await Promise.all([
    imp('node_modules/@aztec-labs/aztec.js/dest/api/node.js'),
    imp('registry_contract/artifacts/DeviceRegistry.ts'),
    imp('scripts/lib/utils.ts'), imp('scripts/lib/distributed_registry_manifest.ts')]);
  await advance(a, {node: api.createAztecNodeClient(a['--node']), createTestWallet: utils.createTestWallet,
    advanceBlocksByDeploy: utils.advanceBlocksByDeploy, registryFields: manifest.registryDeploymentFieldsFromManifest,
    DeviceRegistryContract: registry.DeviceRegistryContract});
}
