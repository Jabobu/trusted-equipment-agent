// Read a role's private token balance without sending anything.
//
//   main(['--node', URL, '--wallet-alias', ALIAS, '--token', ADDRESS, '--out', FILE])
//
// Run it through run_actor.mjs with `transactions: 0` and the role's
// `account`, so any send attempt or account creation fails the step.
// Ported from the first Jetson acceptance attempt's per-case balance readers.
import {writeFileSync} from 'node:fs';
import {createRequire} from 'node:module';
import {join} from 'node:path';
import {pathToFileURL} from 'node:url';

function parse(argv) {
  const out = {};
  for (let i = 0; i < argv.length; i += 2) {
    if (!argv[i]?.startsWith('--') || argv[i + 1] === undefined) throw Error(`bad argument ${argv[i]}`);
    out[argv[i].slice(2)] = argv[i + 1];
  }
  for (const k of ['node', 'wallet-alias', 'token', 'out']) if (!out[k]) throw Error(`--${k} is required`);
  return out;
}

export async function main(argv) {
  const a = parse(argv);
  const az = process.env.LEASE_ACCEPTANCE_AZTEC_DIR;
  if (!az) throw Error('LEASE_ACCEPTANCE_AZTEC_DIR is not set (run_actor.mjs sets it)');
  const req = createRequire(join(az, 'package.json'));
  const load = n => import(pathToFileURL(req.resolve(n)).href);
  const imp = p => import(pathToFileURL(join(az, p)).href);
  const [api, addresses, tokenApi, native, checks] = await Promise.all([
    load('@aztec-labs/aztec.js/node'), load('@aztec-labs/aztec.js/addresses'), load('@aztec-labs/noir-contracts.js/Token'),
    imp('scripts/lib/native_wallet.ts'), imp('scripts/lib/contract_instance_checks.ts')]);
  const node = api.createAztecNodeClient(a.node);
  const wallet = await native.createNativeWallet(node, {ephemeral: false});
  try {
    const accounts = (await wallet.getAccounts()).filter(x => x.alias === a['wallet-alias']);
    if (accounts.length !== 1) throw Error(`wallet alias ${a['wallet-alias']} not found exactly once`);
    const account = accounts[0].item;
    const token = addresses.AztecAddress.fromStringUnsafe(a.token);
    await checks.registerAndVerifyPublishedContractInstance({address: token, artifact: tokenApi.TokenContract.artifact,
      wallet, aztecNode: node, assertions: {requireSuppliedInstance: false, requireComputedAddressMatch: false, requireInitialized: true}});
    const {result} = await tokenApi.TokenContract.at(token, wallet).methods.balance_of_private(account).simulate({from: account});
    const height = await node.getBlockNumber('proposed');
    const finalized = await node.getBlockNumber('finalized');
    writeFileSync(a.out, JSON.stringify({schema: 'lease_acceptance_private_balance/v1', alias: a['wallet-alias'],
      account: String(account).toLowerCase(), token: a.token.toLowerCase(), balance: result.toString(),
      head_number: Number(height), finalized_number: Number(finalized), read_unix: Date.now() / 1000}, null, 2) + '\n', {mode: 0o600});
  } finally {
    await wallet.stop?.();
  }
}
