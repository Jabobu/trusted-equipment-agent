// Disposable Stage C local-chain test fixture only. Never use with production keys or services.
import { getInitialTestAccountsData } from '@aztec-labs/accounts/testing';
import { createAztecNodeClient } from '@aztec-labs/aztec.js/node';
import { createNativeWallet } from '../scripts/lib/native_wallet.ts';
if (process.argv.length !== 3 || process.env.NATIVE_ACTOR_NODE_IS_HOST_LOCAL !== '1')
    throw Error('requires isolated actor and host-local disposable test node');
const node = createAztecNodeClient(process.argv[2]);
if ((await node.getNodeInfo()).l1ChainId !== 31337)
    throw Error('requires local Anvil fixture chain');
const wallet = await createNativeWallet(node, {
    ephemeral: false
});
try {
    const [{ secret, salt, signingKey }] = await getInitialTestAccountsData();
    const account = await wallet.createSchnorrInitializerlessAccount(secret, salt, signingKey, 'prc-lease-scope-client');
    console.log('FIXTURE_ALIAS_READY', account.address.toString());
}
finally {
    await wallet.stop();
}
