// Disposable Stage C local-chain test fixture only. Never use with production keys or services.
import { createAztecNodeClient } from '@aztec-labs/aztec.js/node';
import { createTestWallet } from '../scripts/lib/utils.ts';
if (process.argv.length !== 3 || process.env.NATIVE_ACTOR_NODE_IS_HOST_LOCAL !== '1') {
    throw new Error('requires isolated actor and host-local disposable test node');
}
if ((await createAztecNodeClient(process.argv[2]).getNodeInfo()).l1ChainId !== 31337) {
    throw new Error('requires local Anvil fixture chain');
}
const result = await createTestWallet(process.argv[2], {
    alias: 'prc-lease-scope-observer',
    ephemeral: false,
    reuseExisting: false,
    feePaymentMode: 'sponsored'
});
try {
    console.log('INITIALIZED_TEST_OBSERVER', result.address.toString());
}
finally {
    await result.wallet.stop();
}
