// Read-only node check and ephemeral native wallet initialization.
import { createAztecNodeClient } from '@aztec-labs/aztec.js/node';
import { createNativeWallet } from '../scripts/lib/native_wallet.ts';
const node = createAztecNodeClient(process.env.AZTEC_NODE_URL);
const info = await node.getNodeInfo();
if (info.nodeVersion !== '6.0.0' || info.realProofs !== true) throw Error('unexpected node');
console.log('NODE_READ_OK', JSON.stringify({ nodeVersion: info.nodeVersion, realProofs: info.realProofs, l1ChainId: info.l1ChainId }));
const wallet = await createNativeWallet(node, { ephemeral: true });
try { console.log('NATIVE_WALLET_INIT_OK', process.version, process.arch); }
finally { await wallet.stop(); }
