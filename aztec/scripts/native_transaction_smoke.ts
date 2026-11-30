/** A disposable real-proof transaction on a local test network only. */
import { getInitialTestAccountsData } from '@aztec-labs/accounts/testing';
import { publishContractClass } from '@aztec-labs/aztec.js/deployment';
import { createAztecNodeClient } from '@aztec-labs/aztec.js/node';
import { Fr } from '@aztec-labs/aztec.js/fields';
import { HandshakeRegistryArtifact, getStandardHandshakeRegistry } from '@aztec-labs/standard-contracts/handshake-registry';
import { ChonkProof } from '@aztec-labs/stdlib/proofs';
import { Tx, TX_ERROR_INVALID_PROOF } from '@aztec-labs/stdlib/tx';
import { createFundedInitializerlessAccounts } from '@aztec-labs/wallets/testing';
import { createNativeWallet } from './lib/native_wallet.js';

if (process.env.NATIVE_ACTOR_NODE_IS_HOST_LOCAL !== '1' || !process.env.AZTEC_NODE_URL) {
    throw new Error('Smoke test requires an isolated actor relaying to a host-local test node');
}
const rpc = createAztecNodeClient(process.env.AZTEC_NODE_URL);
const info = await rpc.getNodeInfo();
if (info.l1ChainId !== 31337 || info.realProofs !== true) throw new Error('Smoke test requires local chain 31337 and real proofs');
let checked = false;
const node = new Proxy(rpc, {
    get(target, key) {
        if (key !== 'sendTx') return Reflect.get(target, key);
        return async (tx: Tx) => {
            if (tx.chonkProof.isEmpty()) throw new Error('Wallet supplied an empty Chonk proof');
            const fields = [...tx.chonkProof.fields];
            fields[fields.length - 1] = fields[fields.length - 1].add(Fr.ONE);
            const changed = new Tx(tx.txHash, tx.data, new ChonkProof(fields), tx.contractClassLogFields, tx.publicFunctionCalldata);
            const verdict = await target.isValidTx(changed);
            if (verdict.result !== 'invalid' || !verdict.reason.includes(TX_ERROR_INVALID_PROOF)) {
                throw new Error(`Expected proof-verifier rejection, received ${JSON.stringify(verdict)}`);
            }
            checked = true;
            console.log(`Node rejected the changed Chonk proof for ${tx.txHash}`);
            return target.sendTx(tx);
        };
    },
});
const wallet = await createNativeWallet(node, { ephemeral: true });
try {
    const [account] = await createFundedInitializerlessAccounts(wallet, await getInitialTestAccountsData());
    const { contractClass } = await getStandardHandshakeRegistry();
    if ((await wallet.getContractClassMetadata(contractClass.id)).isContractClassPubliclyRegistered) {
        throw new Error('HandshakeRegistry class already published; choose another fresh smoke artifact');
    }
    await (await publishContractClass(wallet, HandshakeRegistryArtifact)).send({ from: account.address });
    if (!checked || !(await wallet.getContractClassMetadata(contractClass.id)).isContractClassPubliclyRegistered) {
        throw new Error('Native transaction was not checked and mined');
    }
    console.log(`Native-only real-proof smoke published class ${contractClass.id}`);
} finally {
    await wallet.stop();
}
