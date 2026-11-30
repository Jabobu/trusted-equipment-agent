import { getInitialTestAccountsData } from '@aztec-labs/accounts/testing';
import { publishContractClass, publishInstance } from '@aztec-labs/aztec.js/deployment';
import { createAztecNodeClient } from '@aztec-labs/aztec.js/node';
import { Fr } from '@aztec-labs/aztec.js/fields';
import { AuthRegistryArtifact, getStandardAuthRegistry } from '@aztec-labs/standard-contracts/auth-registry';
import { ChonkProof } from '@aztec-labs/stdlib/proofs';
import { Tx, TX_ERROR_INVALID_PROOF } from '@aztec-labs/stdlib/tx';
import { createFundedInitializerlessAccounts } from '@aztec-labs/wallets/testing';
import { getSponsoredFPCAddress } from './sponsored_fpc.js';

// Genesis funds these public fixture addresses before any wallet starts.
// The stock node performs private wallet calls when testAccounts is enabled.
const accounts = await getInitialTestAccountsData();
const args = process.argv.slice(2);
if (args.length === 1 && args[0] === '--addresses') {
    const addresses = [...accounts.map(a => a.address), await getSponsoredFPCAddress()];
    console.log(JSON.stringify(addresses.map(address => address.toString())));
} else if (args[0] === '--node' && (args.length === 2 || (args.length === 3 && args[2] === '--check-proof'))) {
    const url = new URL(args[1]);
    if (process.env.NATIVE_ACTOR_NODE_IS_HOST_LOCAL !== '1' ||
        !['127.0.0.1', 'localhost', '[::1]'].includes(url.hostname)) {
        throw new Error('The deterministic fixture accounts require a host-local upstream and an isolated actor');
    }
    const rpc = createAztecNodeClient(url.href);
    if ((await rpc.getNodeInfo()).l1ChainId !== 31337) throw new Error('Expected the local Anvil fixture chain');
    let checked = false;
    // On a fresh acceptance network, present the very same transaction with
    // one proof field changed before its valid counterpart enters the mempool.
    const node = args[2] === '--check-proof' ? new Proxy(rpc, {
        get(target, key) {
            if (key !== 'sendTx') return Reflect.get(target, key);
            return async (tx: Tx) => {
                if (!checked) {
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
                }
                return target.sendTx(tx);
            };
        },
    }) : rpc;
    const { createNativeWallet } = await import('./lib/native_wallet.js');
    const wallet = await createNativeWallet(node, { ephemeral: true });
    try {
        const [account] = await createFundedInitializerlessAccounts(wallet, accounts);
        const from = account.address;
        // Match the v6 local-network AuthRegistry bootstrap; init-less accounts
        // pay from their own genesis balances. Both publication steps are retryable.
        const { instance, contractClass } = await getStandardAuthRegistry();
        if (!(await wallet.getContractClassMetadata(contractClass.id)).isContractClassPubliclyRegistered) {
            await (await publishContractClass(wallet, AuthRegistryArtifact)).send({ from });
        }
        if (!(await wallet.getContractMetadata(instance.address)).isContractPublished) {
            await publishInstance(wallet, instance).send({ from });
        }
        if (!(await wallet.getContractMetadata(instance.address)).isContractPublished) {
            throw new Error('The local node did not publish the standard AuthRegistry');
        }
        if (args[2] === '--check-proof' && !checked) throw new Error('Proof check requires fresh genesis');
        console.log(`Published AuthRegistry at ${instance.address}`);
    } finally {
        await wallet.stop();
    }
} else {
    throw new Error('Usage: bootstrap_native_local.ts --addresses | --node http://127.0.0.1:PORT [--check-proof]');
}
