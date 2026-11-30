// Disposable Stage C local-chain test fixture only. Never use with production keys or services.
import { writeFileSync, writeSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { createAztecNodeClient } from '@aztec-labs/aztec.js/node';
import { DeviceRegistryContract } from '../registry_contract/artifacts/DeviceRegistry.ts';
import { createTestWallet, setupRegistryWithDevice, deployTokenAndMintToClient, loadSettlementBundle } from '../scripts/lib/utils.ts';
if (process.argv.length !== 4 || process.env.NATIVE_ACTOR_NODE_IS_HOST_LOCAL !== '1')
    throw Error('requires isolated actor and host-local disposable test node');
if ((await createAztecNodeClient(process.argv[2]).getNodeInfo()).l1ChainId !== 31337)
    throw Error('requires local Anvil fixture chain');
const output = process.argv[3];
const put = (name, value) => writeFileSync(`${output}/${name}`, JSON.stringify(value, null, 2) + '\n', {
    mode: 0o600,
    flag: 'wx'
});
let wallet;
try {
    const w = await createTestWallet(process.argv[2], {
        alias: 'prc-lease-scope-client',
        ephemeral: false,
        reuseExisting: true,
        feePaymentMode: 'preexisting_fee_juice'
    });
    wallet = w.wallet;
    const bundlePath = fileURLToPath(new URL('../data/test_device_bundle.json', import.meta.url));
    const bundle = loadSettlementBundle(bundlePath);
    const setup = await setupRegistryWithDevice({
        DeviceRegistryContract,
        wallet,
        sendOpts: w.sendOpts,
        bundle,
        owner: w.address
    });
    const registry = {
        address: setup.registry.address.toString(),
        owner: w.address.toString(),
        cellCommitment: setup.cellCommitment.toString(),
        chainContext: setup.chainContext.toString(),
        authority: setup.admissionAuthorityKeyHash.toString(),
        deviceRegVkHash: setup.deviceRegVkHash.toString(),
        txMetrics: setup.txMetrics
    };
    put('registered-device.json', registry);
    console.log('SYNTHETIC_REGISTERED', JSON.stringify(registry));
    const token = await deployTokenAndMintToClient({
        wallet,
        sendOpts: w.sendOpts,
        admin: w.address,
        client: w.address,
        amount: 1000n
    });
    const out = {
        ...registry,
        token: token.token.address.toString(),
        tokenMetrics: token.txMetrics
    };
    put('chain-setup.json', out);
    console.log('CHAIN_SETUP', JSON.stringify(out));
}
catch (error) {
    writeSync(2, String(error?.stack ?? error) + '\n');
    process.exitCode = 1;
}
finally {
    if (wallet)
        await wallet.stop();
}
