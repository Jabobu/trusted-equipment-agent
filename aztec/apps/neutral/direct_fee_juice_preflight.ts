/**
 * Disposable local-lab bootstrap and smoke test for direct Fee Juice payment.
 *
 * Run from the exact persistent runtime directory later used by the actor.
 * `bootstrap` creates a fresh Schnorr account, bridges test Fee Juice through
 * the local L1 portal, and consumes the claim while deploying that account.
 * `smoke` reopens the initialized account and sends one disposable direct-paid
 * token deployment. Bootstrap receipts are not protocol cost measurements.
 */

import { createNativeWallet } from '../../scripts/lib/native_wallet.js';
import { NO_FROM } from '@aztec-labs/aztec.js/account';
import { createAztecNodeClient } from '@aztec-labs/aztec.js/node';
import { L1FeeJuicePortalManager } from '@aztec-labs/aztec.js/ethereum';
import {
    FeeJuicePaymentMethodWithClaim,
    SponsoredFeePaymentMethod,
} from '@aztec-labs/aztec.js/fee';
import { Fq, Fr } from '@aztec-labs/aztec.js/fields';
import { createLogger } from '@aztec-labs/aztec.js/log';
import { waitForL1ToL2MessageReady } from '@aztec-labs/aztec.js/messaging';
import { getFeeJuiceBalance } from '@aztec-labs/aztec.js/utils';
import { ContractInitializationStatus } from '@aztec-labs/aztec.js/wallet';
import { TokenContract } from '@aztec-labs/noir-contracts.js/Token';
import { SponsoredFPCContract } from '@aztec-labs/noir-contracts.js/SponsoredFPC';
import { EmbeddedWallet } from '@aztec-labs/wallets/embedded';
import { createExtendedL1Client } from '@aztec-labs/ethereum/client';
import { existsSync, mkdirSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { exit } from 'node:process';

import { receiptMetric } from '../../scripts/lib/utils.js';
import { simulateWithGasMetadata } from '../../scripts/lib/gas_measurement.js';
import { getSponsoredFPCInstance } from '../../scripts/sponsored_fpc.js';

type Action = 'bootstrap' | 'smoke';

interface Args {
    action?: Action;
    nodeUrl: string;
    l1RpcUrl?: string;
    walletAlias?: string;
    out?: string;
    dryRun: boolean;
    driveSetupBlocks: number;
}

function usage(): string {
    return `Usage:
  scripts/run_tsx_aztec_runtime.sh apps/neutral/direct_fee_juice_preflight.ts --action bootstrap \\
    --wallet-alias ALIAS --out bootstrap.json --l1-rpc-url http://HOST:8545

  scripts/run_tsx_aztec_runtime.sh apps/neutral/direct_fee_juice_preflight.ts --action smoke \\
    --wallet-alias ALIAS --out smoke.json

Options:
  --action bootstrap|smoke
  --node URL             Aztec node URL. Default: AZTEC_NODE_URL or localhost.
  --l1-rpc-url URL       Required for bootstrap. Default: ANVIL_RPC_URL.
  --wallet-alias ALIAS   Required persistent EmbeddedWallet alias.
  --out PATH             Required fresh JSON result path.
  --drive-setup-blocks N For bootstrap, submit N unrelated Token deployments
                         after one setup account deployment so the local
                         sequencer can ingest the L1 claim. These setup-only
                         receipts are excluded from protocol totals.
  --dry-run              Validate arguments and print the planned action only.

Bootstrap reads the disposable L1 private key only from ANVIL_PRIVATE_KEY.
The key and the consumed Fee Juice claim secret are never printed or stored.
`;
}

function parseArgs(argv: string[]): Args {
    const args: Args = {
        nodeUrl: process.env.AZTEC_NODE_URL ?? 'http://localhost:8080',
        l1RpcUrl: process.env.ANVIL_RPC_URL,
        dryRun: false,
        driveSetupBlocks: 0,
    };
    for (let i = 0; i < argv.length; i++) {
        const arg = argv[i];
        if (arg === '--help' || arg === '-h') {
            console.log(usage());
            exit(0);
        } else if (arg === '--action' && argv[i + 1]) {
            const value = argv[++i];
            if (value !== 'bootstrap' && value !== 'smoke') {
                throw new Error('--action must be bootstrap or smoke');
            }
            args.action = value;
        } else if (arg === '--node' && argv[i + 1]) {
            args.nodeUrl = argv[++i];
        } else if (arg === '--l1-rpc-url' && argv[i + 1]) {
            args.l1RpcUrl = argv[++i];
        } else if (arg === '--wallet-alias' && argv[i + 1]) {
            args.walletAlias = argv[++i];
        } else if (arg === '--out' && argv[i + 1]) {
            args.out = argv[++i];
        } else if (arg === '--drive-setup-blocks' && argv[i + 1]) {
            args.driveSetupBlocks = Number(argv[++i]);
        } else if (arg === '--dry-run') {
            args.dryRun = true;
        } else {
            throw new Error(`unknown or incomplete argument: ${arg}`);
        }
    }
    if (!args.action) throw new Error('--action is required');
    if (!args.walletAlias) throw new Error('--wallet-alias is required');
    if (!args.out) throw new Error('--out is required');
    if (args.action === 'bootstrap' && !args.l1RpcUrl) {
        throw new Error('--l1-rpc-url or ANVIL_RPC_URL is required for bootstrap');
    }
    if (
        !Number.isSafeInteger(args.driveSetupBlocks)
        || args.driveSetupBlocks < 0
        || args.driveSetupBlocks > 8
    ) {
        throw new Error('--drive-setup-blocks must be an integer from 0 through 8');
    }
    if (args.action !== 'bootstrap' && args.driveSetupBlocks !== 0) {
        throw new Error('--drive-setup-blocks is valid only for bootstrap');
    }
    return args;
}

export async function main(argv = process.argv.slice(2)) {
    const args = parseArgs(argv);
    const outPath = resolve(args.out!);
    if (existsSync(outPath)) {
        throw new Error(`refusing to overwrite preflight evidence: ${outPath}`);
    }
    if (args.dryRun) {
        console.log('DIRECT_FEE_JUICE_PREFLIGHT_DRY_RUN');
        console.log(`ACTION=${args.action}`);
        console.log(`WALLET_ALIAS=${args.walletAlias}`);
        console.log(`DRIVE_SETUP_BLOCKS=${args.driveSetupBlocks}`);
        console.log(`OUT=${outPath}`);
        return;
    }

    if (args.action === 'bootstrap') {
        await bootstrap(args, outPath);
    } else {
        await smoke(args, outPath);
    }
}

async function bootstrap(args: Args, outPath: string) {
    const l1PrivateKey = process.env.ANVIL_PRIVATE_KEY;
    if (!l1PrivateKey) {
        throw new Error('ANVIL_PRIVATE_KEY is required for bootstrap');
    }
    const node = createAztecNodeClient(args.nodeUrl);
    const wallet = await createNativeWallet(node, { ephemeral: false });
    try {
        const existing = (await wallet.getAccounts()).find(
            (item: { alias?: string }) => item.alias === args.walletAlias,
        );
        if (existing !== undefined) {
            throw new Error(`bootstrap requires a fresh wallet alias: ${args.walletAlias}`);
        }

        const account = await wallet.createSchnorrAccount(
            Fr.random(),
            Fr.random(),
            Fq.random(),
            args.walletAlias,
        );
        const address = account.address;
        const l1Client = createExtendedL1Client([args.l1RpcUrl!], l1PrivateKey);
        const portal = await L1FeeJuicePortalManager.new(
            node,
            l1Client,
            createLogger('measurement:direct-fee-juice-bootstrap'),
        );
        const claim = await portal.bridgeTokensPublic(address, undefined, true);
        const setupBlockDriver = args.driveSetupBlocks > 0
            ? await driveUnrelatedSetupBlocks(wallet, args, args.driveSetupBlocks)
            : [];
        const messageReady = await waitForL1ToL2MessageReady(
            node,
            Fr.fromHexString(claim.messageHash),
            {
            timeoutSeconds: 300,
            },
        );
        if (!messageReady) {
            throw new Error('bridged Fee Juice message did not become claimable within 300 seconds');
        }
        const claimPayment = new FeeJuicePaymentMethodWithClaim(address, claim);
        const deployMethod = await account.getDeployMethod();
        const { receipt } = await deployMethod.send({
            from: NO_FROM,
            fee: { paymentMethod: claimPayment },
        });
        const balance = await getFeeJuiceBalance(address, node);
        if (balance <= 0n) {
            throw new Error('bootstrap left no pre-existing Fee Juice balance');
        }
        writeResult(outPath, {
            schema_version: 'direct_fee_juice_bootstrap_v1',
            generated_at: nowZ(),
            action: 'bootstrap',
            classification: 'excluded_fee_bootstrap',
            wallet_alias: args.walletAlias,
            actor_address: address.toString(),
            payment_method: 'FEE_JUICE_WITH_CLAIM',
            claim_amount_raw: claim.claimAmount.toString(),
            claim_message_hash: claim.messageHash,
            claim_message_leaf_index: claim.messageLeafIndex.toString(),
            setup_block_driver: {
                classification: 'excluded_fee_bootstrap',
                token_only: true,
                requested_token_deployments: args.driveSetupBlocks,
                transactions: setupBlockDriver,
            },
            account_deploy: receiptMetric('direct_fee_juice_account_bootstrap', receipt),
            remaining_fee_juice_raw: balance.toString(),
            claim_private_material_exported_to_evidence: false,
        });
        console.log('DIRECT_FEE_JUICE_BOOTSTRAP_READY');
        console.log(`ACTOR_ADDRESS=${address}`);
        console.log(`REMAINING_FEE_JUICE_RAW=${balance}`);
        console.log(`OUT=${outPath}`);
    } finally {
        await wallet.stop();
    }
}

async function driveUnrelatedSetupBlocks(
    wallet: EmbeddedWallet,
    args: Args,
    count: number,
) {
    const sponsoredFpc = await getSponsoredFPCInstance();
    const paymentMethod = new SponsoredFeePaymentMethod(sponsoredFpc.address);
    await wallet.registerContract(sponsoredFpc, SponsoredFPCContract.artifact);
    const driverAlias = `fee-block-driver-${args.walletAlias}`;
    const existing = (await wallet.getAccounts()).find(
        (item: { alias?: string }) => item.alias === driverAlias,
    );
    if (existing !== undefined) {
        throw new Error(`setup block-driver alias is not fresh: ${driverAlias}`);
    }
    const account = await wallet.createSchnorrAccount(
        Fr.random(),
        Fr.random(),
        Fq.random(),
        driverAlias,
    );
    const accountDeploy = await account.getDeployMethod();
    const accountResult = await accountDeploy.send({
        from: NO_FROM,
        fee: { paymentMethod },
    });
    const records = [
        receiptMetric('excluded_setup_block_driver_account', accountResult.receipt),
    ];
    for (let index = 0; index < count; index++) {
        const deployment = TokenContract.deploy(
            wallet,
            account.address,
            `FeeSetup${index}`,
            `S4${index}`,
            18,
        );
        const result = await deployment.send({
            from: account.address,
            fee: { paymentMethod },
        });
        records.push(receiptMetric(`excluded_setup_block_driver_${index + 1}`, result.receipt));
    }
    return records;
}

async function smoke(args: Args, outPath: string) {
    const node = createAztecNodeClient(args.nodeUrl);
    const wallet = await createNativeWallet(node, { ephemeral: false });
    try {
        const account = (await wallet.getAccounts()).find(
            (item: { alias?: string }) => item.alias === args.walletAlias,
        );
        if (account === undefined) {
            throw new Error(`bootstrapped wallet alias not found: ${args.walletAlias}`);
        }
        const address = account.item;
        const metadata = await wallet.getContractMetadata(address);
        if (metadata.initializationStatus !== ContractInitializationStatus.INITIALIZED) {
            throw new Error(`wallet alias is not initialized: ${args.walletAlias}`);
        }
        const before = await getFeeJuiceBalance(address, node);
        if (before <= 0n) throw new Error('actor has no pre-existing Fee Juice');

        const deployment = TokenContract.deploy(
            wallet,
            address,
            'DirectFeeSmoke',
            'DFS',
            18,
        );
        const nodeInfo = await node.getNodeInfo();
        const gas = await simulateWithGasMetadata(
            options => deployment.simulate(options),
            { from: address },
            {
                operationLabel: 'direct_fee_juice_smoke',
                chainId: nodeInfo.l1ChainId,
                rollupVersion: nodeInfo.rollupVersion,
                operationIdentity: {
                    actor_address: address.toString(),
                    wallet_alias: args.walletAlias!,
                    payment_method: 'PREEXISTING_FEE_JUICE',
                    external_payment_method_present: 'false',
                },
            },
        );
        const { receipt } = await deployment.send({ from: address });
        const after = await getFeeJuiceBalance(address, node);
        const fee = receipt.transactionFee;
        if (fee === undefined) throw new Error('mined receipt omits transactionFee');
        if (before - after !== fee) {
            throw new Error(
                `Fee Juice balance delta does not equal receipt fee: delta=${before - after} fee=${fee}`,
            );
        }
        if (after <= 0n) throw new Error('smoke transaction exhausted actor Fee Juice');
        writeResult(outPath, {
            schema_version: 'direct_fee_juice_smoke_v1',
            generated_at: nowZ(),
            action: 'smoke',
            classification: 'disposable_direct_payment_preflight',
            wallet_alias: args.walletAlias,
            actor_address: address.toString(),
            payment_method: 'PREEXISTING_FEE_JUICE',
            external_payment_method_present: false,
            balance_before_raw: before.toString(),
            balance_after_raw: after.toString(),
            balance_delta_raw: (before - after).toString(),
            simulation: gas,
            transaction: receiptMetric('direct_fee_juice_smoke', receipt),
            checks: {
                mined_receipt_fee_present: true,
                balance_delta_equals_receipt_fee: true,
                positive_remaining_balance: true,
            },
        });
        console.log('DIRECT_FEE_JUICE_SMOKE_READY');
        console.log(`ACTOR_ADDRESS=${address}`);
        console.log(`TRANSACTION_FEE_RAW=${fee}`);
        console.log(`REMAINING_FEE_JUICE_RAW=${after}`);
        console.log(`OUT=${outPath}`);
    } finally {
        await wallet.stop();
    }
}

function writeResult(path: string, value: Record<string, unknown>) {
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(path, JSON.stringify(value, null, 2) + '\n', { mode: 0o600 });
}

function nowZ(): string {
    return new Date().toISOString().replace(/\.\d{3}Z$/, 'Z');
}

if (import.meta.url === `file://${process.argv[1]}`) {
    main().catch(error => {
        console.error(`ERROR: ${error instanceof Error ? error.message : String(error)}`);
        exit(1);
    });
}
