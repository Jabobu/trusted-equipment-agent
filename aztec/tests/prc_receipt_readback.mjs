// Read back a disposable same-owner test fixture; no wallet material is emitted.
import { readFileSync } from 'node:fs';
import { AztecAddress } from '@aztec-labs/aztec.js/addresses';
import { TokenContract } from '@aztec-labs/noir-contracts.js/Token';
import { ManufacturingChannelContract } from '../contract/artifacts/ManufacturingChannel.js';
import { createTestWallet, readChannelStatus, readSettledSequence, readFinalReceiptHash } from '../scripts/lib/utils.ts';
if (process.argv.length !== 4 || process.env.NATIVE_ACTOR_NODE_IS_HOST_LOCAL !== '1') throw Error('requires node and manifest in isolated local actor');
const manifest = JSON.parse(readFileSync(process.argv[3], 'utf8'));
const { wallet, address } = await createTestWallet(process.argv[2], { alias: 'prc-lease-scope-client', ephemeral: false, reuseExisting: true });
try {
  const channel = ManufacturingChannelContract.at(AztecAddress.fromStringUnsafe(manifest.deployed.channel_address), wallet);
  const token = TokenContract.at(AztecAddress.fromStringUnsafe(manifest.deployed.token_address), wallet);
  const status = await readChannelStatus(channel, address);
  const sequence = await readSettledSequence(channel, address);
  const hash = await readFinalReceiptHash(channel, address);
  const { result: balance } = await token.methods.balance_of_private(address).simulate({ from: address });
  if (status !== 4n || sequence !== 1n || hash.toString() !== manifest.settlement.finalize_postconditions.final_receipt_hash || balance !== 1000n) {
    throw Error('final readback mismatch');
  }
  console.log(JSON.stringify({status: status.toString(), settled_sequence: sequence.toString(), final_receipt_hash: hash.toString(), same_owner_private_balance: balance.toString()}));
} finally { await wallet.stop(); }
