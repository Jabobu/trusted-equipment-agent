// Run by the provider's Python test with its generated arguments and files.
// Stop actor entry points at their wallet boundary; no wallet or chain is used.
import assert from 'node:assert/strict';
import { readFileSync, writeFileSync } from 'node:fs';
import { main as openingMain, parseArgs as openingArgs } from '../../apps/cell/distributed_cell_opening_package.js';
import { main as closeMain, parseArgs as closeArgs } from '../../apps/client/distributed_client_close_finalize.js';
import { main as zeroMain, parseArgs as zeroArgs } from '../../apps/client/distributed_client_zero_work_close.js';
import { main as disputeMain, parseArgs as disputeArgs } from '../../apps/cell/distributed_cell_dispute.js';
import { main as releaseMain, parseArgs as releaseArgs } from '../../apps/cell/distributed_cell_terminal_release.js';
import { main as proofMain, parseArgs as proofArgs } from '../../apps/client/generate_live_cosig_proof.js';
import { parseArgs as terminalProofArgs } from '../../apps/cell/generate_live_terminal_release_proof.js';
import { resolveSettlementActor } from '../../scripts/lib/settlement_actor.js';
import { registryDeploymentFieldsFromManifest } from '../../scripts/lib/distributed_registry_manifest.js';

const calls = JSON.parse(readFileSync(process.argv[2], 'utf8'));
const json = (path: string) => JSON.parse(readFileSync(path, 'utf8'));
const arg = (args: string[], name: string) => args[args.indexOf(name) + 1];
const resolveActor = (args: string[]) => resolveSettlementActor({ role: 'cell',
    manifest: json(arg(args, '--manifest')), walletAliasOverride: arg(args, '--wallet-alias') });

const opening = calls.opening as string[];
assert.equal(openingArgs(opening).noSudo, true);
// The signed request and provider-created file pass argument and request checks.
// A nonexistent helper stops the host actor after manifest checks, without accessing a TEE.
await assert.rejects(openingMain(opening), /(?:ENOENT|no such file|not found)/i);

const close = calls.close.settlement_close_channel as string[];
const proof = calls.close.settlement_proof_1 as string[];
const zero = calls.zero.settlement_zero_close as string[];
const dispute = calls.dispute.settlement_dispute_1 as string[];
const finalize = calls.finalize.settlement_finalize as string[];
const release = calls.release.settlement_release as string[];
assert.equal(closeArgs(close).closeOnly, true);
assert.equal(closeArgs(finalize).finalizeOnly, true);
assert.equal(zeroArgs(zero).actorRole, 'cell');
assert.equal(disputeArgs(dispute).actorRole, 'cell');
assert.equal(releaseArgs(release).beforeFinalization, true);
assert.equal(proofArgs(proof).sequence, 1);
terminalProofArgs(calls.release.settlement_terminal_proof);
for (const args of [close, zero, dispute, finalize, release]) {
    assert.equal(resolveActor(args).walletAlias, 'cell');
}
const manifest = json(arg(close, '--manifest'));
assert.throws(() => registryDeploymentFieldsFromManifest(manifest), /manifest\.registry/);
// Supply a fake proof output so the actor can run its real pre-wallet input
// checks. Deliberately invalidate only the alias to stop before wallet creation.
writeFileSync(arg(close, '--proof'), JSON.stringify({ schema_version: 'live_receipt_only_cosig_proof_v1',
    publicInputs: ['0', `0x${manifest.run.deal_id_hex}`, '1', '0', '0', '0'] }));
const stopClose = close.slice();
stopClose[stopClose.indexOf('--wallet-alias') + 1] = 'PENDING_TEST';
await assert.rejects(closeMain(stopClose), /cell wallet alias missing in manifest/);
const stopFinalize = finalize.slice();
stopFinalize[stopFinalize.indexOf('--wallet-alias') + 1] = 'PENDING_TEST';
await assert.rejects(closeMain(stopFinalize), /cell wallet alias missing in manifest/);
const pendingAlias = (args: string[]) => {
    const result = args.slice();
    result[result.indexOf('--wallet-alias') + 1] = 'PENDING_TEST';
    return result;
};
await assert.rejects(zeroMain(pendingAlias(zero)), /cell wallet alias missing in manifest/);
writeFileSync(arg(dispute, '--proof'), readFileSync(arg(close, '--proof')));
await assert.rejects(disputeMain(pendingAlias(dispute)), /cell wallet alias missing in manifest/);
writeFileSync(arg(release, '--proof'), JSON.stringify({ schema_version: 'live_terminal_release_proof_v1' }));
await assert.rejects(releaseMain(pendingAlias(release)), /cell wallet alias missing/);
// The proof generator accepts the generated receipt store and attestation and
// stops at an intentionally absent circuit, before proving.
await assert.rejects(proofMain([...proof, '--circuit', '/nonexistent-provider-test-circuit']), /circuit not found/);
console.log('provider actor argument and pre-wallet validators accepted');
