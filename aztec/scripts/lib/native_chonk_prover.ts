/** v6 ClientIVC prover using the native bb backend and JS witness serialization. */
import { gunzipSync } from 'node:zlib';
import { AztecClientBackend, Barretenberg, BackendType } from '@aztec-foundation/bb.js';
import { BBBundlePrivateKernelProver } from '@aztec-labs/bb-prover/client/bundle';
import type { PrivateExecutionStep } from '@aztec-labs/stdlib/kernel';
import { ChonkProofWithPublicInputs } from '@aztec-labs/stdlib/proofs';
import { createLogger } from '@aztec-labs/foundation/log';
import { measureNativeProcessTree, nativeProcessTreeMetrics } from './native_process_metrics.js';
import { serializeNativeWitnessStack } from './native_pxe_simulator.js';
import { assertNativeActorIsolation } from './native_pxe_isolation.js';
import { inspectNativeExecutable, nativeToolchainPin } from './native_witness.js';

export class NativeChonkProver extends BBBundlePrivateKernelProver {
    override async createChonkProof(steps: PrivateExecutionStep[]): Promise<ChonkProofWithPublicInputs> {
        if (this.options.backend !== BackendType.NativeUnixSocket || !this.options.bbPath) {
            throw new Error('Native ClientIVC requires the pinned native Unix socket backend');
        }
        await assertNativeActorIsolation();
        await inspectNativeExecutable(this.options.bbPath, '6.0.0', nativeToolchainPin('bb'));
        const backend = await Barretenberg.initSingleton({ ...this.options, logger: this.options.logger?.verbose });
        const actual = (backend as unknown as { options?: { backend?: BackendType; bbPath?: string; threads?: number } }).options;
        if (actual?.backend !== BackendType.NativeUnixSocket || actual.bbPath !== this.options.bbPath || actual.threads !== this.options.threads) {
            throw new Error('ClientIVC singleton is not the pinned native backend');
        }
        const prover = new AztecClientBackend(
            steps.map(step => gunzipSync(step.bytecode)), backend,
            steps.map(step => step.functionName), steps.map(step => step.kind),
        );
        const start = performance.now();
        const stopMeasurement = measureNativeProcessTree();
        let result;
        try {
            result = await prover.prove(steps.map(step => serializeNativeWitnessStack(step.witness)), steps.map(step => step.vk), { compress: true });
        } finally {
            stopMeasurement();
        }
        createLogger('native-chonk').info('Generated native ClientIVC proof', {
            durationMs: performance.now() - start, ...nativeProcessTreeMetrics(),
        });
        const proof = ChonkProofWithPublicInputs.fromBufferArray(result.proofFields);
        proof.compressedProof = result.compressedProof ? Buffer.from(result.compressedProof) : undefined;
        return proof;
    }
}
