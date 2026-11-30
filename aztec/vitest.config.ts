import { defineConfig } from 'vitest/config'

export default defineConfig({
  test: {
    testTimeout: 600000, // 10 minutes - proof generation/verification can take several minutes
    hookTimeout: 600000, // 10 minutes for beforeAll/afterAll hooks
    // CP-8: vitest's default file-parallelism runs separate test files in
    // separate workers concurrently. The integration tests (manufacturing_channel,
    // device_registry, full_demo, accept_and_open, terminal_release) all submit
    // txs against the same Aztec sandbox at http://localhost:8080. When two
    // workers concurrently submit deploys / register_device / setup calls, their
    // txs land in the mempool sharing nullifiers (contract-class-registration
    // nullifier on first deploy of a given contract class, AvailabilityNote
    // insertion nullifier when the same bundle is registered twice, etc.). The
    // sandbox's mempool then rejects the second tx with
    //   "Nullifier conflict with existing tx ... Minimum required fee: 1, got: 0"
    // because both txs use the SponsoredFeePaymentMethod (priority fee 0) and
    // neither can outbid the other.
    //
    // Disabling file parallelism makes vitest run test files sequentially, so
    // each file has the sandbox to itself and never collides with another
    // file's in-flight txs. Within a single file, tests still run serially per
    // vitest's default. The kv-store package upstream (aztec-packages
    // yarn-project/kv-store/vitest.config.ts) does the same for the same class
    // of cross-file races.
    fileParallelism: false,
  },
})
