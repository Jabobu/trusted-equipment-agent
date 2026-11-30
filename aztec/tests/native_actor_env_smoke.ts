/** Run via run_native_actor.sh with disposable values; never logs secret input. */
import assert from 'node:assert/strict';
assert.equal(process.env.AZTEC_FEE_PAYMENT_MODE, 'preexisting_fee_juice');
assert.equal(process.env.ANVIL_PRIVATE_KEY, 'disposable-test-key');
assert.equal(process.env.NATIVE_ACTOR_ANVIL_URL, 'http://127.0.0.1:19545');
assert.match(process.env.ANVIL_RPC_URL ?? '', /^http:\/\/127\.0\.0\.1:\d+$/);
assert.equal(process.env.TX_MEASUREMENT, '1');
assert.equal(process.env.TX_MEASUREMENT_OUT, '/role-run/measurements.json');
assert.equal(process.env.TX_MEASUREMENT_SCENARIO_ID, 'native_env_test');
assert.equal(process.env.TX_MEASUREMENT_ATTEMPT_ID, 'attempt');
assert.equal(process.env.TX_MEASUREMENT_PXE_HOST, 'test-role');
console.log('Actor fee mode, L1 relay and transaction measurement environment passed');
