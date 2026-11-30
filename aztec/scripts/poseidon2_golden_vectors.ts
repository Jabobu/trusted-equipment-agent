// One-shot helper: print Poseidon2 golden vectors for arities 2, 3, 4 so they
// can be hardcoded into circuit/receipt_lib/src/poseidon2_parity.nr as Field
// constants that gate sponge-construction parity with bb.js / aztec-nr.
//
// Run via the Docker test harness (native node on the x86 workstation lacks glibc 2.39):
//   docker run --rm --network=host --entrypoint bash \
//     -v "$(pwd):$(pwd)" -w "$(pwd)" \
//     -e HOME=$HOME -v $HOME:$HOME \
//     azteclabs/aztec:6.0.0@sha256:59b10cc8e89bb9226db1f771a5abbe5d5f8d71483c00c7472187e6ddc7adab8d \
//     -c "npx tsx aztec/scripts/poseidon2_golden_vectors.ts"

import { Fr } from '@aztec-labs/aztec.js/fields';
import { poseidon2Hash } from './lib/vk_whitelist_tree.js';

async function main() {
    const h2 = await poseidon2Hash([new Fr(1n), new Fr(2n)]);
    const h3 = await poseidon2Hash([new Fr(1n), new Fr(2n), new Fr(3n)]);
    const h4 = await poseidon2Hash([new Fr(1n), new Fr(2n), new Fr(3n), new Fr(4n)]);
    console.log(`arity_2  poseidon2([1,2])       = ${h2.toString()}`);
    console.log(`arity_3  poseidon2([1,2,3])     = ${h3.toString()}`);
    console.log(`arity_4  poseidon2([1,2,3,4])   = ${h4.toString()}`);
}

main().catch(e => { console.error(e); process.exit(1); });
