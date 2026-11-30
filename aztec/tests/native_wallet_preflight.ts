/** These rejects happen before any wallet database or PXE prover is created. */
import assert from 'node:assert/strict';
import { createNativeWallet } from '../scripts/lib/native_wallet.js';

const fakeNode = (info: object) => ({ getNodeInfo: async () => info }) as never;
await assert.rejects(createNativeWallet(fakeNode({ nodeVersion: '6.0.0', realProofs: false }), { ephemeral: true }), /realProofs=true/);
await assert.rejects(createNativeWallet(fakeNode({ nodeVersion: '5.0.1', realProofs: true }), { ephemeral: true }), /pinned Aztec node version/);
console.log('Native wallet rejects mock proofs and incompatible node versions before creation');
