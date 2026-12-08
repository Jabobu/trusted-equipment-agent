import test from 'node:test';
import assert from 'node:assert/strict';
import { NETWORK, SPONSOR, sha256 } from '../src/config.mjs';
import { endorsedCard } from '../src/hardware-profile.mjs';
import { createSyntheticV1Bundle } from '../src/v1-receipts.mjs';
import { formatReport, verifyRecordedSession } from '../src/verify-session.mjs';
import { sessionPurchaseTerms } from '../worker/src/browser/session-terms.js';
import { expectedMemoHex } from '../worker/src/worker-payment.mjs';
import { badge as defaultRegistryBadge, cardFor, owner, payer, payTo, registry, rpc } from './registry-fixture.mjs';
import { hardware, pin, pinHash } from './sponsor-fixture.mjs';

const origin = 'https://lab.test';
const walletProxy = 'https://proxy.test';
const mcpUrl = 'https://mcp.test/mcp';
const badge = 'JyP9W8fzBUqMm3agL4cpQ';
const registryId = NETWORK + ':12802.0';

const rawCard = JSON.parse(cardFor(origin));
rawCard.capabilities.extensions = [
  {
    uri: 'https://docs.concordium.com/a2a-extensions/concordium-badge/v1',
    params: {
      tokenAddress: NETWORK + '/cis-2:' + badge,
      owner: { account: NETWORK + ':' + owner },
      agentWallet: NETWORK + ':' + payTo,
      verify: 'Check the registry metadata hash.',
      contracts: { cis8004: registryId, cis8: NETWORK + ':12801.0' },
    },
  },
];
rawCard.registrations = [{ agentId: 1655, agentRegistry: registryId }];
const fixtureCard = await endorsedCard(rawCard, pin);
const registryResults = registry(origin, { card: fixtureCard, badge, tokenId: '1655' });
assert.notEqual(badge, defaultRegistryBadge);

async function buildFixture({ closed = true, paymentMode = undefined, tamperMemo = false, tamperReceipt1 = false } = {}) {
  const sessionId = 'ab'.repeat(32);
  const jobId = 'cd'.repeat(32);
  const challengeHex = 'ef'.repeat(32);
  const txHash = '12'.repeat(32);
  const holdExpiresAt = 1800000000000;
  const terms = {
    scheme: 'exact',
    network: NETWORK,
    asset: 'CCD',
    amount: '10000',
    payTo,
    maxTimeoutSeconds: 120,
    extra: { feePayer: SPONSOR },
  };
  const bundle = {
    ...createSyntheticV1Bundle({
      hardware,
      challenge: Buffer.from(challengeHex, 'hex'),
      leaseIdHex: jobId,
      scopeMask: 3,
      includeMoveB: true,
      closed,
      includeAgreement: true,
    }),
    source: 'jetson_optee_live',
  };
  if (tamperReceipt1) {
    const flipped = (bundle.receipts[1][0] === 'a' ? 'b' : 'a') + bundle.receipts[1].slice(1);
    bundle.receipts[1] = flipped;
  }
  const openingHex = bundle.platform_attestation_evidence_hex;
  const openingHash = sha256(Buffer.from(openingHex, 'hex')).toString('hex');
  const fields = sessionPurchaseTerms(origin, 'cell-1', sessionId, jobId, 3, holdExpiresAt, terms, {
    opening_challenge: challengeHex,
    opening_attestation_hash: openingHash,
    hardware_profile_sha256: pinHash,
  });
  const memoHex = await expectedMemoHex(fields);
  const proxyMemo = tamperMemo ? '00'.repeat(73) : memoHex.slice(4);
  const receiptHashes = bundle.receipts.map(r => sha256(Buffer.from(r, 'hex')).toString('hex'));
  const terminalHash = bundle.terminal_receipt
    ? sha256(Buffer.from(bundle.terminal_receipt, 'hex')).toString('hex')
    : undefined;

  const session = {
    x402Version: 2,
    robot_id: 'cell-1',
    session_id: sessionId,
    job_id: jobId,
    scope_mask: 3,
    hold_expires_at: holdExpiresAt,
    accepts: [terms],
    fields,
    booking_state: closed ? 'AVAILABLE' : 'IN_USE',
    payment_state: 'settled',
    motion_state: closed ? 'idle' : 'waiting_for_buyer',
    attestation_state: 'verified',
    opening_challenge: challengeHex,
    opening_attestation_hex: openingHex,
    opening_attestation_hash: openingHash,
    hardware_profile_sha256: pinHash,
    attested_receipt_public_key: pin.receipt_public_key,
    payer,
    transaction: txHash,
    ...(paymentMode ? { payment_mode: paymentMode } : {}),
    receipt_hashes: receiptHashes,
    ...(terminalHash ? { terminal_receipt_hash: terminalHash } : {}),
    moves: [
      { move: 'A', op: 0, state: 'completed', verdict: 'CONFORMANT', receipt_hash: receiptHashes[1] },
      { move: 'B', op: 1, state: 'completed', verdict: 'CONFORMANT', receipt_hash: receiptHashes[2] },
    ],
    bundle,
  };

  const fetchImpl = async (url, init) => {
    const parsed = new URL(url);
    if (parsed.origin === 'https://mcp.test') {
      return Response.json(rpc(JSON.parse(init.body), registryResults));
    }
    if (parsed.origin === origin && parsed.pathname === '/.well-known/agent-card.json') {
      return new Response(fixtureCard, { headers: { 'content-type': 'application/json' } });
    }
    if (parsed.origin === origin && parsed.pathname === `/v1/robots/cell-1/sessions/${sessionId}`) {
      return Response.json(session);
    }
    if (parsed.origin === walletProxy && parsed.pathname === `/v0/submissionStatus/${txHash}`) {
      return Response.json({
        status: 'finalized',
        outcome: 'success',
        transactionHash: txHash,
        sender: payer,
        to: payTo,
        amount: '10000',
        sponsor: { sponsor: SPONSOR },
        memo: proxyMemo,
      });
    }
    return new Response('Not found', { status: 404 });
  };

  return { sessionId, fetchImpl };
}

test('verifyRecordedSession verifies a completed CLI x402 v2 lease end to end', async () => {
  const { sessionId, fetchImpl } = await buildFixture();
  const report = await verifyRecordedSession({ sessionId, origin, badgeTokenAddress: badge, walletProxy, mcpUrl, fetchImpl });
  assert.equal(report.overall, 'VERIFIED');
  assert.equal(report.all_checks_completed, true);
  assert.equal(report.checks.registry.status, 'verified');
  assert.equal(report.checks.hardware.status, 'verified');
  assert.equal(report.checks.hardware.profile_source, 'operator_card_pin');
  assert.equal(report.checks.payment.status, 'verified');
  assert.equal(report.checks.payment.memo_status, 'verified');
  assert.equal(report.checks.execution.status, 'verified');
  assert.equal(report.checks.execution.confirmed_receipts, 3);
  assert.equal(report.checks.execution.terminal_sequence, 3);
  assert.match(formatReport(report), /OVERALL: VERIFIED \(all 4 checks completed\)/);
});

test('verifyRecordedSession fails when the finalized on-chain memo does not match the lease terms', async () => {
  const { sessionId, fetchImpl } = await buildFixture({ tamperMemo: true });
  const report = await verifyRecordedSession({ sessionId, origin, badgeTokenAddress: badge, walletProxy, mcpUrl, fetchImpl });
  assert.equal(report.overall, 'FAILED');
  assert.equal(report.checks.payment.status, 'failed');
  assert.match(report.checks.payment.reason, /memo mismatch/i);
});

test('verifyRecordedSession fails when an intermediate move receipt is altered', async () => {
  const { sessionId, fetchImpl } = await buildFixture({ tamperReceipt1: true });
  const report = await verifyRecordedSession({ sessionId, origin, badgeTokenAddress: badge, walletProxy, mcpUrl, fetchImpl });
  assert.equal(report.overall, 'FAILED');
  assert.equal(report.checks.execution.status, 'failed');
});

test('verifyRecordedSession requires a TA-signed terminal close receipt', async () => {
  const { sessionId, fetchImpl } = await buildFixture({ closed: false });
  const report = await verifyRecordedSession({ sessionId, origin, badgeTokenAddress: badge, walletProxy, mcpUrl, fetchImpl });
  assert.equal(report.overall, 'FAILED');
  assert.equal(report.checks.execution.status, 'failed');
  assert.match(report.checks.execution.reason, /Missing terminal close receipt/);
});

test('verifyRecordedSession reports browser x402r memo as unavailable instead of claiming full verification', async () => {
  const { sessionId, fetchImpl } = await buildFixture({ paymentMode: 'sponsor_first' });
  const report = await verifyRecordedSession({ sessionId, origin, badgeTokenAddress: badge, walletProxy, mcpUrl, fetchImpl });
  assert.equal(report.overall, 'PARTIAL');
  assert.equal(report.all_checks_completed, false);
  assert.equal(report.checks.payment.status, 'partial');
  assert.equal(report.checks.payment.memo_status, 'unavailable');
  assert.equal(report.checks.execution.status, 'verified');
  assert.match(formatReport(report), /OVERALL: PARTIAL/);
});

test('verifyRecordedSession rejects a mismatched buyer-supplied hardware profile', async () => {
  const { sessionId, fetchImpl } = await buildFixture();
  const wrongProfile = structuredClone(pin);
  wrongProfile.device_id = '00'.repeat(32);
  const report = await verifyRecordedSession({
    sessionId,
    origin,
    badgeTokenAddress: badge,
    hardwareProfile: wrongProfile,
    walletProxy,
    mcpUrl,
    fetchImpl,
  });
  assert.equal(report.overall, 'FAILED');
  assert.equal(report.checks.hardware.status, 'failed');
  assert.equal(report.checks.hardware.profile_source, 'buyer_file');
});
