import { readFileSync } from 'node:fs';
import { args, check, explorer, hashHex, httpUrl, main, MCP_URL, sha256 } from './config.mjs';
import { responseJson } from './limits.mjs';
import { verifyProviderTrust } from './mcp-client.mjs';
import {
  extractCardHardwareProfile,
  hardwareProfileHash,
  verifyOpeningQuote,
  verifyRelayBundle,
} from '../worker/src/browser/attestation.js';
import { sessionPurchaseTerms } from '../worker/src/browser/session-terms.js';
import { expectedMemoHex, verifyFinalizedViaWalletProxy } from '../worker/src/worker-payment.mjs';

export const DEFAULT_ORIGIN = 'https://trusted-equipment-agent.jabobu.workers.dev';
export const DEFAULT_ROBOT = 'cell-1';
export const DEFAULT_BADGE = 'JyP9W8fzBUqMm3agL4cpQ';
export const DEFAULT_SESSION_ID = '5fc8f2c122521244aff97959908f585b396ce61e7c83340a3203455952a8cf44';
export const DEFAULT_WALLET_PROXY = 'https://wallet-proxy.testnet.concordium.com';

async function fetchJson(url, fetchImpl, label) {
  const response = await fetchImpl(url, { redirect: 'error', signal: AbortSignal.timeout(15000) });
  check(response.ok, `${label} HTTP ${response.status}`);
  return responseJson(response);
}

async function verifyBrowserFinalizedTransfer(walletProxy, txHash, { payer, payTo, amount, feePayer }, fetchImpl) {
  const url = new URL('/v0/submissionStatus/' + hashHex(txHash), httpUrl(walletProxy));
  const status = await fetchJson(url.href, fetchImpl, 'Wallet proxy');
  check(
    status?.status === 'finalized' &&
      status.outcome === 'success' &&
      status.transactionHash?.toLowerCase() === hashHex(txHash) &&
      status.sender === payer &&
      status.to === payTo &&
      String(status.amount) === String(amount) &&
      status.sponsor?.sponsor === feePayer,
    'Finalized browser transfer fields do not match session quote',
  );
  return status;
}

export async function verifyRecordedSession({
  sessionId = DEFAULT_SESSION_ID,
  origin = DEFAULT_ORIGIN,
  robotId = DEFAULT_ROBOT,
  badgeTokenAddress = DEFAULT_BADGE,
  hardwareProfile = null,
  hardwareProfilePath = null,
  walletProxy = DEFAULT_WALLET_PROXY,
  mcpUrl = MCP_URL,
  fetchImpl = fetch,
} = {}) {
  const normalizedOrigin = httpUrl(origin).origin;
  const normalizedSessionId = hashHex(sessionId);
  const normalizedWalletProxy = httpUrl(walletProxy).origin;
  const sessionUrl = `${normalizedOrigin}/v1/robots/${encodeURIComponent(robotId)}/sessions/${normalizedSessionId}`;

  const report = {
    session_id: normalizedSessionId,
    robot_id: robotId,
    origin: normalizedOrigin,
    session_url: sessionUrl,
    overall: 'FAILED',
    all_checks_completed: false,
    checks: {
      registry: { status: 'skipped', reason: 'Not run' },
      hardware: { status: 'skipped', reason: 'Skipped because earlier check failed' },
      payment: { status: 'skipped', reason: 'Skipped because earlier check failed' },
      execution: { status: 'skipped', reason: 'Skipped because earlier check failed' },
    },
  };

  let session;
  try {
    session = await fetchJson(sessionUrl, fetchImpl, 'Session endpoint');
    check(session && typeof session === 'object', 'Invalid session response');
    check(session.session_id === normalizedSessionId, 'Returned session_id does not match requested ID');
    check(session.robot_id === robotId, 'Returned robot_id does not match requested robot');
  } catch (error) {
    report.checks.registry = { status: 'failed', reason: error.message };
    return report;
  }

  // 1. Operator identity, pinned Agent Card, and authorized payout wallet
  let profile = null;
  let profileSha256 = null;
  let profileSource = hardwareProfile || hardwareProfilePath ? 'buyer_file' : 'operator_card_pin';
  let terms = null;
  try {
    terms = session.accepts?.[0];
    check(terms && typeof terms.payTo === 'string', 'Session missing payment quote');
    const trust = await verifyProviderTrust({
      badgeTokenAddress,
      expectedOrigin: normalizedOrigin,
      quotedPayTo: terms.payTo,
      mcpUrl,
      fetchImpl,
    });
    check(trust.trusted, trust.reason || 'Provider trust verification failed');
    const cardHardware = await extractCardHardwareProfile(trust.card);
    if (hardwareProfile || hardwareProfilePath) {
      const supplied = hardwareProfile ?? JSON.parse(readFileSync(hardwareProfilePath, 'utf8'));
      profileSha256 = await hardwareProfileHash(supplied);
      profile = supplied;
    } else {
      profile = cardHardware.profile;
      profileSha256 = cardHardware.hardware_profile_sha256;
    }
    report.checks.registry = {
      status: 'verified',
      token_id: trust.tokenId,
      badge: badgeTokenAddress,
      owner_account: trust.ownerAccount,
      authorized_wallet: trust.authorizedWallet,
      card_sha256: trust.cardSha256,
      card_hardware_profile_sha256: cardHardware.hardware_profile_sha256,
    };
  } catch (error) {
    report.checks.registry = { status: 'failed', reason: error.message };
    return report;
  }

  // 2. Pre-payment Jetson OP-TEE opening attestation against hardware profile
  try {
    check(typeof session.opening_challenge === 'string', 'Session missing opening_challenge');
    const opening = await verifyOpeningQuote(session, session.opening_challenge, {
      profile,
      hardware_profile_sha256: profileSha256,
    });
    check(
      opening.receipt_public_key === session.attested_receipt_public_key,
      'Opening attestation receipt public key mismatch',
    );
    report.checks.hardware = {
      status: 'verified',
      profile_source: profileSource,
      hardware_profile_sha256: profileSha256,
      opening_attestation_hash: opening.opening_attestation_hash,
      attested_receipt_public_key: opening.receipt_public_key,
      note: 'Authenticated recorded challenge against hardware profile; freshness depends on the buyer retaining its own nonce.',
    };
  } catch (error) {
    report.checks.hardware = {
      status: 'failed',
      profile_source: profileSource,
      reason: error.message,
    };
  }

  // 3. Finalized Concordium payment and on-chain lease memo
  try {
    const txHash = hashHex(session.transaction);
    check(typeof session.payer === 'string' && session.payer.length > 0, 'Session missing payer account');
    check(typeof terms.extra?.feePayer === 'string', 'Session missing sponsor feePayer');
    if (session.payment_mode === 'sponsor_first') {
      await verifyBrowserFinalizedTransfer(
        normalizedWalletProxy,
        txHash,
        { payer: session.payer, payTo: terms.payTo, amount: terms.amount, feePayer: terms.extra.feePayer },
        fetchImpl,
      );
      report.checks.payment = {
        status: 'partial',
        payment_mode: 'sponsor_first',
        transaction: txHash,
        explorer_url: explorer(txHash),
        amount_micro_ccd: String(terms.amount),
        payer: session.payer,
        pay_to: terms.payTo,
        fee_payer: terms.extra.feePayer,
        memo_status: 'unavailable',
        note: 'Browser sponsor_first session omits prepare_ticket in public JSON, so the x402r: memo cannot be reconstructed without the buyer sponsor receipt.',
      };
    } else {
      const reconstructed = sessionPurchaseTerms(
        normalizedOrigin,
        robotId,
        normalizedSessionId,
        session.job_id,
        session.scope_mask,
        session.hold_expires_at,
        terms,
        {
          opening_challenge: session.opening_challenge,
          opening_attestation_hash: session.opening_attestation_hash,
          hardware_profile_sha256: profileSha256,
        },
      );
      check(
        JSON.stringify(reconstructed) === JSON.stringify(session.fields),
        'Reconstructed v2 payment terms do not match session.fields',
      );
      const expectedMemo = await expectedMemoHex(reconstructed);
      const finalized = await verifyFinalizedViaWalletProxy(
        normalizedWalletProxy,
        txHash,
        {
          payer: session.payer,
          payTo: terms.payTo,
          amount: terms.amount,
          feePayer: terms.extra.feePayer,
          memo: expectedMemo,
        },
        fetchImpl,
      );
      check(finalized === true, 'Finalized Concordium transfer or on-chain v2 memo mismatch');
      report.checks.payment = {
        status: 'verified',
        payment_mode: session.payment_mode || 'x402_v2',
        transaction: txHash,
        explorer_url: explorer(txHash),
        amount_micro_ccd: String(terms.amount),
        payer: session.payer,
        pay_to: terms.payTo,
        fee_payer: terms.extra.feePayer,
        memo_status: 'verified',
      };
    }
  } catch (error) {
    report.checks.payment = { status: 'failed', reason: error.message };
  }

  // 4. Signed PRC agreement, co-signed ReceiptV2 chain, and TA-signed terminal close
  try {
    check(session.bundle && typeof session.bundle === 'object', 'Session missing signed hardware bundle');
    check(
      typeof session.bundle.terminal_receipt === 'string' && session.bundle.terminal_receipt.length > 0,
      'Missing terminal close receipt (lease is not closed)',
    );
    check(
      Array.isArray(session.bundle.receipts) && session.bundle.receipts.length >= 1,
      'Session bundle contains no confirmed receipts',
    );
    await verifyRelayBundle(session.bundle, session, profile);
    const terminalHash = sha256(Buffer.from(session.bundle.terminal_receipt, 'hex')).toString('hex');
    check(terminalHash === session.terminal_receipt_hash, 'Terminal receipt hash does not match session metadata');
    if (Array.isArray(session.receipt_hashes)) {
      check(session.receipt_hashes.length === session.bundle.receipts.length, 'Receipt hash list length mismatch');
      for (let i = 0; i < session.bundle.receipts.length; i++) {
        const digest = sha256(Buffer.from(session.bundle.receipts[i], 'hex')).toString('hex');
        check(digest === session.receipt_hashes[i], `Receipt ${i} hash does not match session metadata`);
      }
    }
    report.checks.execution = {
      status: 'verified',
      job_id: session.job_id,
      scope_mask: session.scope_mask,
      confirmed_receipts: session.bundle.receipts.length,
      terminal_sequence: session.bundle.receipts.length,
      terminal_receipt_hash: terminalHash,
      moves: (session.moves ?? []).map(m => `${m.move} ${m.state}${m.verdict ? ` (${m.verdict})` : ''}`),
    };
  } catch (error) {
    report.checks.execution = { status: 'failed', reason: error.message };
  }

  const statuses = Object.values(report.checks).map(c => c.status);
  if (statuses.every(s => s === 'verified')) {
    report.overall = 'VERIFIED';
    report.all_checks_completed = true;
  } else if (statuses.every(s => s === 'verified' || s === 'partial')) {
    report.overall = 'PARTIAL';
    report.all_checks_completed = false;
  } else {
    report.overall = 'FAILED';
    report.all_checks_completed = false;
  }
  return report;
}

function tag(status) {
  if (status === 'verified') return 'PASS';
  if (status === 'partial') return 'PARTIAL';
  if (status === 'skipped') return 'SKIP';
  return 'FAIL';
}

export function formatReport(report) {
  const { registry, hardware, payment, execution } = report.checks;
  const lines = [
    `Session: ${report.session_id} (${report.robot_id})`,
    `Source:  ${report.session_url}`,
    '',
    `[1. ${tag(registry.status)}] Operator identity & Agent Card`,
    registry.status === 'verified'
      ? `    Badge #${registry.token_id} (${registry.badge}) · payout wallet ${registry.authorized_wallet} · card SHA-256 ${registry.card_sha256}`
      : `    ${registry.reason}`,
    `[2. ${tag(hardware.status)}] Jetson OP-TEE opening attestation`,
    hardware.status === 'verified'
      ? `    Profile (${hardware.profile_source}): ${hardware.hardware_profile_sha256}\n    Opening hash: ${hardware.opening_attestation_hash}`
      : `    ${hardware.reason}`,
    `[3. ${tag(payment.status)}] Finalized Concordium payment & lease memo`,
    payment.status === 'failed' || payment.status === 'skipped'
      ? `    ${payment.reason}`
      : `    ${Number(payment.amount_micro_ccd) / 1e6} test CCD · sponsor ${payment.fee_payer} · memo ${payment.memo_status}\n    Tx: ${payment.explorer_url}${payment.note ? `\n    Note: ${payment.note}` : ''}`,
    `[4. ${tag(execution.status)}] Scope agreement, moves & terminal close`,
    execution.status === 'verified'
      ? `    Job ${execution.job_id} · scope_mask=${execution.scope_mask} · ${execution.confirmed_receipts} confirmed receipts + terminal seq ${execution.terminal_sequence}\n    Moves: ${execution.moves.join(', ') || 'none'}\n    Terminal receipt SHA-256: ${execution.terminal_receipt_hash}`
      : `    ${execution.reason}`,
    '',
    `OVERALL: ${report.overall}${report.all_checks_completed ? ' (all 4 checks completed)' : ''}`,
  ];
  return lines.join('\n');
}

main(import.meta.url, async () => {
  const { values, positionals } = args(
    ['session', 'server', 'robot', 'badge', 'hardware-profile', 'wallet-proxy', 'mcp-url'],
    ['json'],
  );
  const report = await verifyRecordedSession({
    sessionId: values.session || positionals[0] || DEFAULT_SESSION_ID,
    origin: values.server || DEFAULT_ORIGIN,
    robotId: values.robot || DEFAULT_ROBOT,
    badgeTokenAddress: values.badge || DEFAULT_BADGE,
    hardwareProfilePath: values['hardware-profile'] || null,
    walletProxy: values['wallet-proxy'] || DEFAULT_WALLET_PROXY,
    mcpUrl: values['mcp-url'] || MCP_URL,
  });
  console.log(values.json ? JSON.stringify(report, null, 2) : formatReport(report));
  if (report.overall === 'FAILED') process.exitCode = 1;
});
