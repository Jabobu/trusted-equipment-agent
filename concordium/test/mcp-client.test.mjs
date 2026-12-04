import test from 'node:test';
import { parseWalletExport } from '../src/wallet-tools.mjs';
import { generateKeyPairSync } from 'node:crypto';
import { mkdtemp, readFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { AccountAddress, AccountTransactionType, buildBasicAccountSigner, ContractAddress, ContractEvent,
  getAccountTransactionHash, SequenceNumber, TransactionHash } from '@concordium/web-sdk';
import { endorsedCard } from '../src/hardware-profile.mjs';
import { registryCommand } from '../src/register-agent.mjs';
import { sha256 } from '../src/config.mjs';
import assert from 'node:assert/strict';
import { callMcpTool, verifyProviderTrust } from '../src/mcp-client.mjs';
import { registry, rpc, badge, owner, payTo } from './registry-fixture.mjs';

const origin = 'https://equipment.example';
function flow({ results = registry(origin), card = results.card, quotedPayTo = payTo,
  expectedOrigin = origin, sse = false } = {}) {
  return verifyProviderTrust({ badgeTokenAddress: badge, expectedOrigin, quotedPayTo,
    fetchImpl: async (url, init) => {
      if (init.method !== 'POST') return new Response(card);
      assert.equal(init.headers.Accept, 'application/json, text/event-stream');
      const response = rpc(JSON.parse(init.body), results);
      if (!sse) return Response.json(response);
      return new Response(': keepalive\r\n\r\ndata: {"method":"notification"}\r\n\r\nevent: message\r\ndata: ' +
        JSON.stringify(response, null, 1).replaceAll('\n', '\r\ndata: ') + '\r\n\r\n',
        { headers: { 'Content-Type': 'text/event-stream; charset=utf-8' } });
    } });
}
for (const sse of [true, false]) test(sse ? 'SSE registry trust' : 'JSON registry trust', async () => {
  const result = await flow({ sse });
  assert.equal(result.trusted, true, result.reason);
  assert.equal(result.authorizedWallet, payTo);
  assert.equal(result.registeredOrigin, origin);
});
for (const [description, change] of [
  ['inactive on chain', r => { r.agent_by_token_address.status = 'Revoked'; }],
  ['badge revoked', r => { r.check_badge.on_chain.status = 'Revoked'; }],
  ['badge invalid', r => { r.check_badge.badge_valid = false; }],
  ['hash verification refused', r => { r.verify_agent_card.match = false; }],
  ['digest differs', r => { r.verify_agent_card.fetched.sha256_hex = '12'.repeat(32); }],
  ['anchor absent', r => { delete r.agent_by_token_address.metadata_hash_hex; }],
  ['badge from a different network', r => { r.check_badge.network = 'mainnet'; }],
  ['wrong token', r => { r.verify_agent_card.token_id = '2'; }],
  ['malformed wallet', r => { r.agent_by_token_address.agent_wallet = ''; }],
]) test(description, async () => {
  const results = registry(origin);
  change(results);
  assert.equal((await flow({ results })).trusted, false);
});
test('origin, card bytes and wallet are independently bound', async () => {
  for (const opts of [{ expectedOrigin: 'https://elsewhere.example' }, { quotedPayTo: owner }, { card: '{}' }])
    assert.equal((await flow(opts)).trusted, false);
});
test('unset wallet falls back to owner', async () => {
  const results = registry(origin);
  results.agent_by_token_address.agent_wallet = null;
  assert.equal((await flow({ results, quotedPayTo: owner })).trusted, true);
});
test('tool and transport errors fail closed', async () => {
  for (const reply of [{ error: { code: -1 } }, { result: { isError: true } }, { id: 'unrelated', result: {} }])
    await assert.rejects(callMcpTool('check_badge', {}, { fetchImpl: async (_, init) =>
      Response.json({ jsonrpc: '2.0', id: JSON.parse(init.body).id, ...reply }) }));
});

test('owner builds, mints, upgrades, pins and verifies the exact hosted card', async () => {
  const dataDir = await mkdtemp(join(tmpdir(), 'ccd-register-'));
  const cardFile = join(dataDir, 'agent-card.json');
  const results = registry(origin);
  const accountAddress = AccountAddress.fromBase58(owner);
  const d = generateKeyPairSync('ed25519').privateKey.export({ format: 'jwk' }).d;
  const wallet = { accountAddress, signer: buildBasicAccountSigner(Buffer.from(d, 'base64url').toString('hex')) };
  const calls = [], submissions = [], links = [];
  let changed = false;
  const node = {
    getNextAccountNonce: async () => ({ nonce: SequenceNumber.create(1) }),
    sendAccountTransaction: async (tx, sig) => {
      assert.equal(tx.type, AccountTransactionType.Update);
      assert.equal(tx.payload.address.index, 12802n);
      assert.match(sig[0][0], /^[0-9a-f]{128}$/);
      submissions.push(tx);
      assert.equal(links.at(-1).endsWith(getAccountTransactionHash(tx, sig)), true);
      return TransactionHash.fromHexString(getAccountTransactionHash(tx, sig));
    },
    waitForTransactionFinalization: async () => ({ summary: { transactionType: 'update', events: [
      { address: ContractAddress.create(12802, 0), events: [ContractEvent.fromHexString('fe08010000000000000001')] },
    ] } }),
  };
  const c = { onSubmission: link => links.push(link), serverUrl: origin, owner, payTo, tokenId: '', cardFile, loadSigner: () => wallet, node,
    fetchImpl: async (url, options) => {
      if (options.method !== 'POST') return new Response(await readFile(cardFile));
      const req = JSON.parse(options.body);
      const name = req.params.name, args = req.params.arguments;
      calls.push(name);
      let output;
      if (name === 'build_agent_card' || name === 'build_agent_badge') {
        if (name === 'build_agent_badge') assert.equal(args.card_json, await endorsedCard(JSON.parse(results.card)));
        const card = results.card + (name === 'build_agent_card' ? ' ' : '');
        output = { agent_card_json: card, metadata_hash_hex: sha256(card).toString('hex'), token_address: badge };
      } else if (name === 'build_register' || name === 'build_set_agent_uri') {
        const uri = Buffer.from(args.agent_uri);
        const size = Buffer.alloc(4);
        size.writeUInt32LE(uri.length);
        const fields = '01' + size.toString('hex') + uri.toString('hex') + '01' + args.metadata_hash_hex;
        const register = name === 'build_register';
        output = { sender: owner, network: 'testnet', contract_address: { index: 12802, subindex: 0 },
          receive_name: register ? 'CIS-8004.register' : 'CIS-8004.setAgentURI', suggested_energy: 30000,
          parameter_hex: changed ? '00' : (register ? fields + '0000000000' : '080100000000000000' + fields) };
      } else if (name === 'token_address') {
        assert.equal(args.token_id, '1');
        output = { token_address: badge };
      } else return Response.json(rpc(req, results));
      return Response.json({ jsonrpc: '2.0', id: req.id, result: { content: [{ type: 'text', text: JSON.stringify(output) }] } });
    } };
  await registryCommand('build-card', c);
  const registered = await registryCommand('register', c);
  assert.equal(registered.tokenAddress, badge);
  c.tokenId = registered.tokenId;
  await registryCommand('build-card', c);
  Object.assign(results, registry(origin, { card: await readFile(cardFile, 'utf8') }));
  assert.equal((await registryCommand('pin-card', c)).status, 'VALID');
  assert.equal((await registryCommand('verify', c)).cardSha256, results.check_badge.card_sha256);
  changed = true;
  await assert.rejects(registryCommand('pin-card', c), /parameter bytes/);
  assert.equal(submissions.length, 2);
  assert.ok(calls.includes('build_agent_badge') && calls.includes('build_set_agent_uri'));
});

test('browser export parsing keeps the signing key inside the SDK signer', () => {
  const { d, x } = generateKeyPairSync('ed25519').privateKey.export({ format: 'jwk' });
  const signKey = Buffer.from(d, 'base64url').toString('hex');
  const verifyKey = Buffer.from(x, 'base64url').toString('hex');
  const value = { address: owner, credentials: { 0: 'ab'.repeat(48) },
    accountKeys: { threshold: 1, keys: { 0: { threshold: 1, keys: { 0: { signKey, verifyKey } } } } } };
  const wrapper = { value, type: 'concordium-browser-wallet-account', v: 0, environment: 'testnet' };
  const wallet = parseWalletExport(JSON.stringify(wrapper));
  assert.equal(AccountAddress.toBase58(wallet.accountAddress), owner);
  assert.equal(wallet.signer.getSignatureCount(), 1n);
  assert.equal(JSON.stringify(wallet).includes(signKey), false);
  for (const bad of [{ value }, { ...wrapper, environment: 'mainnet' }, { ...wrapper, v: 1 }])
    assert.throws(() => parseWalletExport(JSON.stringify(bad)), /single-signature/);
  delete value.accountKeys.threshold;
  assert.throws(() => parseWalletExport(JSON.stringify(wrapper)), /single-signature/);
});

test('third-party service and unknown wallet never authorize a purchase', async () => {
  const results = registry(origin);
  const thirdParty = 'https://third-party.example';
  const card = JSON.stringify({ ...JSON.parse(results.card), services: { analytics: thirdParty } });
  const h = sha256(card).toString('hex');
  results.agent_by_token_address.metadata_hash_hex = h;
  results.check_badge.card_sha256 = results.check_badge.on_chain.metadata_hash_hex = h;
  results.verify_agent_card.on_chain_hash_hex = results.verify_agent_card.fetched.sha256_hex = h;
  assert.equal((await flow({ results, card, expectedOrigin: thirdParty })).trusted, false);
  delete results.agent_by_token_address.agent_wallet;
  assert.equal((await flow({ results, card, quotedPayTo: owner })).trusted, false);
});
test('MCP byte cap includes SSE notifications and chunked JSON', async () => {
  for (const mime of ['application/json', 'text/event-stream']) {
    const stream = new ReadableStream({ start(controller) {
      for (let i = 0; i < 17; i++) controller.enqueue(Buffer.alloc(65536, 32));
      controller.close();
    } });
    await assert.rejects(callMcpTool('check_badge', {}, { fetchImpl: async () =>
      new Response(stream, { headers: { 'content-type': mime } }) }), /byte limit/);
  }
});

test('preflight matches the raw signing key to the on-chain credential and filters unsupported sponsors', async () => {
  const { checkRawKey, trustedSponsors } = await import('../src/wallet-tools.mjs');
  const { NETWORK } = await import('../src/config.mjs');
  const { d, x } = generateKeyPairSync('ed25519').privateKey.export({ format: 'jwk' });
  const key = Buffer.from(d, 'base64url').toString('hex');
  const info = { accountThreshold: 1, accountCredentials: { 0: { value: { contents: { credentialPublicKeys: {
    threshold: 1, keys: { 0: { verifyKey: Buffer.from(x, 'base64url').toString('hex') } } } } } } } };
  checkRawKey(info, key);
  assert.throws(() => checkRawKey(info, '00'.repeat(32)), /credential/);
  const kind = { x402Version: 2, scheme: 'exact', network: NETWORK, extra: { feePayer: owner } };
  const kinds = [kind, { ...kind, x402Version: 1 }, { ...kind, scheme: 'other' }, { ...kind, network: 'mainnet' }];
  assert.deepEqual(await trustedSponsors(origin, async () => Response.json({ kinds })), [owner]);
  await assert.rejects(trustedSponsors(origin, async () => new Response(null, { status: 404 })), /unavailable/);
});

test('registry records must point to the exact served card path', async () => {
  for (const key of ['agent_by_token_address', 'check_badge']) {
    const results = registry(origin);
    const record = key === 'check_badge' ? results.check_badge.on_chain : results.agent_by_token_address;
    record.agent_uri = origin + '/other-card.json';
    assert.equal((await flow({ results })).trusted, false);
  }
});
