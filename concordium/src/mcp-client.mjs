import { tokenAddressFromBase58 } from '@concordium/web-sdk';
import { randomUUID } from 'node:crypto';
import { address, check, hashHex, httpUrl, MCP_URL, NETWORK, REGISTRY_INDEX, sha256, testnet } from './config.mjs';

import { boundedChunks, responseBytes, responseJson, validateCard } from './limits.mjs';

async function rpcEnvelope(response, id) {
  if (!response.headers.get('content-type')?.toLowerCase().includes('text/event-stream')) {
    return responseJson(response);
  }
  let pending = '';
  const decoder = new TextDecoder();
  for await (const chunk of boundedChunks(response)) {
    pending += decoder.decode(chunk, { stream: true });
    let separator;
    while ((separator = /\r?\n\r?\n/.exec(pending))) {
      const block = pending.slice(0, separator.index);
      pending = pending.slice(separator.index + separator[0].length);
      const data = block.split(/\r?\n/).filter(line => line.startsWith('data:'))
        .map(line => line.slice(5).replace(/^ /, '')).join('\n');
      if (!data || data === '[DONE]') continue;
      const message = JSON.parse(data);
      if (message.id === id) return message;
    }
  }
  throw new Error('Missing MCP SSE response');
}
export async function callMcpTool(name, args, { mcpUrl = MCP_URL, fetchImpl = fetch } = {}) {
  const id = randomUUID();
  const response = await fetchImpl(httpUrl(mcpUrl).href, {
    method: 'POST', redirect: 'error', signal: AbortSignal.timeout(20000),
    headers: { 'Content-Type': 'application/json', Accept: 'application/json, text/event-stream' },
    body: JSON.stringify({ jsonrpc: '2.0', id, method: 'tools/call', params: { name, arguments: args } }),
  });
  check(response.ok, 'Registry HTTP ' + response.status);
  const rpc = await rpcEnvelope(response, id);
  check(rpc.jsonrpc === '2.0' && rpc.id === id && !rpc.error && rpc.result && !rpc.result.isError,
    'Registry rejected ' + name);
  const value = rpc.result.structuredContent ?? rpc.result.content?.find(item => item.type === 'text')?.text;
  try { return typeof value === 'string' ? JSON.parse(value) : value; }
  catch { throw new Error('Invalid registry tool output'); }
}
export const checkBadge = (id, options = {}) =>
  callMcpTool('check_badge', { id, network: testnet(options.network) }, options);
export const getAgentByTokenAddress = (token_address, options = {}) =>
  callMcpTool('agent_by_token_address', { token_address, network: testnet(options.network) }, options);
export async function verifyAgentCard(id, options = {}) {
  const token_id = /^\d+$/.test(String(id)) ? id : (await getAgentByTokenAddress(id, options)).token_id;
  check(/^\d+$/.test(String(token_id)), 'Missing registry token ID');
  return callMcpTool('verify_agent_card', { token_id, fetch: true, network: testnet(options.network) }, options);
}

function account(value) {
  const raw = value?.account ?? value;
  return address(typeof raw === 'string' && raw.startsWith(NETWORK + ':') ? raw.slice(NETWORK.length + 1) : raw);
}
export async function verifyProviderTrust({ badgeTokenAddress, expectedOrigin, quotedPayTo,
  network = NETWORK, mcpUrl = MCP_URL, fetchImpl = fetch }) {
  const raw = {};
  const result = { trusted: false, badge: badgeTokenAddress, authorizedWallet: null,
    registeredOrigin: null, cardSha256: null, tokenId: null, raw };
  try {
    const origin = httpUrl(expectedOrigin).origin;
    const options = { network, mcpUrl, fetchImpl };
    const net = testnet(network);
    check(typeof badgeTokenAddress === 'string' && badgeTokenAddress.length > 0, 'Missing badge');
    let token;
    try { token = tokenAddressFromBase58(badgeTokenAddress); } catch { throw new Error('Invalid CIS-2 badge address'); }
    check(token.contract.index === BigInt(REGISTRY_INDEX) && token.contract.subindex === 0n &&
      token.id.length === 16, 'Unexpected badge contract or token format');
    const tokenId = Buffer.from(token.id, 'hex').readBigUInt64LE().toString();
    const badge = raw.badge = await checkBadge(badgeTokenAddress, options);
    check(badge.network === net && badge.token_address === badgeTokenAddress &&
      badge.badge_valid === true && badge.on_chain?.status === 'Active', 'Badge invalid or revoked');
    check(badge.checks?.status_active !== false && badge.checks?.hash_matches_on_chain !== false &&
      !badge.issues?.some(issue => issue.severity === 'error'), 'Badge checks failed');
    const agent = raw.agent = await getAgentByTokenAddress(badgeTokenAddress, options);
    check(agent.network === net && agent.token_address === badgeTokenAddress &&
      agent.status === 'Active' && /^\d+$/.test(String(agent.token_id)) &&
      String(badge.token_id) === tokenId && String(agent.token_id) === tokenId, 'Registry record mismatch');
    result.tokenId = String(agent.token_id);
    const verification = raw.verification = await verifyAgentCard(result.tokenId, options);
    const anchor = hashHex(agent.metadata_hash_hex);
    check(verification.network === net && String(verification.token_id) === result.tokenId &&
      verification.match === true && verification.fetched?.http_status === 200 &&
      [badge.card_sha256, badge.on_chain.metadata_hash_hex, verification.on_chain_hash_hex,
        verification.fetched.sha256_hex].every(hash => hashHex(hash) === anchor), 'Agent Card SHA-256 mismatch');
    const uri = Object.hasOwn(badge.on_chain, 'agent_uri') ? badge.on_chain.agent_uri : agent.agent_uri;
    const cardUrl = new URL('/.well-known/agent-card.json', origin).href;
    check(httpUrl(uri).href === cardUrl && (!Object.hasOwn(agent, 'agent_uri') ||
      httpUrl(agent.agent_uri).href === cardUrl), 'Registered card URL mismatch');
    // Read the exact bytes the probed server serves. The registry's body_preview can be truncated.
    const response = await fetchImpl(new URL('/.well-known/agent-card.json', origin), {
      redirect: 'error', signal: AbortSignal.timeout(10000),
    });
    check(response.ok, 'Agent Card unavailable');
    const bytes = await responseBytes(response);
    check(sha256(bytes).toString('hex') === anchor, 'Served Agent Card SHA-256 mismatch');
    const card = validateCard(bytes);
    const extension = card.capabilities?.extensions?.find(e =>
      e.uri === 'https://docs.concordium.com/a2a-extensions/concordium-badge/v1')?.params ?? card.concordium;
    const owner = account(agent.owner_account);
    check(account(badge.on_chain.owner_account) === owner, 'Registry owner mismatch');
    const walletFields = [agent, badge.on_chain].filter(row => Object.hasOwn(row, 'agent_wallet'));
    check(walletFields.length, 'Missing on-chain agent wallet');
    const wallet = walletFields[0].agent_wallet === null ? owner : account(walletFields[0].agent_wallet);
    for (const row of walletFields) {
      check((row.agent_wallet === null ? owner : account(row.agent_wallet)) === wallet, 'Registry wallet mismatch');
    }
    if (extension?.agentWallet != null) check(account(extension.agentWallet) === wallet, 'Card wallet mismatch');
    check(address(quotedPayTo) === wallet, 'Quoted payTo differs from registered wallet');
    return { ...result, trusted: true, card, ownerAccount: owner, authorizedWallet: wallet, registeredOrigin: origin, cardSha256: anchor };
  } catch (error) {
    return { ...result, reason: error instanceof SyntaxError ? 'Invalid registry or card JSON' : error.message };
  }
}
