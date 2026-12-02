import { AccountAddress } from '@concordium/web-sdk';
import { sha256 } from '../src/config.mjs';

export const addressFor = byte => AccountAddress.toBase58(AccountAddress.fromBuffer(Buffer.alloc(32, byte)));
export const owner = addressFor(1), payTo = addressFor(2), payer = addressFor(3);
export const badge = 'JyP9TuVfyJhJganGq2W8d';
export const cardFor = origin => JSON.stringify({ name: 'Lab reports', version: '1', description: 'Equipment reports', capabilities: {}, skills: [], url: origin + '/v1/reports' });
export function registry(origin) {
  const card = cardFor(origin), hash = sha256(card).toString('hex');
  const base = { network: 'testnet', token_id: '1', token_address: badge };
  const agent = { ...base, status: 'Active', agent_uri: origin + '/.well-known/agent-card.json', metadata_hash_hex: hash, owner_account: owner, agent_wallet: payTo };
  return { card, agent_by_token_address: agent, check_badge: { ...base, token_id: 1, badge_valid: true,
    on_chain: { status: 'Active', owner_account: owner, metadata_hash_hex: hash }, card_sha256: hash },
    verify_agent_card: { network: 'testnet', token_id: '1', match: true, on_chain_hash_hex: hash,
      fetched: { http_status: 200, sha256_hex: hash, body_preview: card.slice(0, 10) } } };
}
export function rpc(request, results) {
  const { id, params: { name, arguments: args } } = request;
  if (args.network !== 'testnet' || (name === 'check_badge' && args.id !== badge) ||
    (name === 'verify_agent_card' && args.token_id !== '1') ||
    (name === 'agent_by_token_address' && args.token_address !== badge)) throw new Error('Unexpected tool arguments');
  return { jsonrpc: '2.0', id, result: { content: [{ type: 'text', text: JSON.stringify(results[name]) }] } };
}
