import { createHash } from 'node:crypto';
import { pathToFileURL } from 'node:url';
import { parseArgs } from 'node:util';
import { AccountAddress } from '@concordium/web-sdk';
import { CONCORDIUM_TESTNET_CAIP2, getExplorerTxUrl } from '@x402/concordium';

export const NETWORK = CONCORDIUM_TESTNET_CAIP2;
export const MCP_URL = 'https://agent-registry-mcp.concordium.com/mcp';
export const FACILITATOR = 'https://ccd-facilitator.fizzl.eu';
export const SPONSOR = '4nkWEqH5534jL4LkSQAuL6zZdZugaU171DXqVvWB7uHbecuYS6';
export const REGISTRY_INDEX = 12802;
export const sha256 = bytes => createHash('sha256').update(bytes).digest();

export function check(condition, reason) {
  if (!condition) throw new Error(reason);
}
export function testnet(value = NETWORK) {
  check(value === NETWORK || value === 'testnet', 'Expected Concordium testnet');
  return 'testnet';
}
export function address(value) {
  check(typeof value === 'string' && value.length <= 55, 'Invalid account address');
  try { return AccountAddress.toBase58(AccountAddress.fromBase58(value)); }
  catch { throw new Error('Invalid account address'); }
}
export function httpUrl(value) {
  let url;
  try { url = new URL(value); } catch { throw new Error('Invalid URL'); }
  const local = ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname);
  check((url.protocol === 'https:' || (local && url.protocol === 'http:')) &&
    !url.username && !url.password && !url.hash, 'Expected HTTPS or loopback HTTP URL');
  return url;
}
export function hashHex(value) {
  check(typeof value === 'string' && /^[a-fA-F0-9]{64}$/.test(value), 'Expected 32-byte hex');
  return value.toLowerCase();
}
export function amount(value) {
  check(typeof value === 'string' && /^[1-9][0-9]{0,19}$/.test(value) &&
    BigInt(value) <= 0xffffffffffffffffn, 'Invalid microCCD amount');
  return value;
}
export const explorer = tx => getExplorerTxUrl(NETWORK, hashHex(tx));
export const encode = value => Buffer.from(JSON.stringify(value)).toString('base64');
export function decode(value) {
  check(typeof value === 'string' && /^[A-Za-z0-9+/]+={0,2}$/.test(value), 'Invalid payment header');
  try { return JSON.parse(Buffer.from(value, 'base64').toString('utf8')); }
  catch { throw new Error('Invalid payment header JSON'); }
}
export function config(env = process.env) {
  testnet(env.NETWORK_ID);
  return {
    network: NETWORK, mcpUrl: env.MCP_URL || MCP_URL, facilitatorUrl: env.FACILITATOR_URL || FACILITATOR,
    rentalFacilitatorUrl: env.FACILITATOR_URL || undefined, rentalFeePayer: env.RENTAL_FEE_PAYER,
    serverUrl: env.SERVER_URL, payTo: env.PAY_TO, badgeTokenAddress: env.BADGE_TOKEN_ADDRESS,
    trustedFeePayer: env.TRUSTED_FEE_PAYER, feePayer: env.FEE_PAYER || SPONSOR, price: env.PRICE_MICRO_CCD || '10000',
    dataDir: env.DATA_DIR || 'data', cardFile: env.CARD_FILE || 'data/agent-card.json',
    bundleFile: env.BUNDLE_FILE, maxMicroCcd: env.MAX_MICRO_CCD || '100000',
  };
}
export function args(strings, flags = []) {
  const options = Object.fromEntries([...strings.map(k => [k, { type: 'string' }]),
    ...flags.map(k => [k, { type: 'boolean' }])]);
  return parseArgs({ options, allowPositionals: true });
}
export function main(url, fn) {
  if (process.argv[1] && pathToFileURL(process.argv[1]).href === url) {
    Promise.resolve().then(fn).catch(error => {
      console.error(error.message);
      process.exitCode = 1;
    });
  }
}
