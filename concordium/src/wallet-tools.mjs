import { readFile } from 'node:fs/promises';
import { createPrivateKey, createPublicKey } from 'node:crypto';
import { responseJson } from './limits.mjs';
import { AccountAddress, buildBasicAccountSigner, parseWallet } from '@concordium/web-sdk';
import { ConcordiumGRPCNodeClient, credentials } from '@concordium/web-sdk/nodejs';
import { address, args, check, config, httpUrl, main, NETWORK } from './config.mjs';

export const nodeClient = () => new ConcordiumGRPCNodeClient('grpc.testnet.concordium.com', 20000, credentials.createSsl(), { timeout: 20000 });
function derivedPublicKey(key) {
  check(typeof key === 'string' && /^[0-9a-f]{64}$/i.test(key), 'Invalid Ed25519 key');
  const privateKey = createPrivateKey({ key: Buffer.from('302e020100300506032b657004220420' + key, 'hex'),
    type: 'pkcs8', format: 'der' });
  return Buffer.from(createPublicKey(privateKey).export({ format: 'jwk' }).x, 'base64url').toString('hex');
}
export function checkRawKey(info, key) {
  const credential = info.accountCredentials?.[0]?.value?.contents?.credentialPublicKeys;
  check(info.accountThreshold === 1 && credential?.threshold === 1 &&
    credential.keys?.[0]?.verifyKey?.toLowerCase() === derivedPublicKey(key), 'On-chain credential 0 key 0 mismatch');
}
function signerFor(owner, key) {
  check(typeof key === 'string' && /^[a-f0-9]{64}$/i.test(key), 'Expected 32-byte Ed25519 signing key');
  return { accountAddress: AccountAddress.fromBase58(address(owner)), signer: buildBasicAccountSigner(key) };
}
export function parseWalletKey(bytes) {
  try {
    const { type, v, environment, value } = parseWallet(String(bytes));
    check(type === 'concordium-browser-wallet-account' && v === 0 && environment === 'testnet' &&
      /^[0-9a-f]{96}$/i.test(value.credentials?.[0]), 'unsupported export');
    const credentials = value.accountKeys;
    check(credentials.threshold === 1 && credentials.keys['0'].threshold === 1, 'unsupported threshold');
    const { signKey, verifyKey } = credentials.keys[0].keys[0];
    check(derivedPublicKey(signKey) === verifyKey.toLowerCase(), 'invalid exported key');
    return { owner: address(value.address), key: signKey };
  } catch { throw new Error('Expected a single-signature browser wallet export'); }
}
export function parseWalletExport(bytes) {
  const { owner, key } = parseWalletKey(bytes);
  return signerFor(owner, key);
}
export async function loadSigner(file = process.env.WALLET_EXPORT, env = process.env) {
  if (!file) return signerFor(env.ADDRESS, env.PRIVATE_KEY);
  return parseWalletExport(await readFile(file, 'utf8'));
}
async function fetchJson(url, fetchImpl = fetch) {
  const r = await fetchImpl(url, { redirect: 'error', signal: AbortSignal.timeout(15000) });
  if (!r.ok) {
    await r.body?.cancel();
    return { httpStatus: r.status, available: false };
  }
  return responseJson(r);
}
export async function trustedSponsors(base, fetchImpl = fetch) {
  const supported = await fetchJson(new URL('/supported', httpUrl(base)), fetchImpl);
  check(Array.isArray(supported.kinds), 'Facilitator capabilities unavailable');
  return supported.kinds.filter(k => k.x402Version === 2 && k.scheme === 'exact' && k.network === NETWORK)
    .map(k => address(k.extra?.feePayer));
}
export async function checkWallet(owner, settings, node, fetchImpl, privateKey) {
  const account = AccountAddress.fromBase58(address(owner));
  const base = httpUrl(settings.rentalFacilitatorUrl ?? settings.serverUrl ?? settings.facilitatorUrl);
  const [info, next, supported, health, fees] = await Promise.all([
    node.getAccountInfo(account), node.getNextAccountNonce(account), trustedSponsors(base, fetchImpl),
    fetchJson(new URL('/health', base), fetchImpl),
    fetchJson(new URL('/fees?payTo=' + address(settings.payTo || owner), base), fetchImpl).catch(() => ({ available: false })),
  ]);
  const pin = settings.trustedFeePayer || settings.rentalFeePayer ||
    ((!settings.serverUrl || settings.rentalFacilitatorUrl) && settings.feePayer);
  check(pin ? supported.includes(address(pin)) : supported.length > 0, 'Configured sponsor unavailable');
  if (privateKey) checkRawKey(info, privateKey);
  return { address: owner, balanceMicroCcd: info.accountAmount.microCcdAmount.toString(),
    nonce: next.nonce.value.toString(), allFinal: next.allFinal, credentialIndices: Object.keys(info.accountCredentials),
    threshold: info.accountThreshold, health, fees, feePayers: supported };
}
main(import.meta.url, async () => {
  const { positionals: [command, argument] } = args([]);
  if (command === 'parse-export') {
    check(argument, 'Supply the wallet export path');
    const wallet = await loadSigner(argument);
    console.log(JSON.stringify({ address: AccountAddress.toBase58(wallet.accountAddress), credentialIndex: 0, keyIndex: 0 }));
  } else if (command === 'faucet') {
    const r = await fetch('https://wallet-proxy.testnet.concordium.com/v0/testnetGTUDrop/' + address(argument || process.env.ADDRESS),
      { method: 'PUT', redirect: 'error', signal: AbortSignal.timeout(20000) });
    check(r.ok, 'Faucet HTTP ' + r.status);
    console.log('Testnet faucet request accepted for ' + address(argument || process.env.ADDRESS));
  } else if (command === 'check') {
    const owner = argument || process.env.ADDRESS || AccountAddress.toBase58((await loadSigner()).accountAddress);
    console.log(JSON.stringify(await checkWallet(owner, config(), nodeClient(), fetch, process.env.PRIVATE_KEY), null, 2));
  } else throw new Error('Use parse-export <file>, check [address], or faucet <address>');
});
