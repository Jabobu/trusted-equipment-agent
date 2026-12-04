import { endorsedCard } from './hardware-profile.mjs';
import { setTimeout as delay } from 'node:timers/promises';
import { CARD_LIMIT, fileBytes, responseBytes, validateCard } from './limits.mjs';
import { AccountAddress, AccountTransactionType, CcdAmount, ContractAddress, ContractEvent, Energy,
  getAccountTransactionHash, isSuccessTransaction, Parameter, ReceiveName, signTransaction, TransactionExpiry, TransactionHash } from '@concordium/web-sdk';
import { address, args, check, config, explorer, hashHex, httpUrl, main, REGISTRY_INDEX, sha256 } from './config.mjs';
import { callMcpTool, getAgentByTokenAddress, verifyProviderTrust } from './mcp-client.mjs';
import { atomicWrite } from './purchase-store.mjs';
import { loadSigner, nodeClient } from './wallet-tools.mjs';

async function retryRead(read) {
  for (let attempt = 0; ; attempt++) {
    try { return await read(); }
    catch (error) {
      if (attempt === 4) throw error;
      await delay(500 * 2 ** attempt);
    }
  }
}
async function cardBytes(path) {
  const bytes = await fileBytes(path, CARD_LIMIT);
  validateCard(bytes);
  return bytes;
}
function uriFor(serverUrl) {
  return new URL('/.well-known/agent-card.json', httpUrl(serverUrl)).href;
}
export async function submitUpdate(build, entrypoint, wallet, node, onSubmission = () => {}) {
  const sender = AccountAddress.toBase58(wallet.accountAddress);
  check(build.network === 'testnet' && build.sender === sender &&
    build.contract_address?.index === REGISTRY_INDEX && build.contract_address?.subindex === 0 &&
    ['register', 'setAgentURI'].includes(entrypoint) && build.receive_name === 'CIS-8004.' + entrypoint,
    'Unexpected registry contract update');
  check(typeof build.parameter_hex === 'string' && /^(?:[a-f0-9]{2})+$/i.test(build.parameter_hex) &&
    Number.isSafeInteger(build.suggested_energy) && build.suggested_energy > 0 && build.suggested_energy <= 100000,
    'Invalid registry parameters or energy');
  const { nonce } = await node.getNextAccountNonce(wallet.accountAddress);
  const transaction = { type: AccountTransactionType.Update,
    header: { sender: wallet.accountAddress, nonce, expiry: TransactionExpiry.fromDate(new Date(Date.now() + 300000)) },
    payload: { amount: CcdAmount.fromMicroCcd(0), address: ContractAddress.create(REGISTRY_INDEX, 0),
      receiveName: ReceiveName.fromString(build.receive_name), message: Parameter.fromHexString(build.parameter_hex),
      maxContractExecutionEnergy: Energy.create(build.suggested_energy) } };
  const signature = await signTransaction(transaction, wallet.signer);
  const transactionHash = getAccountTransactionHash(transaction, signature);
  const hash = TransactionHash.fromHexString(transactionHash);
  onSubmission(explorer(transactionHash));
  let submitted;
  try { submitted = await node.sendAccountTransaction(transaction, signature); }
  catch { /* Submission may have succeeded. Resolve the locally computed hash. */ }
  if (submitted) check(TransactionHash.toHexString(submitted) === transactionHash, 'Submission hash mismatch');
  const { summary } = await retryRead(() => node.waitForTransactionFinalization(hash, 30000));
  check(summary && isSuccessTransaction(summary) && summary.transactionType === 'update',
    'Registry update failed or unknown: ' + explorer(transactionHash));
  return { transactionHash, summary };
}
function mintedId(summary) {
  // CIS-2 Mint tag 254 followed by the length-prefixed TokenIdU64 (little endian).
  const ids = [];
  for (const event of summary.events) {
    if (event?.address?.index !== BigInt(REGISTRY_INDEX) || event.address.subindex !== 0n) continue;
    for (const log of event.events ?? []) {
      const bytes = Buffer.from(ContractEvent.toBuffer(log));
      if (bytes.length >= 10 && bytes[0] === 254 && bytes[1] === 8) ids.push(bytes.readBigUInt64LE(2).toString());
    }
  }
  check(ids.length === 1, 'Expected one CIS-2 mint in finalized transaction');
  return ids[0];
}
// Both CLI operations set Some(uri) and Some(hash). Reject a builder response that
// would sign other parameters, even if its human-readable parameter_json looks right.
function expectedParameter(uri, hash, tokenId) {
  const encoded = Buffer.from(uri);
  const length = Buffer.alloc(4);
  length.writeUInt32LE(encoded.length);
  const card = Buffer.concat([Buffer.from([1]), length, encoded, Buffer.from([1]), Buffer.from(hash, 'hex')]);
  if (tokenId === undefined) return Buffer.concat([card, Buffer.alloc(5)]); // None reference + empty metadata
  const token = Buffer.alloc(9);
  token[0] = 8;
  token.writeBigUInt64LE(BigInt(tokenId), 1);
  return Buffer.concat([token, card]);
}
export async function registryCommand(command, c) {
  const call = (name, args) => callMcpTool(name, { network: 'testnet', ...args }, c);
  const uri = uriFor(c.serverUrl);
  const owner = c.owner && address(c.owner);
  const tokenId = c.tokenId === '' ? undefined : c.tokenId;
  const walletAddress = c.payTo && address(c.payTo);
  async function verify(badge) {
    const trust = await verifyProviderTrust({ ...c, badgeTokenAddress: badge, expectedOrigin: uri, quotedPayTo: walletAddress ?? owner });
    check(trust.trusted, 'Registry verification failed: ' + trust.reason);
    return { status: 'VALID', tokenId: trust.tokenId, tokenAddress: badge, cardSha256: trust.cardSha256 };
  }
  const badgeFor = async id => (await callMcpTool('token_address',
    { contract_index: REGISTRY_INDEX, contract_subindex: 0, token_id: id }, c)).token_address;
  if (command === 'verify') return verify(c.badgeTokenAddress || await badgeFor(tokenId));
  if (command === 'build-card') {
    const identity = { owner_account: address(owner), agent_wallet: walletAddress ?? owner };
    const built = tokenId != null ? await call('build_agent_badge', { ...identity, token_id: tokenId,
      card_json: (await cardBytes(c.cardFile)).toString('utf8') }) :
      await call('build_agent_card', { ...identity, name: 'Trusted Equipment Leasing Agent',
        description: 'Exclusive Jetson OP-TEE + Isaac Sim robot cell sessions and verifiable execution reports with Concordium x402 payments',
        agent_uri: uri,
        documentation_url: new URL('/agent-guide.md', httpUrl(c.serverUrl)).href,
        skills: [
          { id: 'robot-session', name: 'Exclusive robot session',
            description: 'Reserve cell-1, pay once via sponsored Concordium x402, execute Move A and Move B in Isaac Sim enforced by Jetson OP-TEE, and verify hardware ReceiptV2 chains' },
          { id: 'execution-report', name: 'Execution report',
            description: 'Serve a verified V1 hardware attestation and ReceiptV2 chain' },
        ] });
    const bytes = built.agent_card_json;
    check(typeof bytes === 'string' && sha256(bytes).toString('hex') === hashHex(built.metadata_hash_hex),
      'Registry returned inconsistent canonical card bytes');
    const finalBytes = await endorsedCard(validateCard(bytes));
    validateCard(finalBytes);
    await atomicWrite(c.cardFile, finalBytes);
    return { cardFile: c.cardFile, cardSha256: sha256(finalBytes).toString('hex'), tokenAddress: built.token_address };
  }
  check(command === 'register' || command === 'pin-card', 'Use build-card, register, pin-card, or verify');
  const bytes = await cardBytes(c.cardFile);
  const metadata_hash_hex = sha256(bytes).toString('hex');
  if (command === 'pin-card') {
    check(/^\d+$/.test(String(tokenId)), 'Supply minted token ID');
    const response = await (c.fetchImpl ?? fetch)(uri, { redirect: 'error', signal: AbortSignal.timeout(10000) });
    check(response.ok && (await responseBytes(response)).equals(bytes), 'Host exact card bytes before pinning');
  }
  const wallet = await (c.loadSigner ?? loadSigner)();
  const sender = AccountAddress.toBase58(wallet.accountAddress);
  if (owner) check(owner === sender, 'Wallet differs from configured owner');
  const register = command === 'register';
  const build = await call(register ? 'build_register' : 'build_set_agent_uri',
    { sender, agent_uri: uri, metadata_hash_hex, ...(register ? {} : { token_id: tokenId }) });
  check(build.parameter_hex === expectedParameter(uri, metadata_hash_hex, register ? undefined : tokenId).toString('hex'),
    'Registry parameter bytes differ from requested card');
  const { transactionHash, summary } = await submitUpdate(build, register ? 'register' : 'setAgentURI',
    wallet, c.node ?? nodeClient(), c.onSubmission);
  const id = register ? mintedId(summary) : tokenId;
  const badge = await retryRead(() => badgeFor(id));
  if (register) {
    await retryRead(async () => {
      const record = await getAgentByTokenAddress(badge, c);
      check(String(record.token_id) === id && record.owner_account === sender, 'Minted badge owner mismatch');
    });
  }
  return { transactionHash, ccdExplorerUrl: explorer(transactionHash), tokenId: id, tokenAddress: badge,
    ...(register ? {} : await retryRead(() => verify(badge))) };
}
main(import.meta.url, async () => {
  const { positionals: [command], values } = args(['token-id', 'owner', 'card', 'server-url', 'badge']);
  const c = config();
  console.log(JSON.stringify(await registryCommand(command, { ...c, owner: values.owner ?? process.env.ADDRESS,
    serverUrl: values['server-url'] ?? c.serverUrl, cardFile: values.card ?? c.cardFile,
    tokenId: values['token-id'] ?? process.env.TOKEN_ID, badgeTokenAddress: values.badge ?? c.badgeTokenAddress,
    onSubmission: link => console.error('Signed transaction ' + link) }), null, 2));
});
