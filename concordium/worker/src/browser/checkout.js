import { accountIdentity, checkPreparedTransfer, digest, hashJson, hex, quoteUrl, sessionPurchaseTerms, toSignableSponsorTx } from './session-terms.js';

import { checkCardIdentity, extractCardHardwareProfile, verifyOpeningQuote } from './attestation.js';

const storageKey = 'cell1_browser_sessions_v1';
const tabKey = 'cell1_browser_active_session';
const legacyKey = 'cell1_browser_session_v1';
const sessions = '/v1/robots/cell-1/sessions';
const genesis = '4221332d34e1694168c2a0c0b3fd0f273809612cb13d000d5c2e00e85f50f796';
const hash = value => typeof value === 'string' && /^[a-f0-9]{64}$/i.test(value);
const addresses = value => (Array.isArray(value) ? value : [value]).filter(a => typeof a === 'string' && a.length);

const readSessions = () => JSON.parse(localStorage.getItem(storageKey) || '{}');

async function updateSessions(change) {
  const write = () => {
    const records = readSessions();
    change(records);
    localStorage.setItem(storageKey, JSON.stringify(records));
  };
  // Serialize the read/modify/write across tabs on the HTTPS dashboard.
  if (globalThis.navigator?.locks) await navigator.locks.request(storageKey, write);
  else write();
}

export async function browserCheckout(panel) {
  const { badge, payTo, feePayer, price } = panel.dataset;
  const el = id => panel.querySelector('#' + id);
  const note = text => { el('checkout-message').textContent = text; };
  let account, saved, detail, canContinue = false, busy = false, refreshing = false;
  let accounts = [], walletRevision = 0, checkedWallet = false, boundWallet;
  try {
    const legacy = JSON.parse(localStorage.getItem(legacyKey));
    if (legacy?.session_id) {
      await updateSessions(records => {
        records[legacy.session_id] ??= { ...legacy, reserved: true, prepared: true, created_at: 0 };
      });
      localStorage.removeItem(legacyKey);
    }
    const records = readSessions();
    saved = records[globalThis.sessionStorage?.getItem(tabKey)] ??
      Object.values(records).sort((a, b) => b.created_at - a.created_at)[0];
    if (saved) globalThis.sessionStorage?.setItem(tabKey, saved.session_id);
  }
  catch { note('Browser session storage is unavailable.'); }

  async function remember(session) {
    await updateSessions(records => { records[session.session_id] = session; });
    saved = session;
    globalThis.sessionStorage?.setItem(tabKey, session.session_id);
  }

  async function forget() {
    const id = saved.session_id;
    await updateSessions(records => { delete records[id]; });
    globalThis.sessionStorage?.removeItem(tabKey);
    saved = detail = null;
    canContinue = false;
  }

  const selfPayer = addr => !!addr && [payTo, feePayer].some(a => accountIdentity(addr) === accountIdentity(a));

  function render() {
    const inUse = detail?.booking_state === 'IN_USE';
    const picker = accounts.length > 1;
    el('wallet-account').textContent = picker ? '' : account || '';
    el('wallet-account-picker').hidden = !picker;
    el('wallet-account-select').value = account || '';
    el('wallet-account-select').disabled = busy || !account;
    el('wallet-account-help').hidden = !checkedWallet || (!!account && !selfPayer(account));
    el('wallet-account-reason').textContent = selfPayer(account)
      ? 'The selected provider or sponsor account cannot pay for this rental.' +
        (accounts.some(a => !selfPayer(a)) ? ' Choose a buyer under Pay from.' : '')
      : 'No account is connected for checkout.';
    el('wallet-install').hidden = !!window.concordium;
    el('wallet-connect').textContent = checkedWallet ? 'Check selected account' : 'Connect Concordium Wallet';
    el('wallet-connect').disabled = busy;
    el('rent-scope').disabled = busy || !!saved;
    el('browser-rent').disabled = busy || !account || selfPayer(account) || !panel.rigAvailable || !!saved;
    el('retry-wallet').textContent = saved?.prepared ? 'Retry wallet approval' : 'Continue checkout';
    el('retry-wallet').hidden = !saved || !!saved.tx_hash || !!detail ||
      !(saved.prepared ? saved.expiry > Date.now() / 1000 : canContinue);
    el('retry-wallet').disabled = busy;
    el('run-b').hidden = el('end-session').hidden = !inUse;
    el('run-b').disabled = busy || !inUse || detail.scope_mask !== 3 ||
      detail.motion_state !== 'waiting_for_buyer' || detail.moves.some(m => m.move === 'B');
    el('end-session').disabled = busy || !inUse;
  }

  async function checkChain() {
    if (typeof window.concordium?.getSelectedChain !== 'function')
      throw Error('Upgrade Concordium Wallet for Web to v2.8+ to verify Concordium testnet.');
    const selected = await window.concordium.getSelectedChain();
    const chain = typeof selected === 'string' && selected.toLowerCase();
    if (chain !== genesis && chain !== genesis.slice(0, 32)) throw Error('Select Concordium testnet in your wallet.');
  }

  function checkSponsoredWallet() {
    if (typeof window.concordium?.sendSponsoredTransaction !== 'function')
      throw Error('Upgrade Concordium Wallet for Web to v2.8+ for sponsored transactions.');
  }

  function setAccounts(list, selected) {
    accounts = [...new Set(list)];
    account = selected;
    const options = accounts.length > 1 ? accounts.map(addr =>
      new Option(addr + (selfPayer(addr) ? ' (provider/sponsor)' : ''), addr)) : [];
    el('wallet-account-select').replaceChildren(...options);
    render();
  }

  async function connect() {
    const wallet = window.concordium;
    if (!wallet) throw Error('Install Concordium Wallet for Web, then reconnect.');
    bindWallet(wallet);
    const revision = ++walletRevision;
    checkedWallet = false;
    setAccounts([]);
    // requestAccounts returns the origin's allowlist. Legacy connect returns one prioritized address.
    const granted = addresses(await (wallet.requestAccounts ? wallet.requestAccounts() : wallet.connect()));
    const recent = addresses(await wallet.getMostRecentlySelectedAccount?.());
    await checkChain();
    if (revision !== walletRevision) return;
    const list = [...granted, ...recent];
    const preferred = recent.find(a => !selfPayer(a)) ?? list.find(a => !selfPayer(a));
    checkedWallet = true;
    setAccounts(list, preferred ?? recent[0] ?? list[0]);
  }

  async function walletEvent(payload, disconnected) {
    const revision = ++walletRevision;
    const previous = account;
    const remaining = disconnected ? accounts.filter(a => payload && a !== payload) : accounts;
    // Invalidate the payer while checking. Events must never open a wallet prompt.
    checkedWallet = false;
    setAccounts(remaining);
    try {
      const wallet = window.concordium;
      let recent = disconnected ? remaining : addresses(payload);
      if (wallet.getMostRecentlySelectedAccount) recent = addresses(await wallet.getMostRecentlySelectedAccount());
      if (disconnected) recent = recent.filter(a => a !== payload);
      if (recent.length) await checkChain();
      if (revision !== walletRevision) return;
      checkedWallet = true;
      if (!recent.length) { setAccounts([]); return; }
      const list = [...remaining, ...recent];
      let selected = recent.find(a => !selfPayer(a)) ?? recent[0];
      if (!disconnected && recent.includes(payload)) selected = payload;
      if (disconnected) {
        if (remaining.includes(previous) && !selfPayer(previous)) selected = previous;
        else if (selfPayer(selected)) selected = list.find(a => !selfPayer(a)) ?? selected;
      }
      setAccounts(list, selected);
    } catch (error) {
      if (revision !== walletRevision) return;
      setAccounts([]);
      note(error.message);
    }
  }

  function bindWallet(wallet) {
    if (!wallet || wallet === boundWallet) return;
    boundWallet = wallet;
    wallet.on?.('accountChanged', next => walletEvent(next, false));
    wallet.on?.('accountDisconnected', removed => walletEvent(removed, true));
    wallet.on?.('chainChanged', () => {
      ++walletRevision;
      checkedWallet = false;
      setAccounts([]);
    });
  }

  async function api(path, { secret, body, status } = {}) {
    const res = await fetch(path, { cache: 'no-store', redirect: 'error',
      method: body === undefined ? 'GET' : 'POST', headers: secret ?
        { 'Content-Type': 'application/json', 'X-Session-Secret': secret } : {}, body: JSON.stringify(body) });
    const data = await res.json();
    if (status ? ![].concat(status).includes(res.status) : !res.ok)
      throw Object.assign(Error(data.error || 'Request failed (' + res.status + ')'), { status: res.status });
    if (Array.isArray(status) && ((res.status === 202) !== (data.attestation_state === 'pending')))
      throw Error('Unexpected attestation response');
    return data;
  }

  async function verifyBadge() {
    const result = await api('https://agent-registry-mcp.concordium.com/v1/check-badge/' + encodeURIComponent(badge));
    const chain = result.on_chain;
    if (badge !== 'JyP9W8fzBUqMm3agL4cpQ' || String(result.token_id) !== '1655' ||
        result.token_address !== badge || result.network !== 'testnet' || result.badge_valid !== true || !Array.isArray(result.issues) || result.issues.length ||
        chain?.status !== 'Active' || (chain.agent_wallet ?? chain.owner_account) !== payTo ||
        (chain.agent_uri ?? result.agent_uri) !== location.origin + '/.well-known/agent-card.json') throw Error('Registry badge verification failed.');
    const response = await fetch('/.well-known/agent-card.json', { cache: 'no-store', redirect: 'error' });
    if (!response.ok) throw Error('Agent Card unavailable.');
    const bytes = await response.arrayBuffer(), cardHash = await digest(bytes);
    if (![result.card_sha256, chain.metadata_hash_hex].every(value => hash(value) && value.toLowerCase() === cardHash)) throw Error('Agent Card SHA-256 mismatch.');
    const card = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
    checkCardIdentity(card, { origin: location.origin, badge, tokenId: result.token_id, owner: chain.owner_account, wallet: payTo });
    return { owner: payTo, hardware: await extractCardHardwareProfile(card), cardHash };
  }

  function checkQuote(q, session, owner, allowExpired = false) {
    const terms = q.accepts?.[0];
    if (q.session_id !== session.session_id || !hash(q.job_id) || q.scope_mask !== session.scope_mask ||
        q.accepts?.length !== 1 || !Number.isSafeInteger(q.hold_expires_at) || (!allowExpired && q.hold_expires_at <= Date.now()) || terms?.payTo !== owner || terms.amount !== price ||
        terms.extra?.feePayer !== feePayer || terms.asset !== 'CCD' || terms.network !== 'ccd:' + genesis.slice(0, 32) ||
        terms.scheme !== 'exact' || terms.maxTimeoutSeconds !== 120) throw Error('Session quote verification failed.');
    return sessionPurchaseTerms(location.origin, 'cell-1', q.session_id, q.job_id, q.scope_mask, q.hold_expires_at, terms, q);
  }

  async function applySession(next) {
    if (next.session_id !== saved?.session_id) throw Error('Unexpected session response.');
    if (next.payment_state === 'unused' || ['AVAILABLE', 'EXPIRED'].includes(next.booking_state)) {
      await forget();
      note(next.payment_state === 'unused' ? 'Approval expired unused. The robot has been released.' :
        next.booking_state === 'EXPIRED' ? 'Reservation expired.' : 'Session closed. Robot released.');
    } else if (next.booking_state === 'RESERVED' && next.payment_state === 'unpaid') {
      if (!saved.reserved) await remember({ ...saved, reserved: true });
      canContinue = true;
      note('Reservation restored. Continue checkout to prepare the transfer.');
    } else if (next.payment_state === 'settling' && !saved.prepared) {
      canContinue = true;
      note('Checking payment. Continue checkout to recover the prepared transfer.');
    } else if (next.payment_state === 'settling' && Date.now() / 1000 >= saved.expiry) {
      note('Approval window ended. Checking whether the transfer finalized…');
    } else if (next.payment_state === 'settled') {
      detail = next;
      note(next.booking_state === 'CLOSING' ? 'Ending session and releasing the robot…' :
        next.motion_state === 'waiting_for_buyer' ? 'Move complete. Your session is active.' : 'Payment finalized. Move in progress.');
    }
  }

  async function refresh() {
    if (!saved || busy || refreshing) return;
    refreshing = true;
    try {
      const session = saved;
      const path = sessions + '/' + session.session_id;
      const next = detail || !session.prepared ? await api(path) : await api(path + '/submit',
        { secret: saved.secret, body: saved.tx_hash ? { transaction: saved.tx_hash } : {} }).catch(error => {
        if (error.status === 409) return api(path);
        throw error;
      });
      if (!busy && saved === session) await applySession(next);
    } catch (error) {
      if (!busy && saved && !saved.reserved && error.status === 404) {
        canContinue = true;
        note('Reservation was not confirmed. Continue checkout to retry.');
      } else note('Checking session again shortly. ' + error.message);
    }
    finally { refreshing = false; render(); }
  }

  async function checkPayer(session) {
    if (selfPayer(session.payer)) throw Error('The provider or sponsor account cannot pay for this rental.');
    if (!account) await connect();
    checkSponsoredWallet();
    await checkChain();
    if (account !== session.payer) throw Error('Connect the account that reserved this session.');
  }

  async function storedQuote(session, trust, allowExpired = false) {
    if (session.fields?.v !== 2 || session.fields.origin !== location.origin || session.fields.robot_id !== 'cell-1' ||
        !hash(session.session_id) || session.fields.session_id !== session.session_id || session.card_sha256 !== trust.cardHash)
      throw Error('Saved quote or card pin mismatch.');
    const resource = quoteUrl(session.fields, await hashJson(session.fields));
    const q = await api(new URL(resource).pathname);
    const reservedFields = checkQuote(q, session, trust.owner, allowExpired);
    await verifyOpeningQuote(q, session.opening_challenge, trust.hardware);
    if (q.v !== 2 || JSON.stringify(reservedFields) !== JSON.stringify(session.fields) ||
        JSON.stringify(q.fields) !== JSON.stringify(reservedFields) || q.terms_hash !== await hashJson(reservedFields) ||
        session.opening_attestation_hex !== q.opening_attestation_hex || session.opening_attestation_hash !== q.opening_attestation_hash ||
        session.hardware_profile_sha256 !== q.hardware_profile_sha256) throw Error('Stored opening quote changed.');
    return { resource, q, reservedFields };
  }

  async function approve(session, trust) {
    const { resource, q, reservedFields } = await storedQuote(session, trust);
    await checkPayer(session);
    const path = sessions + '/' + session.session_id + '/prepare';
    const prepared = await api(path, { secret: session.secret, body: { sender: session.payer } });
    if (prepared.payment_state && saved) { await applySession(prepared); return; }
    const fields = checkQuote(prepared, session, trust.owner);
    if (prepared.v !== 2 || prepared.attestation_state !== 'verified' || prepared.opening_attestation_hex !== q.opening_attestation_hex) throw Error('Prepared opening evidence changed.');
    if (JSON.stringify(fields) !== JSON.stringify(prepared.fields) ||
        JSON.stringify(fields) !== JSON.stringify(reservedFields) || resource !== prepared.quote_resource)
      throw Error('Prepared quote verification failed.');
    const { expected_memo } = await checkPreparedTransfer(prepared, { payer: session.payer, terms: prepared.accepts[0], resource });
    if (prepared.expected_memo !== expected_memo || prepared.expiry !== Number(prepared.transaction.header.expiry) ||
        !prepared.receipt || !prepared.memo) throw Error('Prepared receipt verification failed.');
    // Preparation and wallet connection may have outlasted the registry pin observed at reservation.
    const currentTrust = await verifyBadge();
    if (currentTrust.cardHash !== session.card_sha256) throw Error('Agent Card changed during checkout.');
    await checkChain();
    const signable = toSignableSponsorTx(prepared.transaction);
    if (session.expected_memo && session.expected_memo !== expected_memo) throw Error('Prepared ticket changed.');
    const transaction_sha256 = await hashJson(prepared.transaction);
    if (session.prepared && session.transaction_sha256 !== transaction_sha256) throw Error('Prepared transaction changed.');
    await remember({ ...session, prepared: true, expiry: prepared.expiry, expected_memo, transaction_sha256 });
    if (Date.now() >= Math.min(fields.hold_expires_at, prepared.expiry * 1000)) throw Error('Reservation expired.');
    if (account !== session.payer) throw Error('Wallet account changed. Select the account that reserved this session to approve.');
    note('Review the sponsored transfer in Concordium Wallet.');
    let transaction;
    try { transaction = await window.concordium.sendSponsoredTransaction(session.payer, signable); }
    catch {
      note('Wallet did not confirm submission (cancelled or closed). Checking on-chain status automatically — you can retry approval before the quote expires if nothing was broadcast.');
      return;
    }
    if (!hash(transaction)) throw Error('Awaiting the wallet transaction hash. Checking the payment on-chain.');
    await remember({ ...saved, tx_hash: transaction });
    note('Transfer submitted. Waiting for finality…');
  }

  async function reserveAndApprove(session, trust) {
    await checkPayer(session);
    let q;
    try {
      if (session.card_sha256 !== trust.cardHash || !hash(session.opening_challenge)) throw Error('Saved reservation pin missing or changed.');
      do {
        q = await api(sessions, { secret: session.secret, body: { scope_mask: session.scope_mask,
          opening_challenge: session.opening_challenge }, status: [202, 402] });
        if (q.attestation_state !== 'pending') break;
        if (q.session_id !== session.session_id || q.opening_challenge !== session.opening_challenge ||
            Date.now() >= Math.min(q.hold_expires_at, session.created_at + 120000)) throw Error('Invalid or expired attestation hold.');
        note('Waiting for the Jetson to sign your opening challenge…');
        await new Promise(resolve => setTimeout(resolve, 1000));
      } while (true);
    } catch (error) {
      if ([409, 429, 503].includes(error.status)) {
        try { await applySession(await api(sessions + '/' + session.session_id)); }
        catch (lookup) { if (lookup.status === 404) await forget(); }
      }
      throw error;
    }
    const fields = checkQuote(q, session, trust.owner);
    await verifyOpeningQuote(q, session.opening_challenge, trust.hardware);
    if (q.robot_id !== 'cell-1' || q.resource?.url !== location.origin + sessions + '/' + session.session_id + '/pay' ||
        q.x402Version !== 2 || q.v !== 2 || JSON.stringify(fields) !== JSON.stringify(q.fields)) throw Error('Reservation terms mismatch.');
    await remember({ ...session, reserved: true, fields, opening_attestation_hex: q.opening_attestation_hex,
      opening_attestation_hash: q.opening_attestation_hash, hardware_profile_sha256: q.hardware_profile_sha256 });
    canContinue = true;
    await approve(saved, trust);
  }

  function onClick(id, fn) {
    el(id).onclick = async () => {
      if (busy) return;
      busy = true;
      render();
      try { await fn(); }
      catch (error) { note(error?.message || String(error)); }
      finally { busy = false; render(); }
    };
  }

  onClick('wallet-connect', async () => { if (!saved) note(''); await connect(); });
  el('wallet-account-select').onchange = event => {
    if (busy || !account || !accounts.includes(event.target.value)) return;
    account = event.target.value;
    render();
  };
  onClick('browser-rent', async () => {
    if (saved || !account || selfPayer(account) || !panel.rigAvailable) return;
    const payer = account;
    checkSponsoredWallet();
    await checkChain();
    const trust = await verifyBadge();
    const bytes = crypto.getRandomValues(new Uint8Array(32));
    const session = { session_id: await digest(bytes), secret: hex(bytes), payer,
      opening_challenge: hex(crypto.getRandomValues(new Uint8Array(32))), card_sha256: trust.cardHash,
      scope_mask: Number(el('rent-scope').value), reserved: false, prepared: false,
      tx_hash: null, expiry: null, created_at: Date.now() };
    await remember(session);
    await reserveAndApprove(session, trust);
  });
  onClick('retry-wallet', async () => {
    if (!saved || detail || saved.tx_hash || (saved.prepared ? saved.expiry <= Date.now() / 1000 : !canContinue)) return;
    const trust = await verifyBadge();
    if (saved.fields) await approve(saved, trust);
    else await reserveAndApprove(saved, trust);
  });
  onClick('run-b', async () => {
    await api(sessions + '/' + saved.session_id + '/moves', { secret: saved.secret, body: { move: 'B', idempotency_key: 'browser-move-b' } });
    await applySession(await api(sessions + '/' + saved.session_id));
  });
  onClick('end-session', async () => {
    await applySession(await api(sessions + '/' + saved.session_id + '/close', { secret: saved.secret, body: {} }));
  });
  bindWallet(window.concordium);
  globalThis.addEventListener?.('concordium#initialized', () => { bindWallet(window.concordium); render(); });
  panel.addEventListener('availability', render);
  if (saved) note('Restoring your session and checking payment…');
  render();
  setInterval(refresh, 3000);
  let verificationError;
  if (saved?.card_sha256) {
    try {
      const trust = await verifyBadge();
      if (trust.cardHash !== saved.card_sha256) throw Error('Agent Card changed since reservation.');
      if (saved.fields) await storedQuote(saved, trust, true);
    } catch (error) { verificationError = error; }
  }
  await refresh(); // A submitted payment can still be reconciled after the quote expires or the card rotates.
  if (verificationError && saved) note('Restored checkout verification failed. ' + verificationError.message);
}

const panel = globalThis.document?.getElementById('browser-checkout');
if (panel) browserCheckout(panel);
