import { HARDWARE_PROFILE, HARDWARE_PROFILE_SHA256 } from './assets.mjs';
export { toSignableSponsorTx } from './browser/session-terms.js';

const esc = value => String(value ?? '').replaceAll('&', '&amp;').replaceAll('"', '&quot;').replaceAll('<', '&lt;').replaceAll('>', '&gt;').replaceAll("'", '&#39;');
const html = (price, origin, badge, priceMicroCcd, payTo, feePayer) => {
  const inspectPrompt = `Inspect ${origin} on Concordium testnet. Use read-only requests and spend 0 CCD. Verify badge #1655 and its pinned Agent Card through Concordium’s registry. Inspect the filmed cell-1 lease at /v1/robots/cell-1/sessions/5fc8f2c122521244aff97959908f585b396ce61e7c83340a3203455952a8cf44 (or pick another completed lease from /v1/robots/cell-1/status).

Verify the Jetson’s signed opening attestation against the registered hardware profile, check the finalized Concordium payment and v2 lease memo, and use the receipt public key in that attestation to verify the closing receipt’s signature and every intermediate move receipt for the same lease. Tell me which moves completed, how much the buyer paid, and whether every signature verified. Link the finalized payment and session evidence. If any evidence is missing or a check fails, tell me which one.`;
  const rentPrompt = `Find the Trusted Equipment Leasing Agent in Concordium’s testnet registry, badge #1655. I want one Move A and one Move B on cell-1.

Before paying, verify the registered service and payout wallet, check that the cell is free, and challenge the Jetson against my saved hardware profile in this folder. If the profile is missing, the cell is busy, or any check fails, stop before signing.

Use my testnet wallet to pay once, up to ${price} test CCD total. Opening the paid lease runs Move A. Once you’ve verified its receipt, run Move B once in the same lease and close it. Give me the finalized payment and session links, tell me which moves completed, and confirm whether the closing receipt verifies under the key the Jetson attested before payment.`;
  return `<!doctype html>
<html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Cell 01 · Robot sessions</title>
<style>
*{box-sizing:border-box}body{margin:0;background:#111815;color:#eeefe8;font:16px/1.55 "DM Sans",system-ui,sans-serif}
main{max-width:1060px;margin:auto;padding:4vh clamp(18px,4vw,56px)}header,section,article{border-bottom:1px solid #49554c;padding:24px 0}
header,.pair,.row{display:flex;align-items:center;justify-content:space-between;gap:14px;flex-wrap:wrap}
a{color:#b5f68c}h1{font:500 clamp(42px,7vw,82px)/1.1 Georgia,serif;letter-spacing:-.05em;margin:32px 0 8px}
h2{font-size:21px;margin:0 0 12px}h3{font-size:17px;margin:18px 0 8px}p,figure{margin:8px 0}small,dt,figcaption{color:#b2bfb6}strong{font-weight:550}
.pill{display:inline-block;margin:0 8px;padding:4px 12px;background:#2d4034;color:#d3f7bc;border-radius:24px}
.grid{display:grid;grid-template-columns:3fr 2fr;gap:32px}article{min-width:0}dl{display:grid;grid-template-columns:auto 1fr;gap:8px 16px}dd{margin:0;overflow-wrap:anywhere}code,li{overflow-wrap:anywhere}
#frame{aspect-ratio:4/3;background:#202c25;border:1px solid #425348;display:grid;place-items:center;color:#a8b7ad}img{width:100%;height:100%;object-fit:contain}
ol{padding-left:1.4em}li{padding:6px 0}li code{display:block;color:#b7c4bc;font-size:12px}
.card{background:#18221d;border:1px solid #394a3f;border-radius:10px;padding:16px;margin:12px 0}
.prompt{background:#111815;border:1px solid #304036;border-radius:8px;padding:12px;margin:10px 0;font:13px/1.5 ui-monospace,SFMono-Regular,Menlo,monospace;color:#dce5df;white-space:pre-wrap;overflow-wrap:anywhere}
button{background:#2d4034;color:#d3f7bc;border:1px solid #597c65;border-radius:8px;padding:8px 14px;font:500 14px/1.2 inherit;cursor:pointer}
button:hover{background:#385141;border-color:#b5f68c}
button:disabled{opacity:.5;cursor:default}#wallet-account{overflow-wrap:anywhere}#browser-checkout select{max-width:100%;background:#111815;color:inherit;border:1px solid #597c65;border-radius:6px;padding:8px}
#browser-checkout .actions{display:flex;gap:10px;align-items:center;flex-wrap:wrap;margin:12px 0}
#browser-checkout details{margin:12px 0;padding:10px 12px;border:1px solid #394a3f;border-radius:8px}
#browser-checkout summary{color:#d3f7bc;cursor:pointer}
@media(max-width:680px){.grid{display:block}main{padding-top:4px}.pair{justify-content:flex-start}}
</style><main><header><strong>Equipment leasing / Testnet</strong><a href="https://agent-registry-mcp.concordium.com/v1/badge-check/${esc(badge)}">Verified by Concordium · #1655 ↗</a></header>
<h1>Robot cell 01</h1><p>${esc(price)} test CCD · network fee paid by sponsor</p><small>Estimated payment finality ~10 seconds</small>
<section class="pair"><span>Booking State <b class="pill" id="state">Connecting</b></span><span>Rig Health <b class="pill" id="health">Connecting</b></span></section>
<div class="grid"><article><h2>Active session</h2><div id="active"></div><ol id="moves"></ol></article>
<article><h2>Lab snapshot</h2><figure><div id="frame">Awaiting first snapshot</div><figcaption id="stamp"></figcaption></figure></article></div>
<section id="browser-checkout" data-badge="${esc(badge)}" data-price="${esc(priceMicroCcd)}" data-pay-to="${esc(payTo)}" data-fee-payer="${esc(feePayer)}">
<h2>Rent in browser (Concordium Wallet for Web)</h2><div class="card">
<p>This Worker-served checkout verifies a fresh Jetson signature against the operator’s CIS-8004 hardware fingerprint before payment. For independent verification, run the buyer CLI with <code>--hardware-profile</code> and your own expected profile.</p>
<p>The CLI checks pre-payment liveness and receipt-key continuity through the final receipt. The relay holds the ephemeral client key that co-signs ROS moves.</p>
<details>
<summary>View pinned cell-1 hardware profile (${HARDWARE_PROFILE_SHA256.slice(0, 8)}…)</summary>
<p>Operator-endorsed in CIS-8004 badge #1655 · SHA-256 <code>${HARDWARE_PROFILE_SHA256}</code>. Browser checkout automatically verifies a live Jetson challenge against this profile before opening your wallet.</p>
<div class="actions"><a href="/hardware-profile.cell-1.json" download="hardware-profile.cell-1.json">Download hardware-profile.cell-1.json</a>
<a href="/.well-known/agent-card.json">Pinned Agent Card ↗</a></div>
<pre class="prompt">${esc(JSON.stringify(HARDWARE_PROFILE, null, 2))}</pre>
</details>
<button type="button" id="wallet-connect">Connect Concordium Wallet</button> <small id="wallet-account"></small>
<p id="wallet-account-picker" hidden><label for="wallet-account-select">Pay from</label> <select id="wallet-account-select"></select></p>
<div id="wallet-account-help" hidden>
<p id="wallet-account-reason" role="status"></p>
<p>To allow a buyer testnet account for this site, open Concordium Wallet for Web on testnet.</p>
<ul><li><strong>New wallet UI</strong> — Open the nine-dot menu → <strong>Accounts</strong>. On an account card, find <strong>Connected sites</strong>, click <strong>See list</strong>, then <strong>Edit</strong> beside ${esc(new URL(origin).hostname)}. Tick the buyer account.</li>
<li><strong>Classic UI</strong> — Open the menu → <strong>Wallet settings</strong> → <strong>Allowlist</strong>. Open ${esc(new URL(origin).hostname)} and tick the buyer account.</li></ul>
<p>The change saves immediately. Return here and click <strong>Check selected account</strong>. If the site was missing, tick the buyer in the wallet prompt and click <strong>Connect</strong>. If several accounts are connected, choose the buyer under <strong>Pay from</strong>.</p></div>
<p id="wallet-install" hidden>To connect, install <a href="https://docs.concordium.com/en/mainnet/docs/browser-wallet/setup-browser-wallet.html">Concordium Wallet for Web</a>.</p>
<div class="actions"><label>Scope <select id="rent-scope"><option value="3">Moves A + B (${esc(price)} test CCD)</option><option value="1">Move A only (${esc(price)} test CCD)</option></select></label>
<button type="button" id="browser-rent" disabled>Rent · ${esc(price)} test CCD</button></div>
<p id="checkout-message" role="status"></p>
<button type="button" id="retry-wallet" hidden>Retry wallet approval</button>
<button type="button" id="run-b" hidden>Run Move B (included)</button>
<button type="button" id="end-session" hidden>End session &amp; release robot</button></div></section>
<section id="agent-panel"><h2>Use with your agent</h2>
<div class="card"><div class="row"><strong>Inspect with your agent · 0 CCD</strong><button type="button" id="copy-inspect">Copy inspection prompt</button></div>
<small>Works anytime — even while the rig is offline or occupied.</small>
<pre class="prompt" id="inspect-prompt">${esc(inspectPrompt)}</pre></div>
<div class="card"><div class="row"><strong>Rent with an agent · ${esc(price)} test CCD</strong><span><button type="button" id="copy-rent">Copy rental prompt</button> <a href="/agent-guide.md">Buyer guide (/agent-guide.md) ↗</a></span></div>
<small>Have your funded testnet buyer wallet and saved <a href="/hardware-profile.cell-1.json" download="hardware-profile.cell-1.json">cell-1 hardware profile</a> ready. One lease covers both moves (<code>rent --scope 3</code>).</small>
<pre class="prompt" id="rent-prompt">${esc(rentPrompt)}</pre></div>
</section>
<section><h2>Recent sessions</h2><p><small>Reference filmed lease (2m 49s video): <a href="https://ccdexplorer.io/testnet/transaction/212606fc96e9fad0fe8bacac082d247765c727e336cf312405ffdb656a97fcec">Finalized payment ↗</a> · <a href="/v1/robots/cell-1/sessions/5fc8f2c122521244aff97959908f585b396ce61e7c83340a3203455952a8cf44">Signed session JSON ↗</a></small></p><ol id="recent"></ol></section></main>
<script src="/dashboard.js" defer></script><script type="module" src="/checkout.js"></script></html>`;
};
export function dashboard(priceMicroCcd, origin = 'https://trusted-equipment-agent.jabobu.workers.dev', badge = 'JyP9W8fzBUqMm3agL4cpQ', payTo, feePayer) {
  return new Response(html((Number(priceMicroCcd) / 1e6).toLocaleString('en-US', { maximumFractionDigits: 6 }), origin, badge, priceMicroCcd, payTo, feePayer), { headers: { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-cache',
    'content-security-policy': "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'unsafe-inline'; img-src 'self'; connect-src 'self' https://agent-registry-mcp.concordium.com; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
    'x-content-type-options': 'nosniff' } });
}
