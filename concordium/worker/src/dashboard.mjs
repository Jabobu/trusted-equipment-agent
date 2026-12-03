export { toSignableSponsorTx } from './browser/session-terms.js';

const esc = value => String(value ?? '').replaceAll('&', '&amp;').replaceAll('"', '&quot;').replaceAll('<', '&lt;').replaceAll('>', '&gt;').replaceAll("'", '&#39;');
const html = (price, origin, badge, priceMicroCcd, payTo, feePayer) => {
  const inspectPrompt = `Inspect ${origin} on Concordium testnet. Verify badge #1655 and the pinned Agent Card through Concordium’s public registry. Read /v1/robots/cell-1/status, choose a completed session, and fetch /v1/robots/cell-1/sessions/{session_id}. Tell me how much the buyer paid, which moves completed, and whether the session has a terminal receipt. This is read-only. Spend 0 CCD.`;
  const rentPrompt = `Follow ${origin}/agent-guide.md on Concordium testnet. Verify badge #1655 (${badge}) and the pinned Agent Card before spending. Spend at most ${price} test CCD from my configured testnet wallet to rent Move A only (rent --scope 1), then close the session (close --session <id>), and return the finalized transaction URL and Jetson OP-TEE terminal receipt hash.`;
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
@media(max-width:680px){.grid{display:block}main{padding-top:4px}.pair{justify-content:flex-start}}
</style><main><header><strong>Equipment leasing / Testnet</strong><a href="https://agent-registry-mcp.concordium.com/v1/badge-check/${esc(badge)}">Verified by Concordium · #1655 ↗</a></header>
<h1>Robot cell 01</h1><p>${esc(price)} test CCD · network fee paid by sponsor</p><small>Estimated payment finality ~10 seconds</small>
<section class="pair"><span>Booking State <b class="pill" id="state">Connecting</b></span><span>Rig Health <b class="pill" id="health">Connecting</b></span></section>
<div class="grid"><article><h2>Active session</h2><div id="active"></div><ol id="moves"></ol></article>
<article><h2>Lab snapshot</h2><figure><div id="frame">Awaiting first snapshot</div><figcaption id="stamp"></figcaption></figure></article></div>
<section id="browser-checkout" data-badge="${esc(badge)}" data-price="${esc(priceMicroCcd)}" data-pay-to="${esc(payTo)}" data-fee-payer="${esc(feePayer)}">
<h2>Rent in browser (Concordium Wallet for Web)</h2><div class="card">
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
<small>Requires a funded Concordium testnet wallet with an explicit ${esc(price)} test CCD spend cap (Move A via <code>rent --scope 1</code>, then <code>close --session &lt;id&gt;</code>).</small>
<pre class="prompt" id="rent-prompt">${esc(rentPrompt)}</pre></div>
</section>
<section><h2>Recent sessions</h2><ol id="recent"></ol></section></main>
<script>
const el=id=>document.getElementById(id), tag=(name,text)=>{const n=document.createElement(name);n.textContent=text;return n};
let requestedStamp,displayedStamp,displayedKind,timer,running=false,pollDelay=12000;
function wireCopy(btnId,srcId){
 const btn=el(btnId),src=el(srcId);
 if(!btn||!src)return;
 const label=btn.textContent;
 btn.onclick=async()=>{
  try{await navigator.clipboard.writeText(src.textContent);btn.textContent='Copied ✓';setTimeout(()=>{btn.textContent=label},1800)}
  catch{btn.textContent='Select & copy manually';setTimeout(()=>{btn.textContent=label},2000)}
 };
}
wireCopy('copy-inspect','inspect-prompt');
wireCopy('copy-rent','rent-prompt');
function snapshot(stamp,kind){
 if(!stamp||requestedStamp===stamp)return;
 requestedStamp=stamp;
 const img=new Image();
 img.alt='Robot cell snapshot';
 img.onload=()=>{
  if(displayedStamp!=null&&stamp<=displayedStamp)return;
  el('frame').replaceChildren(img);
  displayedStamp=stamp;
  displayedKind=kind;
  el('stamp').textContent=(displayedKind==='preview'?'Live preview · ':'Checked frame · ')+new Date(displayedStamp).toLocaleString();
 };
 img.onerror=()=>{if(requestedStamp===stamp)requestedStamp=null};
 img.src='/v1/robots/cell-1/snapshot.jpg?t='+encodeURIComponent(stamp);
}
function details(s){
 const list=document.createElement('dl');
 for(const [key,value] of [['Job ID',s.job_id],['Scope',s.scope_mask===3?'Moves A + B':'Move A'],['Motion',s.motion_state],['Attestation',s.attestation_hash],['Opening receipt',s.receipt_hashes?.[0]],['Terminal receipt',s.terminal_receipt_hash]]){
  if(value)list.append(tag('dt',key),tag('dd',value));
 }
 if(s.transaction){const link=tag('a','View finalized transfer ↗');link.href='https://ccdexplorer.io/testnet/transaction/'+encodeURIComponent(s.transaction);const dd=tag('dd','');dd.append(link);list.append(tag('dt','Payment'),dd)}
 return list;
}
function availability(ready){
 const panel=el('browser-checkout');panel.rigAvailable=ready;panel.dispatchEvent?.(new Event('availability'));
}
async function poll(){
 clearTimeout(timer);
 if(document.visibilityState !== 'visible'||running)return;
 running=true;
 try{
  const res=await fetch('/v1/robots/cell-1/status',{cache:'no-store'});if(!res.ok)throw Error();
  const data=await res.json(),s=data.active_session;
  availability(data.booking_state==='AVAILABLE' && data.rig_online===true);
  el('state').textContent=data.booking_state;el('health').textContent=data.rig_label;
  el('active').replaceChildren(s?details(s):tag('p','No active session.'));
  el('moves').replaceChildren(...(s?.moves||[]).map(m=>{const li=tag('li','Move '+m.move+' · '+m.state+(m.verdict?' · SceneChecker '+m.verdict:''));if(m.receipt_hash)li.append(tag('code','ReceiptV2 '+m.receipt_hash));return li}));
  el('recent').replaceChildren(...(data.recent_sessions.length?data.recent_sessions.map(s=>{const li=tag('li','Completed');li.append(details(s));return li}):[tag('li','No completed sessions.')]));
  pollDelay=s?.motion_state==='executing'?1000:(s||data.booking_state!=='AVAILABLE'?3000:12000);
  snapshot(data.snapshot_at,data.snapshot_kind);
 }catch{availability(false);el('health').textContent='Status unavailable';el('state').textContent='Unknown';pollDelay=12000}
 finally{running=false;if(document.visibilityState==='visible')timer=setTimeout(poll,pollDelay)}
}
document.addEventListener('visibilitychange',poll);poll();
</script><script type="module" src="/checkout.js"></script></html>`;
};
export function dashboard(priceMicroCcd, origin = 'https://trusted-equipment-agent.jabobu.workers.dev', badge = 'JyP9W8fzBUqMm3agL4cpQ', payTo, feePayer) {
  return new Response(html((Number(priceMicroCcd) / 1e6).toLocaleString('en-US', { maximumFractionDigits: 6 }), origin, badge, priceMicroCcd, payTo, feePayer), { headers: { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-cache' } });
}
