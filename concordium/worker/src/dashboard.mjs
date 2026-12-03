const html = price => `<!doctype html>
<html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Cell 01 · Robot sessions</title>
<style>
*{box-sizing:border-box}body{margin:0;background:#111815;color:#eeefe8;font:16px/1.55 "DM Sans",system-ui,sans-serif}
main{max-width:1060px;margin:auto;padding:4vh clamp(18px,4vw,56px)}header,section,article{border-bottom:1px solid #49554c;padding:24px 0}
header,.pair{display:flex;align-items:center;justify-content:space-between;gap:18px;flex-wrap:wrap}
a{color:#b5f68c}h1{font:500 clamp(42px,7vw,82px)/1.1 Georgia,serif;letter-spacing:-.05em;margin:32px 0 8px}
h2{font-size:21px;margin:0 0 12px}p,figure{margin:8px 0}small,dt,figcaption{color:#b2bfb6}strong{font-weight:550}
.pill{display:inline-block;margin:0 8px;padding:4px 12px;background:#2d4034;color:#d3f7bc;border-radius:24px}
.grid{display:grid;grid-template-columns:3fr 2fr;gap:32px}article{min-width:0}dl{display:grid;grid-template-columns:auto 1fr;gap:8px 16px}dd{margin:0;overflow-wrap:anywhere}code,li{overflow-wrap:anywhere}
#frame{aspect-ratio:4/3;background:#202c25;border:1px solid #425348;display:grid;place-items:center;color:#a8b7ad}img{width:100%;height:100%;object-fit:contain}
ol{padding-left:1.4em}li{padding:6px 0}li code{display:block;color:#b7c4bc;font-size:12px}
@media(max-width:680px){.grid{display:block}main{padding-top:4px}.pair{justify-content:flex-start}}
</style><main><header><strong>Equipment leasing / Testnet</strong><a href="https://agent-registry-mcp.concordium.com/v1/badge-check/JyP9W8fzBUqMm3agL4cpQ">Verified by Concordium · #1655 ↗</a></header>
<h1>Robot cell 01</h1><p>${price} test CCD · network fee paid by sponsor</p><small>Estimated payment finality ~10 seconds</small>
<section class="pair"><span>Booking State <b class="pill" id="state">Connecting</b></span><span>Rig Health <b class="pill" id="health">Connecting</b></span></section>
<div class="grid"><article><h2>Active session</h2><div id="active"></div><ol id="moves"></ol></article>
<article><h2>Lab snapshot</h2><figure><div id="frame">Awaiting first snapshot</div><figcaption id="stamp"></figcaption></figure></article></div>
<section><h2>Recent sessions</h2><ol id="recent"></ol></section></main>
<script>
const el=id=>document.getElementById(id), tag=(name,text)=>{const n=document.createElement(name);n.textContent=text;return n};
let requestedStamp,displayedStamp,displayedKind,timer,running=false,executing=false;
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
async function poll(){
 clearTimeout(timer);
 if(document.visibilityState !== 'visible'||running)return;
 running=true;
 try{
  const res=await fetch('/v1/robots/cell-1/status',{cache:'no-store'});if(!res.ok)throw Error();
  const data=await res.json(),s=data.active_session;
  el('state').textContent=data.booking_state;el('health').textContent=data.rig_label;
  el('active').replaceChildren(s?details(s):tag('p','No active session.'));
  el('moves').replaceChildren(...(s?.moves||[]).map(m=>{const li=tag('li','Move '+m.move+' · '+m.state+(m.verdict?' · SceneChecker '+m.verdict:''));if(m.receipt_hash)li.append(tag('code','ReceiptV2 '+m.receipt_hash));return li}));
  el('recent').replaceChildren(...(data.recent_sessions.length?data.recent_sessions.map(s=>{const li=tag('li','Completed');li.append(details(s));return li}):[tag('li','No completed sessions.')]));
  executing=s?.motion_state==='executing';
  snapshot(data.snapshot_at,data.snapshot_kind);
 }catch{el('health').textContent='Status unavailable';el('state').textContent='Unknown'}
 finally{running=false;if(document.visibilityState==='visible')timer=setTimeout(poll,executing?1000:3000)}
}
document.addEventListener('visibilitychange',poll);poll();
</script></html>`;
export function dashboard(priceMicroCcd) {
  return new Response(html((Number(priceMicroCcd) / 1e6).toLocaleString('en-US', { maximumFractionDigits: 6 })), { headers: { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-cache' } });
}
