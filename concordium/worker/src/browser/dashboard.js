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
 if(s.session_id){const link=tag('a','View signed session JSON ↗');link.href='/v1/robots/cell-1/sessions/'+encodeURIComponent(s.session_id);const dd=tag('dd','');dd.append(link);list.append(tag('dt','Evidence'),dd)}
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
