// Browser WebAuthn + camera UI. All attendance decisions are server-side.
import {heading} from './live-workspace.mjs';
const el=(t,s,c)=>{const n=document.createElement(t);if(s!=null)n.textContent=String(s);if(c)n.className=c;return n;};
const btn=(label,fn,primary=false)=>{const b=el('button',label,primary?'p':undefined);b.type='button';b.onclick=fn;return b;};
const panel=(root,title)=>{const c=el('section',null,'c');c.append(el('h3',title));root.append(c);return c;};
const date=v=>new Date(v).toLocaleString('en-IN',{timeZone:'Asia/Kolkata',dateStyle:'medium',timeStyle:'short'});
const validToken=v=>typeof v==='string'&&v.length<=512&&/^rq1\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]{43}$/.test(v);
const bytes=v=>Uint8Array.from(atob(v.replaceAll('-','+').replaceAll('_','/')+'='.repeat((4-v.length%4)%4)),c=>c.charCodeAt(0));
const b64=v=>{if(v==null)return null;const a=new Uint8Array(v);return btoa(String.fromCharCode(...a)).replaceAll('+','-').replaceAll('/','_').replace(/=+$/,'');};
function optionsFromJSON(o,registration){
 const p={...o,challenge:bytes(o.challenge)};
 if(registration){p.user={...o.user,id:bytes(o.user.id)};p.excludeCredentials=(o.excludeCredentials||[]).map(x=>({...x,id:bytes(x.id)}));}
 else p.allowCredentials=(o.allowCredentials||[]).map(x=>({...x,id:bytes(x.id)}));
 return p;
}
function credentialJSON(c,registration){
 if(!c||c.type!=='public-key')throw Error('Passkey unavailable');
 if(typeof c.toJSON==='function')return c.toJSON();
 const r=c.response,common={id:c.id,rawId:b64(c.rawId),type:c.type,clientExtensionResults:c.getClientExtensionResults()};
 if(c.authenticatorAttachment)common.authenticatorAttachment=c.authenticatorAttachment;
 const response={clientDataJSON:b64(r.clientDataJSON)};
 if(registration){response.attestationObject=b64(r.attestationObject);if(typeof r.getTransports==='function')response.transports=r.getTransports();}
 else Object.assign(response,{authenticatorData:b64(r.authenticatorData),signature:b64(r.signature),userHandle:b64(r.userHandle)});
 return {...common,response};
}
function authSupport(){return isSecureContext&&typeof PublicKeyCredential!=='undefined'&&!!navigator.credentials;}
function getPosition(){return new Promise((resolve,reject)=>{if(!navigator.geolocation)return reject(Error('Location not supported'));navigator.geolocation.getCurrentPosition(({coords,timestamp})=>{if(!Number.isFinite(timestamp)||Date.now()-timestamp>30000||!Number.isFinite(coords.latitude)||!Number.isFinite(coords.longitude)||!Number.isFinite(coords.accuracy)||coords.accuracy<=0)return reject(Error('Location unavailable'));resolve({latitude:coords.latitude,longitude:coords.longitude,accuracy:coords.accuracy,measuredAt:timestamp});},reject,{enableHighAccuracy:true,maximumAge:0,timeout:12000});});}
const notice=(root,value)=>{const p=el('p',value);p.setAttribute('role','status');root.append(p);return p;};
export function enrollment(root,request,refresh,current){
 const c=el('div',null,'security-item');c.append(el('h4','Enrol this browser’s passkey'),el('p','Your device will request fingerprint, face or screen-lock verification. The private key stays with your device or passkey provider.'));root.append(c);
 if(!authSupport()){c.append(el('p','This browser does not support passkeys. Use a supported browser or request manual attendance fallback.'));return;}
 const status=notice(c,'');let prepared=null;
 const finish=btn('Verify and enrol passkey',async()=>{if(!prepared||!current())return;const p=prepared;prepared=null;finish.disabled=true;start.disabled=true;status.textContent='Waiting for device verification…';try{const credential=await navigator.credentials.create({publicKey:optionsFromJSON(p.options,true)});if(!current())return;const result=await request('passkey-register-finish',{challengeId:p.challengeId,response:credentialJSON(credential,true)});if(result.enrolled!==true)throw Error('Registration not confirmed');if(current())refresh();}catch{if(current())status.textContent='Passkey enrolment was not confirmed. Prepare a new request and try again.';}finally{start.disabled=false;}},true);
 finish.disabled=true;const start=btn('Prepare passkey enrolment',async()=>{start.disabled=true;finish.disabled=true;prepared=null;try{prepared=await request('passkey-register-options',{});if(!current())return;finish.disabled=false;status.textContent='Ready. Tap Verify and enrol passkey.';}catch{if(current())status.textContent='Could not prepare enrolment. Check your pending registration.';}finally{start.disabled=false;}});
 c.append(start,finish,status);
}
export function scan(root,profile,request,go,current){
 heading(root,profile,'QR attendance','Scan the activity QR and verify on your device.');
 const box=panel(root,'Mark attendance');box.classList.add('qr-flow');
 const step=el('small','STEP 1 OF 2','qr-step');box.append(step,el('p','Scan the QR shown by your attendance admin, then confirm with your passkey.'));
 const status=notice(box,'Ready to scan.');status.classList.add('qr-status');status.setAttribute('aria-live','polite');
 let location=null,prepared=null,stream=null,scanId=0,busy=false;
 const video=el('video');video.playsInline=true;video.autoplay=true;video.muted=true;video.hidden=true;video.className='qr-video';box.append(video);
 const actions=el('div',null,'qr-actions');box.append(actions);
 const manual=el('details',null,'qr-more');manual.append(el('summary','Enter QR code manually'));
 const label=el('label','Current QR code','field8'),token=el('input');token.placeholder='Paste code from attendance admin';token.maxLength=512;token.autocomplete='off';token.spellcheck=false;label.append(token);manual.append(label);
 const stop=()=>{scanId++;if(stream){stream.getTracks().forEach(t=>t.stop());stream=null;}video.srcObject=null;video.hidden=true;stopButton.hidden=true;};
 const setBusy=value=>{busy=value;start.disabled=value;paste.disabled=value;token.disabled=value;verify.disabled=value||!prepared;updateRetry();};
 const reset=()=>{prepared=null;verify.hidden=true;verify.disabled=true;step.textContent='STEP 1 OF 2';start.hidden=false;manual.hidden=false;updateRetry();};
 const verify=btn('Verify & record attendance',async()=>{
  if(busy||!prepared||!location||!current())return;
  const p=prepared,loc=location;prepared=null;setBusy(true);
  try{
   if(Date.parse(p.expiresAt)<=Date.now()||Date.now()-loc.measuredAt>30000){status.textContent='Location or QR expired. Scan again.';return;}
   status.textContent='Complete device verification…';
   const credential=await navigator.credentials.get({publicKey:optionsFromJSON(p.options,false)});
   if(!current())return;
   const result=await request('qr-scan-finish',{challengeId:p.challengeId,response:credentialJSON(credential,false),latitude:loc.latitude,longitude:loc.longitude,accuracy:loc.accuracy});
   if(!current())return;
   token.value='';status.textContent='Recorded by server: '+(p.purpose==='attendance_checkout'?'Check-out':'Check-in')+' · '+result.status+' · '+date(result.timestamp)+(p.purpose==='attendance_checkout'?' · '+result.provisional_minutes+' provisional minutes':'');
  }catch{if(current())status.textContent='Attendance was not confirmed. Check your history before retrying, or request manual fallback.';}
  finally{if(current()){reset();setBusy(false);}}
 },true);verify.hidden=true;verify.disabled=true;
 const prepare=async()=>{
  stop();reset();if(!current())return;
  if(!authSupport()){status.textContent='Passkeys are unavailable in this browser.';return;}
  if(!location||Date.now()-location.measuredAt>25000){status.textContent='Location expired. Scan again.';return;}
  if(!validToken(token.value.trim())){status.textContent='Scan or paste a valid Rotaract QR code.';return;}
  setBusy(true);status.textContent='Checking attendance eligibility…';
  try{
   const p=await request('qr-scan-options',{token:token.value.trim()});if(!current())return;
   prepared=p;step.textContent='STEP 2 OF 2';verify.hidden=false;start.hidden=true;manual.open=false;manual.hidden=true;
   status.textContent=(p.purpose==='attendance_checkout'?'Check-out':'Check-in')+' ready. Verify immediately before '+date(p.expiresAt)+'.';
   // Keep the confirmation action explicit; never trigger device verification automatically.
  }catch{if(current())status.textContent='QR expired or your browser/participant eligibility could not be verified. Scan the latest code.';}
  finally{if(current())setBusy(false);}
 };
 const locate=async()=>{status.textContent='Checking your location…';location=null;location=await getPosition();return current();};
 const start=btn('Scan QR code',async()=>{
  if(busy||!current())return;stop();reset();
  if(!authSupport()){status.textContent='Passkeys are unavailable in this browser. Use attendance requests for fallback.';return;}
  if(!('BarcodeDetector'in window)||!navigator.mediaDevices?.getUserMedia){manual.open=true;status.textContent='Camera scanning is unavailable here. Enter the current code or request fallback.';return;}
  setBusy(true);let cameraStage=false;
  try{
   if(!await locate())return;
   cameraStage=true;const id=++scanId;const formats=await BarcodeDetector.getSupportedFormats();if(!formats.includes('qr_code'))throw Error();
   const detector=new BarcodeDetector({formats:['qr_code']});
   const incoming=await navigator.mediaDevices.getUserMedia({video:{facingMode:{ideal:'environment'}},audio:false});
   if(!current()||id!==scanId){incoming.getTracks().forEach(t=>t.stop());return;}
   stream=incoming;video.srcObject=stream;video.hidden=false;stopButton.hidden=false;start.hidden=true;await video.play();if(!current()||id!==scanId)return;
   status.textContent='Point the camera at the current QR code.';
   const tick=async()=>{
    if(!current()||!video.isConnected||id!==scanId){if(id===scanId)stop();return;}
    if(!location||Date.now()-location.measuredAt>25000){stop();reset();status.textContent='Location expired. Scan again to refresh it.';return;}
    let found;try{found=(await detector.detect(video)).find(x=>validToken(x.rawValue));}catch{}
    if(!current()||id!==scanId)return;
    if(found){token.value=found.rawValue;await prepare();return;}setTimeout(tick,200);
   };
   setBusy(false);void tick();
  }catch{stop();if(current()){reset();if(cameraStage)manual.open=true;status.textContent=cameraStage?'Camera unavailable. Enter the current code instead.':'Location permission or accuracy unavailable. Use attendance requests if needed.';}}
  finally{if(current()&&!prepared&&!stream)setBusy(false);}
 },true);
 const stopButton=btn('Cancel scan',()=>{stop();reset();setBusy(false);status.textContent='Ready to scan.';});stopButton.hidden=true;
 const paste=btn('Check code',async()=>{
  if(busy||!current())return;stop();reset();
  if(!validToken(token.value.trim())){status.textContent='Enter a valid current Rotaract QR code.';return;}
  if(!authSupport()){status.textContent='Passkeys are unavailable in this browser.';return;}
  setBusy(true);try{if(await locate())await prepare();}catch{if(current())status.textContent='Location permission or accuracy unavailable. Use attendance requests if needed.';}finally{if(current())setBusy(false);}
 },true);
 token.oninput=()=>{stop();reset();};manual.append(paste);
 const retry=btn('Scan a different code',()=>{stop();reset();status.textContent='Ready to scan.';});
 // Keep only one primary action in view. A prepared code can be discarded before verification.
 const retryWrap=el('div',null,'qr-retry');retryWrap.append(retry);retryWrap.hidden=true;
 const updateRetry=()=>{retryWrap.hidden=verify.hidden;retry.disabled=busy;};
 actions.append(start,stopButton,verify,retryWrap);box.append(manual);
 const links=el('details',null,'qr-more');links.append(el('summary','Help & attendance options'));
 const linkActions=el('div',null,'qr-secondary');linkActions.append(btn('My device',()=>{stop();go('my-device');}),btn('Attendance history',()=>{stop();go('my-history');}),btn('Attendance requests',()=>{stop();go('activities');}));links.append(linkActions,el('p','Device verification and location reduce proxy attendance but cannot guarantee physical identity.'));box.append(links);
 const observer=new MutationObserver(()=>{if(!current()||!box.isConnected){stop();observer.disconnect();}});observer.observe(root,{childList:true,subtree:true});
}
export async function qrManager(root,profile,request,client,go,current,offset=0){
 heading(root,profile,'Live QR attendance','Select an activity and start a secure attendance session.');
 const box=panel(root,'Select activity');box.classList.add('qr-flow');const status=notice(box,'Loading activities…');status.classList.add('qr-status');
 try{
  const data=await client('activities',{limit:50,offset});if(!current())return;
  const rows=(data.items||[]).filter(a=>a.status==='published'&&!a.attendance_finalised_at&&Date.parse(a.starts_at)<=Date.now());
  const picker=el('div',null,'qr-picker'),out=el('div',null,'qr-session');out.hidden=true;box.append(picker,out);
  if(!rows.length)status.textContent='No started, published activities awaiting finalisation on this page.';
  else{
   status.textContent='Choose the activity for which you want to mark attendance.';
   const label=el('label','Activity','field8'),select=el('select');const placeholder=el('option','Select an activity');placeholder.value='';select.append(placeholder);
   for(const a of rows){const option=el('option',a.title+' · '+date(a.starts_at));option.value=a.id;select.append(option);}label.append(select);picker.append(label);
   const open=btn('Manage attendance',()=>{const a=rows.find(x=>x.id===select.value);if(!a||!current())return;picker.hidden=true;status.hidden=true;out.hidden=false;const controls=el('div',null,'qr-session');const back=btn('‹ Change activity',()=>{out.replaceChildren();out.hidden=true;picker.hidden=false;status.hidden=false;select.focus();});out.replaceChildren(back,controls);void manage(controls,a,request,client,current);},true);
   open.disabled=true;select.onchange=()=>{open.disabled=!select.value;};picker.append(open);
  }
  if(offset>0||(data.items||[]).length===50){const nav=el('div',null,'qr-secondary');const prev=btn('Previous page',()=>go('live-qr',Math.max(0,offset-50))),next=btn('Next page',()=>go('live-qr',offset+50));prev.disabled=offset===0;next.disabled=(data.items||[]).length<50;nav.append(prev,next);picker.append(nav);}
 }catch{if(current())status.textContent='Could not load authorized activities.';}
}
async function manage(root,a,request,client,current){
 root.replaceChildren(el('h3',a.title));const status=notice(root,'Loading attendance controls…');status.classList.add('qr-status');const local=()=>current()&&status.isConnected;
 const draw=async()=>{try{const reg=await client('attendance-register',{activityId:a.id,limit:50,offset:0});if(!local())return;status.textContent='';if(!reg.can_mark)throw Error();const c=el('div',null,'qr-session');root.append(c);const old=reg.sessions||[];
 if(old.length){for(const s of old){const card=el('section',null,'c qr-live-card');card.append(el('h4',s.purpose==='attendance_checkout'?'Check-out session':'Check-in session'),el('p','Closes '+date(s.closes_at)));c.append(card);
  const display=el('div',null,'qr-display');card.append(display);const img=el('img');img.alt='Current rotating attendance QR';img.hidden=true;img.width=384;img.height=384;const countdown=notice(display,'');const code=el('code','');code.className='qr-token';display.append(img);const codeDetails=el('details',null,'qr-more');codeDetails.append(el('summary','Manual QR code'),code);display.append(codeDetails);let stopped=false;
  const copy=btn('Copy current code',async()=>{if(!code.textContent||img.hidden)return;try{await navigator.clipboard.writeText(code.textContent);}catch{countdown.textContent='Copy unavailable; select the displayed code.';}});copy.disabled=true;codeDetails.append(copy);
  let expiry=0;const stop=()=>{stopped=true;img.hidden=true;img.removeAttribute('src');code.textContent='';copy.disabled=true;};
  const tick=async()=>{if(stopped||!local()||!display.isConnected){stop();return;}img.hidden=true;code.textContent='';copy.disabled=true;try{const result=await request('qr-display',{activityId:a.id,sessionId:s.id});if(stopped||!local()||!display.isConnected){stop();return;}expiry=Date.parse(result.expiresAt);if(!validToken(result.token)||!/^data:image\/png;base64,[A-Za-z0-9+/=]+$/.test(result.image)||expiry<=Date.now())throw Error();img.src=result.image;img.hidden=false;code.textContent=result.token;copy.disabled=false;const count=()=>{if(stopped||!local()||!display.isConnected){stop();return;}const remaining=expiry-Date.now();if(remaining<=0){img.hidden=true;code.textContent='';copy.disabled=true;countdown.textContent='Refreshing…';setTimeout(tick,250);return;}countdown.textContent='Rotates in '+Math.ceil(remaining/1000)+' seconds';setTimeout(count,250);};count();}catch{stop();countdown.textContent='QR unavailable or expired. Close the session or refresh controls.';}};
  if(Date.parse(s.closes_at)>Date.now())tick();else countdown.textContent='Session expired. Close it before starting another session or finalising attendance.';
  const close=btn('End attendance session',async()=>{const reason=prompt('Reason for closing this attendance session');if(!reason?.trim()||!local())return;close.disabled=true;try{await client('attendance-session-close',{activityId:a.id,sessionId:s.id,reason:reason.trim()});if(local()){stop();manage(root,a,request,client,current);}}catch{if(local())countdown.textContent='Session closure was not confirmed.';}finally{if(local())close.disabled=false;}});close.classList.add('qr-end');card.append(close);}
 }else{const mode=el('select');for(const [v,label] of [['attendance_checkin','Check-in'],['attendance_checkout','Check-out']]){const o=el('option',label);o.value=v;mode.append(o);}const begin=btn('Start attendance session',async()=>{begin.disabled=true;try{const loc=await getPosition();if(!local())return;if(!confirm('Use this device’s current location as the session centre? Accuracy '+Math.round(loc.accuracy)+' metres.'))return;await request('qr-start',{activityId:a.id,purpose:mode.value,latitude:loc.latitude,longitude:loc.longitude});if(local())manage(root,a,request,client,current);}catch{if(local())status.textContent='Session not opened. Check activity timing, location and permissions.';}finally{begin.disabled=false;}},true);const label=el('label','Attendance type','field8');label.append(mode);c.append(el('p','Choose check-in or check-out. Your current location sets the attendance area.'),label,begin);}
 }catch{if(local())status.textContent='Could not load QR controls.';}};
 await draw();
}
export async function qrSettings(root,profile,request,current){
 heading(root,profile,'Attendance settings','Configure QR rotation, session duration and geofence radius.');
 const box=panel(root,'Current attendance policy'),status=notice(box,'Loading…');try{const s=await request('qr-settings',{});if(!current())return;status.textContent='Configuration version '+s.version;const form=el('form',null,'form8'),rotation=el('select');for(const v of [10,15,20,30,45,60]){const o=el('option',v+' seconds');o.value=String(v);rotation.append(o);}rotation.value=String(s.rotation);
 function field(label,input){const l=el('label',label,'field8');l.append(input);form.append(l);return input;}
 field('QR rotation',rotation);const mins=field('Session minutes',el('input'));mins.type='number';mins.min='1';mins.max='180';mins.required=true;mins.value=String(s.minutes);const radius=field('Location radius (metres)',el('input'));radius.type='number';radius.min='10';radius.max='5000';radius.required=true;radius.value=String(s.radius);const reason=field('Reason',el('textarea'));reason.required=true;reason.maxLength=500;const save=el('button','Save settings','p');save.type='submit';form.append(el('p','Rotation changes invalidate existing QR windows. Duration and radius apply when new sessions are opened.'),save);box.append(form);form.onsubmit=async e=>{e.preventDefault();if(!current()||!reason.value.trim())return;if(!confirm('Apply these attendance settings?'))return;save.disabled=true;try{const r=await request('qr-settings-save',{rotation:Number(rotation.value),minutes:Number(mins.value),radius:Number(radius.value),reason:reason.value.trim()});if(current()){status.textContent='Saved configuration version '+r.version;reason.value='';}}catch{if(current())status.textContent='Settings could not be saved.';}finally{save.disabled=false;}};
 }catch{if(current())status.textContent='Settings unavailable.';}
}
