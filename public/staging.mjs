import {mediaSettings} from './media-settings.mjs';
import {sheetEditor} from './sheet-edits.mjs';
import {pushSettings} from './push-settings.mjs';
import {renderSecurityV2} from './security-centre-v2.mjs';
import * as qrAttendance from './qr-attendance.mjs?v=qrattendance1';
import * as departmentActivity from './department-activities.mjs';
import * as live from './live-workspace.mjs?v=analytics1';
let workspace=null;
import {createClubClient} from './club-client.mjs';
const $=id=>document.getElementById(id),app=$('page-content'),nav=$('nv');let token='',role='',remember=false,rememberedOwner=false,epoch=0,resumePromise=null;
const node=(tag,txt,cls)=>{const e=document.createElement(tag);if(txt!=null)e.textContent=String(txt);if(cls)e.className=cls;return e;};
const button=(label,fn)=>{const b=node('button',label);b.addEventListener('click',fn);return b;};
const clear=()=>{$('workspace-picker').hidden=true;app.replaceChildren();nav.replaceChildren();};
const section=(title)=>{const c=node('section',null,'c');c.append(node('h2',title));app.append(c);return c;};
function errorText(e){return e?.status===400?'Check your input and try again.':e?.status===429?'Too many requests. Try again later.':e?.status===403||e?.status===401?'Authentication or permission check failed.':'Service unavailable. Please try again.';}
const progress=$('page-progress');
let inFlight=0, showTimer;
async function withProgress(action){
 if(inFlight++===0)showTimer=setTimeout(()=>{progress.hidden=false;},150);
 try{return await action();}
 finally{
  if(--inFlight===0){clearTimeout(showTimer);progress.hidden=true;}
 }
}
const request=(path,input)=>withProgress(()=>sendRequest(path,input));
async function sendRequest(path,input={}){const r=await fetch(path,{method:'POST',headers:{'content-type':'application/json',...(token?{authorization:'Bearer '+token}:{})},body:JSON.stringify(input),credentials:'same-origin',redirect:'error',cache:'no-store'});if(!r.ok)throw Object.assign(Error('Request failed'),{status:r.status});const j=await r.json();if(!Object.hasOwn(j,'data'))throw Error('Invalid response');return j.data;}
async function resumeOwner(){if(!resumePromise){resumePromise=request('/api/auth/resume').then(result=>{if(result.role!=='super_admin'||typeof result.accessToken!=='string')throw Error('Invalid session');token=result.accessToken;rememberedOwner=true;return token;}).finally(()=>{resumePromise=null;});}return resumePromise;}
function expiresSoon(){try{const p=token.split('.')[1].replaceAll('-','+').replaceAll('_','/');return JSON.parse(atob(p)).exp*1000<Date.now()+60000;}catch{return true;}}
async function currentToken(){if(rememberedOwner&&expiresSoon())return resumeOwner();return token;}
const clubRequest=createClubClient({origin:location.origin,getAccessToken:currentToken});
const client=(...args)=>withProgress(()=>clubRequest(...args));
$('th').onclick=()=>{document.documentElement.dataset.theme=document.documentElement.dataset.theme==='dark'?'light':'dark';};
$('show').onclick=()=>{const p=$('password');p.type=p.type==='password'?'text':'password';$('show').textContent=p.type==='password'?'Show password':'Hide password';};
$('logout').onclick=async()=>{const b=$('logout');b.disabled=true;try{await currentToken();const result=await request('/api/auth/logout');token='';role='';rememberedOwner=false;if(result.appSessionRevoked!==true||result.providerLogoutConfirmed!==true){clear();b.hidden=true;section('Signed out').append(node('p','Application access ended. Provider logout was not confirmed.'),button('Return to sign in',()=>location.reload()));return;}location.reload();}catch{token='';role='';rememberedOwner=false;clear();b.hidden=true;section('Logout not confirmed').append(node('p','Close this browser on a shared device. Server logout could not be confirmed. Sign in again to review active sessions.'),button('Return to sign in',()=>location.reload()));}};
async function bootstrap(){if(!rememberedOwner)await request('/api/session/bootstrap',{remember,label:'Browser'});await openWorkspace(location.hash.slice(1));}
let switching=false;
async function openWorkspace(preferredRoute){
 const profile=await client('workspace');
 if(!profile||!['member','admin','super_admin'].includes(profile.role)||typeof profile.full_name!=='string'||!Array.isArray(profile.permissions))throw Error('Workspace unavailable');
 workspace=profile;
 role=profile.role;
 const picker=$('workspace-picker');
 picker.hidden=profile.can_switch_role!==true && profile.role!=='super_admin';
 for(const choice of picker.querySelectorAll('[data-workspace]')){
  choice.setAttribute('aria-pressed',String(choice.dataset.workspace===role));
 }
 document.body.classList.remove('signin-shell');
 document.body.classList.add('live-workspace');
 $('logout').hidden=false;
 const identity=$('workspace-role');
 if(identity)identity.textContent={super_admin:'Super Admin',admin:'Admin',member:'Member'}[role];
 menu();
 const home=live.allowedRoute(profile,'club-report')?'club-report':'my-report';
 await render(live.allowedRoute(profile,preferredRoute)?preferredRoute:home);
 if(workspace===profile)warmWorkspace(profile);
}
const workspacePicker=$('workspace-picker');
workspacePicker.addEventListener('click',event=>{
 const choice=event.target.closest('button[data-workspace]');
 if(choice)switchWorkspace(choice.dataset.workspace);
});
async function switchWorkspace(selected){
 if(switching||!workspace||(!workspace.can_switch_role&&workspace.role!=='super_admin')||selected===role)return;
 switching=true;
 workspacePicker.disabled=true;
 ++epoch;
 workspace=null;
 nav.replaceChildren();
 app.replaceChildren(node('p','Switching workspace…'));
 try{
  await currentToken();
  await request('/api/auth/switch-workspace',{role:selected});
  await openWorkspace();
 }catch{
  ++epoch;
  workspace=null;
  nav.replaceChildren();
  workspacePicker.hidden=true;
  app.replaceChildren(node('p','Could not confirm your active workspace.'),button('Reload workspace',()=>openWorkspace().catch(()=>location.reload())));
 }finally{switching=false;workspacePicker.disabled=false;}
}
async function mfa(){
 clear();const c=section('Super Admin verification');const status=node('p','Use an authenticator app.');c.append(status);
 const factors=await request('/api/auth/mfa-list');const verified=factors.find(f=>f.status==='verified');let factor=verified||factors.find(f=>f.status==='unverified');
 if(!factor){const start=button('Set up authenticator',async()=>{start.disabled=true;try{const f=await request('/api/auth/mfa-enroll');factor={id:f.id};const secret=node('p',f.secret);secret.className='c';c.append(node('p','Enter this setup key in your authenticator app. Keep it private.'),secret);verification(c,factor,status);}catch(e){status.textContent=errorText(e);start.disabled=false;}});c.append(start);return;}
 verification(c,factor,status);
 if(!verified&&factor.status==='unverified'){
  c.append(node('p','Setup was started but not completed. If you already saved the authenticator key, enter its code above. Otherwise restart setup.'));
  const restart=button('Restart authenticator setup',async()=>{restart.disabled=true;try{await request('/api/auth/mfa-restart',{factorId:factor.id});await mfa();}catch(e){status.textContent=errorText(e);restart.disabled=false;}});c.append(restart);
 }
}
function verification(c,factor,status){const f=node('form'),l=node('label','Six-digit code'),input=node('input');input.inputMode='numeric';input.autocomplete='one-time-code';input.maxLength=6;input.required=true;l.append(input);const b=node('button','Verify','p');b.type='submit';f.append(l,b);c.append(f);f.onsubmit=async e=>{e.preventDefault();b.disabled=true;try{const result=await request('/api/auth/mfa-verify',{factorId:factor.id,code:input.value,remember});token=result.accessToken;rememberedOwner=result.remembered===true;await bootstrap();}catch(err){status.textContent=errorText(err);b.disabled=false;}};}
function changePassword(){clear();const c=section('Replace temporary password'),status=node('p','Choose a new password with at least 12 characters.');c.append(status);const f=node('form'),old=node('input'),next=node('input');old.type=next.type='password';old.autocomplete='current-password';next.autocomplete='new-password';old.required=next.required=true;next.minLength=12;const l1=node('label','Current password'),l2=node('label','New password');l1.append(old);l2.append(next);const b=node('button','Replace password','p');b.type='submit';f.append(l1,l2,b);c.append(f);f.onsubmit=async e=>{e.preventDefault();b.disabled=true;try{await request('/api/auth/password-change',{currentPassword:old.value,newPassword:next.value});token='';c.replaceChildren(node('h2','Password changed'),node('p','Sign in again with your new password.'),button('Sign in',()=>location.reload()));}catch(err){status.textContent=errorText(err);b.disabled=false;}};}
$('login').onsubmit=async e=>{e.preventDefault();const submit=e.target.querySelector('button[type=submit]');submit.disabled=true;$('status').textContent='Signing in…';try{remember=$('remember').checked;const result=await request('/api/auth/login',{identifier:$('identifier').value,password:$('password').value});$('password').value='';token=result.accessToken;role=result.role;rememberedOwner=false;if(result.passwordChangeRequired){changePassword();return;}if(role==='super_admin')await mfa();else await bootstrap();}catch(err){token='';const s=$('status');if(s){s.textContent=errorText(err);submit.disabled=false;}else{clear();const c=section('Sign in incomplete');c.append(node('p',errorText(err)),button('Return to sign in',()=>location.reload()));}}};
const labels={'my-report':'Dashboard','my-history':'Attendance history','my-tasks':'My tasks','my-polls':'Polls','my-certificates':'Certificates','my-notifications':'Notifications','my-announcements':'Announcements','club-report':'Club reports'};
// Warm public UI modules only. No member records, session tokens or API responses are cached.
const routeModules=Object.freeze({
 'calendar':'activity-calendar.mjs',
 'certificate-templates':'certificate-workspace.mjs','certificate-admin':'certificate-workspace.mjs','my-certificates':'certificate-workspace.mjs',
 'tasks-admin':'management-workspace.mjs','polls-admin':'management-workspace.mjs','announcements-admin':'management-workspace.mjs','audit':'management-workspace.mjs',
 'advanced-analytics':'phase4-workspace.mjs','club-goals':'phase4-workspace.mjs','documents':'phase4-workspace.mjs','recycle':'phase4-workspace.mjs',
 'member-onboarding':'member-onboarding.mjs'
});
const warmedModules=new Set();
function warmModule(key,profile=workspace){
 const file=routeModules[key];
 if(!file||!profile||profile!==workspace||!live.allowedRoute(profile,key)||warmedModules.has(file))return;
 if(navigator.connection?.saveData||['slow-2g','2g'].includes(navigator.connection?.effectiveType))return;
 const link=document.createElement('link');link.rel='modulepreload';link.href=new URL('./'+file,import.meta.url).href;
 if(!link.relList?.supports?.('modulepreload'))return;
 warmedModules.add(file);
 link.addEventListener('error',()=>{warmedModules.delete(file);link.remove();},{once:true});
 document.head.append(link);
}
function warmWorkspace(profile){
 const task=()=>{if(workspace===profile)for(const key of Object.keys(routeModules))warmModule(key,profile);};
 if(typeof requestIdleCallback==='function')requestIdleCallback(task);
 else setTimeout(task,600);
}
for(const eventName of ['pointerover','focusin']){
 nav.addEventListener(eventName,event=>{const key=event.target.closest?.('a[data-route]')?.dataset.route;if(key)warmModule(key);});
}
async function loadRouteModule(key,loader,current){
 live.heading(app,workspace,live.routeLabel(workspace,key),'Your club workspace.');
 const status=node('p','Opening screen…','empty-chart');status.setAttribute('role','status');app.append(status);
 try{const module=await loader();if(!current())return null;app.replaceChildren();return module;}
 catch{if(current()){status.textContent='This screen could not be loaded.';app.append(button('Reload app',()=>location.reload()));}return null;}
}
function menu(){if(workspace)live.navigation(nav,workspace,render);}
function localDate(value){if(!value)return '—';const t=new Date(value);return Number.isFinite(t.getTime())?t.toLocaleString('en-IN',{timeZone:'Asia/Kolkata',dateStyle:'medium',timeStyle:'short'}):'—';}
async function renderMyDevice(){
 const run=++epoch;app.replaceChildren();live.heading(app,workspace,'My device','Register this browser for future QR attendance.');const c=section('My device'),status=node('p','Checking this browser…');c.append(status);
 try{
  await currentToken();const d=await request('/api/auth/device-status');if(run!==epoch)return;
  const states={active:'Approved browser',pending:'Pending Super Admin approval',pending_elsewhere:'A request is already pending from another browser',unregistered:'This browser is not registered',unavailable:'This browser is unavailable for registration'};
  if(!Object.hasOwn(states,d.status))throw Error('Invalid device status');status.textContent=states[d.status];
  const info=node('p',d.passkey_enrolled?'A passkey is enrolled for this registration.':'A verified passkey is required before approval.');c.append(info);
  if(d.requested_at)c.append(node('p','Requested: '+localDate(d.requested_at)));
  if(d.approved_at)c.append(node('p','Approved: '+localDate(d.approved_at)));
  if(d.passkeyEnrollmentAvailable!==true)c.append(node('p','Passkey enrollment is not yet available. Browser registration alone does not enable QR attendance.','security-empty'));
  if(d.status==='pending'&&!d.passkey_enrolled&&d.passkeyEnrollmentAvailable===true)qrAttendance.enrollment(c,async(operation,data)=>{await currentToken();return request('/api/auth/'+operation,data);},()=>renderMyDevice(),()=>run===epoch&&c.isConnected);
  if(d.status==='unregistered'){
   const f=node('form'),l=node('label',d.replacement?'Reason for replacement':'Reason for registration'),input=node('textarea');input.required=true;input.maxLength=500;input.rows=3;l.append(input);
   const b=node('button',d.replacement?'Request device change':'Request registration','p');b.type='submit';f.append(l,b);c.append(f);
   f.onsubmit=async e=>{e.preventDefault();if(run!==epoch||!input.value.trim())return;b.disabled=true;try{await currentToken();await request('/api/auth/device-request',{reason:input.value.trim()});if(run===epoch)await renderMyDevice();}catch(e){if(run===epoch){status.textContent=errorText(e);b.disabled=false;}}};
  }
  c.append(node('p','This registration identifies a browser, not a physical phone. Clearing browser data or using another browser may require a replacement request.'),button('Refresh status',()=>renderMyDevice()));
 }catch(e){if(run===epoch)status.textContent=errorText(e);}
}
function renderSecurity(){const run=++epoch;app.replaceChildren();if(role!=='super_admin'){section('Owner access required');return;}renderSecurityV2(app,workspace,client,()=>run===epoch,()=>location.reload());}
function valueText(v){if(v==null)return '—';if(typeof v==='object')return JSON.stringify(v);return String(v);}
function render(key,offset=0,focusId=null){return renderPage(key,offset,focusId);}
async function renderPage(key,offset,focusId){if(!workspace||!live.allowedRoute(workspace,key))return;for(const a of nav.querySelectorAll('a')){const current=a.dataset.route===key;a.classList.toggle('on',current);if(current)a.setAttribute('aria-current','page');else a.removeAttribute('aria-current');}history.replaceState(null,'','#'+key);if(key==='security-centre')return renderSecurity();if(key==='my-device')return renderMyDevice();const run=++epoch;app.replaceChildren();const current=()=>run===epoch;
 if(key==='operations-home')return live.operationsHome(app,workspace,render);
 if(key==='club-report'||key==='my-report')return live.dashboard(app,workspace,key,client,render,current);
 if(['owner-panel','all-tools','settings'].includes(key)){
  live.tools(app,workspace,render,key==='owner-panel'?'owner':key==='settings'?'settings':'all');
  if(key==='settings' && workspace.role==='super_admin')sheetEditor(app,async(path,data)=>{await currentToken();return request(path,data);});
  if(key==='settings'&&workspace.role==='super_admin')mediaSettings(app,request,currentToken);
  return;
 }
 if(key==='owner-directory'||key==='admin-management')return live.directory(app,workspace,key,client,render,current,offset);
 if(key==='sample-data'){if(workspace.role!=='super_admin')return;const fresh=await client('workspace').catch(()=>null);if(!current())return;if(fresh?.role!=='super_admin'){section('Access denied');return;}const sample=await import('./sample-workspace.mjs');if(current())sample.renderSample(app,render);return;}
 if(key==='member-onboarding'){if(workspace.role!=='super_admin')return;const module=await loadRouteModule(key,()=>import('./member-onboarding.mjs'),current);if(module&&current())module.onboarding(app,workspace,async(path,data)=>{await currentToken();return request(path,data);},render,current);return;}
 if(key==='departments')return departmentActivity.departments(app,workspace,client,render,current,offset);
 if(key==='activities')return departmentActivity.activities(app,workspace,client,render,current,offset,focusId,{
  request:async(op,data)=>{await currentToken();return request('/api/auth/'+op,data);},
  read:async assetId=>{const r=await fetch('/api/auth/activity-media-read',{method:'POST',headers:{authorization:'Bearer '+await currentToken(),'content-type':'application/json'},body:JSON.stringify({assetId}),cache:'no-store'});if(!r.ok)throw Error();return r.blob();}
 });
 if(['qr-scan','live-qr','qr-settings'].includes(key)){const attendanceRequest=async(operation,data)=>{await currentToken();return request('/api/auth/'+operation,data);};if(key==='qr-scan')return qrAttendance.scan(app,workspace,attendanceRequest,render,current);if(key==='live-qr')return qrAttendance.qrManager(app,workspace,attendanceRequest,client,render,current,offset);if(key==='qr-settings')return qrAttendance.qrSettings(app,workspace,attendanceRequest,current);}
 if(key==='calendar'){const m=await loadRouteModule(key,()=>import('./activity-calendar.mjs'),current);if(m&&current())m.calendar(app,workspace,client,render,current);return;}
 if(['certificate-templates','certificate-admin','my-certificates'].includes(key)){const m=await loadRouteModule(key,()=>import('./certificate-workspace.mjs'),current);if(!m||!current())return;const certRequest=async(operation,data)=>{await currentToken();return request('/api/auth/'+operation,data);};if(key==='certificate-templates')return m.templateManager(app,workspace,client,current);if(key==='certificate-admin')return m.certificateAdmin(app,workspace,client,certRequest,render,current,offset);return m.myCertificates(app,workspace,client,certRequest,render,current,offset);}
 if(['tasks-admin','polls-admin','announcements-admin','audit'].includes(key)){const m=await loadRouteModule(key,()=>import('./management-workspace.mjs'),current);if(m&&current())return m.management(app,workspace,client,render,current,key.replace(/-admin$/,''),offset);return;}
 if(['advanced-analytics','club-goals','documents','recycle'].includes(key)){const m=await loadRouteModule(key,()=>import('./phase4-workspace.mjs'),current);if(!m||!current())return;if(key==='advanced-analytics')return m.analytics(app,workspace,client,render,current);if(key==='club-goals')return m.goals(app,workspace,client,render,current,offset);if(key==='documents')return m.documents(app,workspace,client,render,current,offset);return m.recycle(app,workspace,client,render,current,offset);}
 if(live.isPending(key))return live.placeholder(app,workspace,key,render);
 if(key==='idcard'){live.heading(app,workspace,'Digital membership card','Your real club identity.');const card=node('section',null,'c id8 v11-membership');card.append(node('small','ROTARACT CLUB OF ADITYA INSTITUTE'),node('h3',workspace.full_name),node('p',workspace.designation||'Member'),node('small',workspace.username),node('p','Membership identity · digital verification pending'));app.append(card);return;}
 live.heading(app,workspace,live.routeLabel(workspace,key),'Your club records.');if(key==='my-notifications')pushSettings(app,async(path,body)=>{await currentToken();return request(path,body);});const c=section(live.routeLabel(workspace,key)),status=node('p','Loading…');c.append(status);try{const result=await client(key);if(run!==epoch)return;status.remove();const rows=Array.isArray(result)?result:Array.isArray(result?.items)?result.items:null;if(rows){if(rows.length===0){c.append(node('p','No records available.','empty-chart'));return;}for(const row of rows){const item=node('article',null,'c');item.append(node('h3',row.title||row.question||row.activity_title||row.kind||'Record'));const dl=node('dl');for(const [k,v] of Object.entries(row)){if(['id','options','source_id','activity_id'].includes(k))continue;dl.append(node('dt',k.replaceAll('_',' ')),node('dd',valueText(v)));}item.append(dl);if(key==='my-polls'&&row.status==='open'&&!row.voted&&Array.isArray(row.options))for(const option of row.options)item.append(button(option.label,async()=>{try{await client('poll-vote',{pollId:row.id,optionId:option.id});await render(key);}catch(e){item.append(node('p',errorText(e)));}}));if(key==='my-notifications'&&!row.read_at)item.append(button('Mark read',async()=>{await client('notification-read',{notificationId:row.id});await render(key);}));if(key==='my-tasks'&&['open','in_progress'].includes(row.status))item.append(button('Complete',async()=>{await client('task-status',{taskId:row.id,status:'completed'});await render(key);}));c.append(item);}return;}
 if(!result||typeof result!=='object')throw Error('Invalid report');const grid=node('div',null,'g');for(const [k,v] of Object.entries(result)){if(k==='timezone'||(typeof v==='object'&&v!==null))continue;const box=node('div',null,'c');box.append(node('small',k.replaceAll('_',' ')),node('b',valueText(v)));grid.append(box);}c.append(grid);
 }catch(e){if(run===epoch)status.textContent=errorText(e);}}
const recoveryCode=new URL(location.href).searchParams.get('code');
if(recoveryCode){location.replace('/reset.html?code='+encodeURIComponent(recoveryCode));}
else await withProgress(async()=>{try{const h=await fetch('/api/health',{cache:'no-store',redirect:'error'});const info=await h.json();$('status').textContent=info.configured?'Sign in using your assigned account.':'Private server configuration is required before sign-in. This environment cannot access your live account.';if(info.configured){try{await resumeOwner();await bootstrap();}catch{token='';role='';rememberedOwner=false;if($('login'))$('login').hidden=false;}}}catch{$('status').textContent='The connection could not be verified.';}});
