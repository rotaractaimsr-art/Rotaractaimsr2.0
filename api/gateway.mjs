import {activityMedia} from '../server/activity-media.mjs';
import {sheetEdits} from '../server/sheet-edits.mjs';
import {pushEndpoint,pushKeys,drainPush} from '../server/push.mjs';
import {recover} from '../server/recovery.mjs';
import QRCode from 'qrcode';
import {attendanceAuthOperations,createAttendanceService} from '../server/attendance-service.mjs';
import {createSupabaseProvisioner,ProvisionError} from '../server/provision-account.mjs';
import {createHmac,createHash,randomBytes} from 'node:crypto';
import {createRememberedSession,clearRememberedCookie} from '../server/remembered-session.mjs';
import {createAuthContext} from '../server/auth-context.mjs';
import {createSessionBootstrap} from '../server/session-bootstrap.mjs';
import {createSessionApi,createSessionRevoker} from '../server/session-api.mjs';
import {createPasswordService} from '../server/password-service.mjs';
import {createApplicationApi,createReportRpc} from '../server/application-api.mjs';
const headers={'cache-control':'no-store','x-content-type-options':'nosniff'};
const json=(data,status=200,cookie)=>Response.json(data,{status,headers:{...headers,...(cookie?{'set-cookie':cookie,'cache-control':'private, no-store'}:{})}});
const deny=(status=400)=>{throw Object.assign(new Error('Request rejected'),{status});};
const uuid=v=>typeof v==='string'&&/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/i.test(v);
async function readBody(req,maxBytes=8192){if(req.headers.get('content-type')?.split(';')[0].trim()!=='application/json'||!req.body)deny(415);const reader=req.body.getReader(),chunks=[];let n=0;try{while(true){const {done,value}=await reader.read();if(done)break;n+=value.byteLength;if(n>maxBytes){await reader.cancel();deny(413);}chunks.push(Buffer.from(value));}}finally{reader.releaseLock();}let b;try{b=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(Buffer.concat(chunks)));}catch{deny();}if(!b||typeof b!=='object'||Array.isArray(b))deny();return b;}
function config(){const origin=process.env.APP_ORIGIN||(process.env.VERCEL_URL?'https://'+process.env.VERCEL_URL:'');const url=process.env.SUPABASE_URL,publishableKey=process.env.SUPABASE_PUBLISHABLE_KEY,serviceRoleKey=process.env.SUPABASE_SERVICE_ROLE_KEY,rateKey=process.env.AUTH_RATE_HMAC_KEY;if(!origin||!url||!publishableKey||!serviceRoleKey||!rateKey||rateKey.length<32)deny(503);const o=new URL(origin),u=new URL(url);if(o.protocol!=='https:'||o.origin!==origin||u.protocol!=='https:'||u.href!==u.origin+'/'||u.hostname!=='ziqetqenvtwafvxgydev.supabase.co')deny(503);return {origin,url:u.origin,publishableKey,serviceRoleKey,rateKey};}
export async function POST(req){try{
 const c=config();if(req.headers.get('origin')!==c.origin||new URL(req.url).origin!==c.origin)deny(403);
 const u=new URL(req.url);let route=u.searchParams.get('route'),operation=u.searchParams.get('operation');const original=u.pathname.match(/^\/api\/(club|session|auth)\/([a-z-]{1,40})$/);
 if(original){route=original[1];operation=original[2];}if(!['club','session','auth'].includes(route)||!operation||!/^[a-z-]{1,40}$/.test(operation))deny(404);
 const authorization=req.headers.get('authorization');const dbHeaders={apikey:c.serviceRoleKey,authorization:'Bearer '+c.serviceRoleKey,'content-type':'application/json'};
 const call=async(path,method,h,b)=>{const response=await fetch(c.url+path,{method,headers:h,redirect:'error',cache:'no-store',signal:AbortSignal.timeout(10000),...(b===undefined?{}:{body:JSON.stringify(b)})});if(!response.ok)deny(response.status===429?429:response.status===401||response.status===403?403:response.status===400||response.status===422?400:503);return response;};
 const rpc=async(name,b)=>(await call('/rest/v1/rpc/'+name,'POST',dbHeaders,b)).json();
 const limit=async(bucket,key)=>{const result=await rpc('consume_auth_rate_limit',{p_bucket:bucket,p_key_hash:createHmac('sha256',c.rateKey).update(bucket+'\0'+key).digest('hex')});if(result?.allowed!==true)deny(result?.allowed===false?429:503);};
 const auth=createAuthContext(c),boot=createSessionBootstrap(c),password=createPasswordService(c);
 const remake=()=>new Request(c.origin+'/api/'+route+'/'+operation,{method:'POST',headers:req.headers,body:req.body,duplex:'half'});
 if(route==='club'){
  const result=await createApplicationApi({origin:c.origin,requireAccess:auth,rpc:createReportRpc(c)})(remake());
  if(result.ok && ['announcement-status','task-create','poll-status','certificate-issue','certificate-bulk-issue','activity-publish','my-notifications'].includes(operation)){
   try{await drainPush(rpc,c.rateKey,c.origin);}catch{ /* Inbox records remain available for a later delivery attempt. */ }
  }
  return result;
 }
 if(route==='session'){if(operation==='bootstrap'){await limit('session_bootstrap','global');}return createSessionApi({origin:c.origin,bootstrap:boot,requireAccess:auth,revoke:createSessionRevoker(c)})(remake());}
 if(operation==='activity-media-upload')await auth(authorization,'media.upload');
 const b=await readBody(req,operation==='activity-media-upload'?4100000:operation.startsWith('sheet-')?120000:['passkey-register-finish','qr-scan-finish'].includes(operation)?32768:8192);
 const only=keys=>{if(Object.keys(b).some(k=>!keys.includes(k)))deny();};
 if(operation==='recovery-start'||operation==='recovery-finish')return await recover({operation,b,c,req,limit,json,deny,call});
 if(['activity-media-list','activity-media-upload','activity-media-visibility','activity-media-archive','activity-media-read','media-limits'].includes(operation))return await activityMedia({operation,b,actor:await auth(authorization),rpc,limit,deny,json});
 if(['sheet-read','sheet-preview','sheet-apply'].includes(operation))return json({data:await sheetEdits({operation,b,actor:await auth(authorization),rpc,deny})});
 if(['push-key','push-enable','push-remove'].includes(operation)){
  const actor=await auth(authorization);
  if(operation==='push-key')return json({data:{publicKey:pushKeys(c.rateKey).publicKey}});
  if(!pushEndpoint(b.endpoint))deny(400);
  await limit('session_bootstrap',actor.authUserId);
  return json({data:await rpc('set_club_push',{p_user:actor.authUserId,p_session:actor.sessionId,p_endpoint:b.endpoint,p_enable:operation==='push-enable'})});
 }
 if(operation==='resume'){
  only([]);const store=createRememberedSession(c);const saved=store.open(req.headers.get('cookie'));
  if(!saved)return json({error:'sign_in_required'},401,clearRememberedCookie());
  try{
   await limit('session_bootstrap',saved.user);
   // Check the existing application session before attempting a provider refresh.
   // A revoked/expired session must never be recreated by this endpoint.
   const rows=await (await call('/rest/v1/app_sessions?'+new URLSearchParams({select:'expires_at,last_seen_at,revoked_at',session_id:'eq.'+saved.session,limit:'2'}),'GET',dbHeaders)).json();
   const row=Array.isArray(rows)&&rows.length===1?rows[0]:null,now=Date.now();
   if(!row||row.revoked_at||!Number.isFinite(Date.parse(row.expires_at))||Date.parse(row.expires_at)<=now||!Number.isFinite(Date.parse(row.last_seen_at))||Date.parse(row.last_seen_at)>now||Date.parse(row.last_seen_at)<=now-1800000)deny(403);
   if(await rpc('provider_session_active',{p_user:saved.user,p_session:saved.session})!==true)deny(403);
   const refreshed=await (await call('/auth/v1/token?grant_type=refresh_token','POST',{apikey:c.publishableKey,'content-type':'application/json'},{refresh_token:saved.refresh})).json();
   if(typeof refreshed.access_token!=='string'||typeof refreshed.refresh_token!=='string')deny(403);
   const actor=await auth('Bearer '+refreshed.access_token);
   if((actor.accountRole??actor.role)!=='super_admin'||actor.authUserId!==saved.user||actor.sessionId!==saved.session)deny(403);
   if(await rpc('touch_app_session',{p_user:saved.user,p_session:saved.session})!==true)deny(403);
   const cookie=store.seal({...saved,refresh:refreshed.refresh_token,expires:Math.min(saved.expires,Date.parse(row.expires_at))});
   return json({data:{accessToken:refreshed.access_token,role:'super_admin',remembered:true}},200,cookie);
  }catch(e){return json({error:e?.status===429?'rate_limited':'sign_in_required'},e?.status===429?429:401,clearRememberedCookie());}
 }

 if(operation==='login'){
  only(['identifier','password']);if(typeof b.identifier!=='string'||b.identifier.length>254||typeof b.password!=='string'||!b.password||Buffer.byteLength(b.password)>72)deny();
  const identifier=b.identifier.trim().toLowerCase();if(!identifier)deny();
  await limit('login_global','global');await limit('login_account',identifier);
  let email=identifier;
  if(!email.includes('@')){if(!/^[a-z0-9][a-z0-9._-]{2,63}$/.test(identifier))deny(403);const members=await (await call('/rest/v1/members?'+new URLSearchParams({select:'login_email',username:'eq.'+identifier,status:'eq.active',limit:'2'}),'GET',dbHeaders)).json();if(!Array.isArray(members)||members.length!==1||!members[0].login_email)deny(403);email=members[0].login_email;await limit('login_account',email);}
  const token=await (await call('/auth/v1/token?grant_type=password','POST',{apikey:c.publishableKey,'content-type':'application/json'},{email,password:b.password})).json();
  if(typeof token.access_token!=='string'||!uuid(token.user?.id))deny(503);
  const member=await (await call('/rest/v1/members?'+new URLSearchParams({select:'id,role,status,password_change_required',auth_user_id:'eq.'+token.user.id,limit:'2'}),'GET',dbHeaders)).json();
  if(!Array.isArray(member)||member.length!==1||member[0].status!=='active')deny(403);
  return json({data:{accessToken:token.access_token,role:member[0].role,passwordChangeRequired:member[0].password_change_required}},200,clearRememberedCookie());
 }
 if(!authorization||!/^Bearer [A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/i.test(authorization)||authorization.length>16007)deny(401);
 if(operation==='switch-workspace'){
  only(['role']);
  if(!['member','admin','super_admin'].includes(b.role))deny(400);
  const actor=await auth(authorization);
  if((actor.accountRole??actor.role)!=='super_admin')deny(403);
  const selected=await rpc('switch_workspace_role',{p_user:actor.authUserId,p_session:actor.sessionId,p_role:b.role});
  return json({data:{role:selected}});
 }
 if(operation==='owner-provision'||operation==='owner-confirmation'){
  const actor=await auth(authorization);if(actor.role!=='super_admin')deny(403);
  if(operation==='owner-provision'){
   only(['fullName','email']);if(typeof b.fullName!=='string'||!b.fullName.trim()||b.fullName.length>150||/[\x00-\x1f\x7f]/.test(b.fullName)||typeof b.email!=='string'||b.email.length>254||!/^\S+@[^@\s]+\.[^@\s]+$/.test(b.email.trim()))deny(400);
   await limit('owner_provision',actor.authUserId);await limit('owner_provision_hour',actor.authUserId);
   try{const result=await createSupabaseProvisioner(c)({authorization,fullName:b.fullName.trim(),email:b.email.trim()});return json({data:result});}
   catch(e){if(e instanceof ProvisionError)return json({error:'provisioning_incomplete',requestId:e.requestId},409);throw e;}
  }
  only(['memberId']);if(!uuid(b.memberId))deny(400);await limit('owner_confirmation',actor.authUserId);await limit('reset_account',b.memberId);
  const email=await rpc('owner_confirmation_target',{p_user:actor.authUserId,p_session:actor.sessionId,p_member:b.memberId});
  if(typeof email!=='string'||!email.includes('@'))deny(503);
  await call('/auth/v1/resend?redirect_to='+encodeURIComponent(c.origin+'/'),'POST',{apikey:c.publishableKey,'content-type':'application/json'},{type:'signup',email});
  return json({data:{requested:true}});
 }
 if(operation==='certificate-qr'){
  only(['certificateId']);if(!uuid(b.certificateId))deny(400);
  const actor=await auth(authorization);await limit('qr_scan',actor.authUserId);
  const certificate=await rpc('get_certificate_detail',{p_user:actor.authUserId,p_session:actor.sessionId,p_certificate:b.certificateId});
  if(certificate?.id!==b.certificateId||certificate.revoked_at)deny(403);
  const image=await QRCode.toDataURL('ROTARACT-CERT:'+certificate.id,{width:200,margin:2,errorCorrectionLevel:'M'});
  return json({data:{image}});
 }
 if(attendanceAuthOperations.has(operation)){
  const handle=createAttendanceService({configuration:c,rpc,requireAccess:auth,limit});
  return json({data:await handle({operation,body:b,authorization,cookie:req.headers.get('cookie')})});
 }
 if(operation==='device-status'||operation==='device-request'){
  only(operation==='device-status'?[]:['reason']);
  if(operation==='device-request'&&(typeof b.reason!=='string'||!b.reason.trim()||b.reason.length>500||b.reason.includes(String.fromCharCode(0))))deny(400);
  const actor=await auth(authorization);
  await limit('session_bootstrap',actor.authUserId);
  const name='__Host-rotaract-browser',parts=(req.headers.get('cookie')||'').split(';').map(x=>x.trim()).filter(x=>x.startsWith(name+'='));
  if(parts.length>1)deny(403);
  let browser=parts[0]?.slice(name.length+1);
  if(browser!==undefined&&!/^[A-Za-z0-9_-]{43}$/.test(browser))deny(400);
  if(!browser&&operation==='device-request')deny(400);
  const fresh=!browser;if(fresh)browser=randomBytes(32).toString('base64url');
  const args={p_user:actor.authUserId,p_session:actor.sessionId,p_hash:createHash('sha256').update(browser,'utf8').digest('hex')};
  const nameRpc=operation==='device-status'?'get_my_device_status':'submit_my_device_request';
  const result=await rpc(nameRpc,{...args,...(operation==='device-request'?{p_reason:b.reason.trim()}: {})});
  return json({data:{...result,passkeyEnrollmentAvailable:true}},200,fresh?name+'='+browser+'; Path=/; Max-Age=31536000; Secure; HttpOnly; SameSite=Strict':undefined);
 }
 if(operation==='password-change'){only(['currentPassword','newPassword']);await limit('password_change','global');return json({data:await password.changeInitialPassword({authorization,currentPassword:b.currentPassword,newPassword:b.newPassword})});}
 if(operation==='logout'){only([]);try{return json({data:await password.logout({authorization})},200,clearRememberedCookie());}catch{return json({error:'logout_not_confirmed'},503,clearRememberedCookie());}}
 if(!['mfa-list','mfa-enroll','mfa-verify','mfa-restart'].includes(operation))deny(404);
 const ph={apikey:c.publishableKey,authorization,'content-type':'application/json'};const user=await (await call('/auth/v1/user','GET',ph)).json();if(!uuid(user?.id)||!user.email_confirmed_at)deny(403);
 const members=await (await call('/rest/v1/members?'+new URLSearchParams({select:'role,status,password_change_required',auth_user_id:'eq.'+user.id,limit:'2'}),'GET',dbHeaders)).json();
 if(!Array.isArray(members)||members.length!==1||members[0].role!=='super_admin'||members[0].status!=='active'||members[0].password_change_required)deny(403);
 await limit('session_bootstrap',user.id);
 const factors=Array.isArray(user.factors)?user.factors.filter(f=>f.factor_type==='totp'&&uuid(f.id)):[];
 if(operation==='mfa-list'){only([]);return json({data:factors.map(f=>({id:f.id,status:f.status}))});}
 if(operation==='mfa-restart'){
  only(['factorId']);if(!uuid(b.factorId)||!Array.isArray(user.factors)||user.factors.some(f=>f.status==='verified')||!factors.some(f=>f.id===b.factorId&&f.status==='unverified'))deny(403);
  // User-authenticated provider endpoint; never use privileged admin deletion.
  // Provider additionally enforces AAL2 to remove a verified factor.
  await call('/auth/v1/factors/'+b.factorId,'DELETE',ph);
  return json({data:{restarted:true}});
 }
 if(operation==='mfa-enroll'){only([]);if(factors.length)deny(403);const f=await (await call('/auth/v1/factors','POST',ph,{factor_type:'totp',friendly_name:'Rotaract Club'})).json();if(!uuid(f.id)||typeof f.totp?.secret!=='string')deny(503);return json({data:{id:f.id,secret:f.totp.secret}});}
 only(['factorId','code','remember']);if(b.remember!==undefined&&typeof b.remember!=='boolean')deny(400);if(!uuid(b.factorId)||typeof b.code!=='string'||!/^\d{6}$/.test(b.code)||!factors.some(f=>f.id===b.factorId))deny(400);
 const challenge=await (await call('/auth/v1/factors/'+b.factorId+'/challenge','POST',ph,{})).json();if(!uuid(challenge.id))deny(503);
 const verified=await (await call('/auth/v1/factors/'+b.factorId+'/verify','POST',ph,{challenge_id:challenge.id,code:b.code})).json();if(typeof verified.access_token!=='string')deny(503);
 if(b.remember===true&&typeof verified.refresh_token==='string'){
  const bearer='Bearer '+verified.access_token;
  // Bootstrap only with the verified MFA response; never issue a remembered
  // cookie from password-only credentials.
  await boot({authorization:bearer,remember:false,label:'Trusted browser'});
  const actor=await auth(bearer);
  if(actor.role!=='super_admin'||actor.authUserId!==user.id)deny(403);
  const rows=await (await call('/rest/v1/app_sessions?'+new URLSearchParams({select:'expires_at',session_id:'eq.'+actor.sessionId,member_id:'eq.'+actor.memberId,limit:'2'}),'GET',dbHeaders)).json();
  if(!Array.isArray(rows)||rows.length!==1)deny(503);
  const expires=Math.min(Date.parse(rows[0].expires_at),Date.now()+43200000);
  const cookie=createRememberedSession(c).seal({user:actor.authUserId,session:actor.sessionId,refresh:verified.refresh_token,expires});
  return json({data:{accessToken:verified.access_token,remembered:true}},200,cookie);
 }
 return json({data:{accessToken:verified.access_token,remembered:false}},200,clearRememberedCookie());
}catch(e){const status=[400,401,403,404,413,415,429,503].includes(e?.status)?e.status:503;return json({error:status===429?'rate_limited':status===503?'service_unavailable':'request_rejected'},status);}}
