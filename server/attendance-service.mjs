// Server-only: real WebAuthn verification, signed rotating QR windows, no client-trusted identity.
import {createHash,createHmac} from 'node:crypto';
import * as verifier from '@simplewebauthn/server';
import QRCode from 'qrcode';
import {signQrWindow,verifyQrSignature} from './qr-token.mjs';
import {verifyRegistration,verifyAssertion} from './passkey-verification.mjs';
const fail=(status=400)=>{throw Object.assign(Error('Attendance request rejected'),{status});};
const uuid=v=>typeof v==='string'&&/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/.test(v);
const hash=v=>createHash('sha256').update(v,'utf8').digest('hex');
const isText=(v,max)=>typeof v==='string'&&v.trim().length>0&&v.length<=max&&!v.includes(String.fromCharCode(0));
const id=v=>{if(!uuid(v))fail();return v;};
const numeric=(v,min,max)=>{if(typeof v!=='number'||!Number.isFinite(v)||v<min||v>max)fail();return v;};
const integer=(v,min,max)=>{if(!Number.isInteger(v))fail();return numeric(v,min,max);};
const purpose=v=>{if(!['attendance_checkin','attendance_checkout'].includes(v))fail();return v;};
const keys=(b,allowed)=>{if(!b||typeof b!=='object'||Array.isArray(b)||Object.keys(b).some(k=>!allowed.includes(k)))fail();};
function browserHash(cookie){const name='__Host-rotaract-browser=';const matches=(cookie||'').split(';').map(x=>x.trim()).filter(x=>x.startsWith(name));if(matches.length!==1)fail(403);const value=matches[0].slice(name.length);if(!/^[A-Za-z0-9_-]{43}$/.test(value))fail(403);return hash(value);}
export const attendanceAuthOperations=new Set(['passkey-register-options','passkey-register-finish','qr-scan-options','qr-scan-finish','qr-start','qr-display','qr-settings','qr-settings-save']);
export function createAttendanceService({configuration,rpc,requireAccess,limit,webAuthn=verifier,qr=QRCode}){
 const origin=new URL(configuration.origin),rpID=origin.hostname;
 if(origin.protocol!=='https:'||origin.origin!==configuration.origin||typeof configuration.serviceRoleKey!=='string'||configuration.serviceRoleKey.length<32)throw Error('Invalid attendance configuration');
 // Domain separation from the rate-limit key. Signing secret never leaves the server.
 const qrKey=createHmac('sha256',configuration.serviceRoleKey).update('rotaract-club:qr-signing:v1:'+origin.origin).digest();
 const managerOps=new Set(['qr-start','qr-display']);
 const ownerOps=new Set(['qr-settings','qr-settings-save']);
 return async function handle({operation,body:b,authorization,cookie}){
  if(!attendanceAuthOperations.has(operation))fail(404);
  const actor=await requireAccess(authorization,managerOps.has(operation)?'attendance.manage':undefined);
  if(ownerOps.has(operation)&&actor.role!=='super_admin')fail(403);
  const args={p_user:actor.authUserId,p_session:actor.sessionId};
  if(!uuid(args.p_user)||!uuid(args.p_session)||!uuid(actor.memberId))fail(403);
  await limit('qr_scan',actor.authUserId);
  if(operation==='qr-settings'){keys(b,[]);return rpc('get_owner_qr_settings',args);}
  if(operation==='qr-settings-save'){keys(b,['rotation','minutes','radius','reason']);if(![10,15,20,30,45,60].includes(b.rotation)||!isText(b.reason,500))fail();return {version:await rpc('owner_update_qr_settings',{...args,p_rotation:b.rotation,p_minutes:integer(b.minutes,1,180),p_radius:integer(b.radius,10,5000),p_reason:b.reason.trim()})};}
  if(operation==='qr-start'){keys(b,['activityId','purpose','latitude','longitude']);return {sessionId:await rpc('open_qr_session',{...args,p_activity:id(b.activityId),p_purpose:purpose(b.purpose),p_lat:numeric(b.latitude,-90,90),p_lon:numeric(b.longitude,-180,180)})};}
  if(operation==='qr-display'){keys(b,['activityId','sessionId']);const w=await rpc('get_qr_window',{...args,p_activity:id(b.activityId),p_qr_session:id(b.sessionId)});if(!w||!Number.isFinite(Date.parse(w.expires_at))||Date.parse(w.expires_at)<=Date.now())fail();const token=signQrWindow(w,qrKey);const image=await qr.toDataURL(token,{errorCorrectionLevel:'M',margin:4,width:384});return {token,image,expiresAt:w.expires_at,purpose:w.purpose};}
  const p_binding_hash=browserHash(cookie),scopeArgs={...args,p_binding_hash};
  const read=async challenge=>rpc('get_verified_passkey_scope',{...scopeArgs,p_challenge:id(challenge)});
  const config={origin:origin.origin,rpID};
  if(operation==='passkey-register-options'){
   keys(b,[]);
   const options=await webAuthn.generateRegistrationOptions({rpName:'Rotaract Club',rpID,userName:actor.memberId,userDisplayName:'Rotaract member',userID:new Uint8Array(Buffer.from(actor.memberId.replaceAll('-',''),'hex')),attestationType:'none',timeout:120000,authenticatorSelection:{authenticatorAttachment:'platform',residentKey:'preferred',userVerification:'required'},supportedAlgorithmIDs:[-7,-257]});
   if(!/^[A-Za-z0-9_-]{43}$/.test(options.challenge))fail(503);
   const challengeId=await rpc('issue_passkey_challenge',{...scopeArgs,p_challenge_hash:hash(options.challenge),p_purpose:'register',p_rp:rpID,p_origin:origin.origin,p_qr_session:null,p_version:null,p_slot:null});
   return {challengeId:id(challengeId),options};
  }
  if(operation==='passkey-register-finish'){
   keys(b,['challengeId','response']);const stored=await read(b.challengeId);
   if(stored?.scope?.purpose!=='register')fail(403);
   let result;try{result=await verifyRegistration({verifier:webAuthn,response:b.response,scope:stored.scope,configuration:config});}catch{fail(403);}
   const registered=await rpc('complete_verified_passkey_registration',{...scopeArgs,p_challenge:b.challengeId,p_challenge_hash:stored.scope.challenge_hash,p_rp:rpID,p_origin:origin.origin,p_credential:result.credentialId,p_public_key:result.publicKey,p_counter:result.counter,p_backup_eligible:result.backupEligible,p_backup_state:result.backupState});
   if(registered!==result.credentialId)fail(503);return {enrolled:true,approvalRequired:true};
  }
  if(operation==='qr-scan-options'){
   keys(b,['token']);let claims;try{claims=verifyQrSignature(b.token,qrKey);}catch{fail(403);}
   const options=await webAuthn.generateAuthenticationOptions({rpID,userVerification:'required',timeout:45000});
   if(!/^[A-Za-z0-9_-]{43}$/.test(options.challenge))fail(503);
   const challengeId=id(await rpc('issue_passkey_challenge',{...scopeArgs,p_challenge_hash:hash(options.challenge),p_purpose:claims.purpose,p_rp:rpID,p_origin:origin.origin,p_qr_session:claims.session_id,p_version:claims.version,p_slot:claims.slot}));
   const stored=await read(challengeId);
   if(!stored?.credential||stored.scope?.purpose!==claims.purpose||stored.scope.qr_session_id!==claims.session_id)fail(403);
   const remaining=Date.parse(stored.scope.expires_at)-Date.now();if(remaining<3000)fail(400);
   options.allowCredentials=[{id:stored.credential.credential_id,type:'public-key'}];
   options.timeout=Math.min(45000,remaining);
   return {challengeId,options,purpose:claims.purpose,expiresAt:stored.scope.expires_at};
  }
  if(operation==='qr-scan-finish'){
   keys(b,['challengeId','response','latitude','longitude','accuracy']);
   const latitude=numeric(b.latitude,-90,90),longitude=numeric(b.longitude,-180,180),accuracy=numeric(b.accuracy,0.01,5000);
   const stored=await read(b.challengeId);let result;
   try{result=await verifyAssertion({verifier:webAuthn,response:b.response,scope:stored.scope,credential:stored.credential,configuration:config});}catch{await rpc('record_scoped_qr_verification_alert',{...scopeArgs,p_challenge:b.challengeId}).catch(()=>{});fail(403);}
   return rpc('commit_verified_qr_attendance',{...scopeArgs,p_challenge:b.challengeId,p_challenge_hash:stored.scope.challenge_hash,p_credential:result.credentialId,p_counter:result.counter,p_rp:rpID,p_origin:origin.origin,p_backup_eligible:result.backupEligible,p_backup_state:result.backupState,p_lat:latitude,p_lon:longitude,p_accuracy:accuracy});
  }
  fail(404);
 };
}
