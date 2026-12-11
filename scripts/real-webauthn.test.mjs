import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,createHash,randomBytes,sign} from 'node:crypto';
import * as verifier from '@simplewebauthn/server';
import {verifyRegistration,verifyAssertion} from '../server/passkey-verification.mjs';
import {createAttendanceService} from '../server/attendance-service.mjs';
import {signQrWindow} from '../server/qr-token.mjs';
const origin='https://rotaract.example.invalid',rpID='rotaract.example.invalid',user='11111111-1111-4111-8111-111111111111',member='22222222-2222-4222-8222-222222222222',session='33333333-3333-4333-8333-333333333333',binding='44444444-4444-4444-8444-444444444444',challengeId='55555555-5555-4555-8555-555555555555',activity='66666666-6666-4666-8666-666666666666';
const hash=b=>createHash('sha256').update(b).digest();
const b64=b=>Buffer.from(b).toString('base64url');
const config={origin,rpID};
function size(major,n){if(n<24)return Buffer.from([(major<<5)|n]);if(n<256)return Buffer.from([(major<<5)|24,n]);if(n<65536){const b=Buffer.alloc(3);b[0]=(major<<5)|25;b.writeUInt16BE(n,1);return b;}throw Error('fixture size');}
function cbor(v){if(Number.isInteger(v))return v>=0?size(0,v):size(1,-1-v);if(typeof v==='string'){const b=Buffer.from(v);return Buffer.concat([size(3,b.length),b]);}if(Buffer.isBuffer(v))return Buffer.concat([size(2,v.length),v]);if(v instanceof Map)return Buffer.concat([size(5,v.size),...[...v].flatMap(([k,x])=>[cbor(k),cbor(x)])]);throw Error('fixture type');}
const scope=(purpose,challenge)=>({id:challengeId,member_id:member,binding_id:binding,session_id:session,purpose,rp_id:rpID,expected_origin:origin,challenge_hash:hash(challenge).toString('hex'),consumed_at:null,expires_at:new Date(Date.now()+90000).toISOString()});
function clientData(type,challenge,site=origin){return Buffer.from(JSON.stringify({type,challenge,origin:site,crossOrigin:false}));}
function authData(flags,count){const b=Buffer.alloc(37);hash(rpID).copy(b);b[32]=flags;b.writeUInt32BE(count,33);return b;}
function fixture(){
 const {privateKey,publicKey}=generateKeyPairSync('ec',{namedCurve:'prime256v1'}),jwk=publicKey.export({format:'jwk'}),credential= randomBytes(32),id=b64(credential),challenge=b64(randomBytes(32));
 const cose=cbor(new Map([[1,2],[3,-7],[-1,1],[-2,Buffer.from(jwk.x,'base64url')],[-3,Buffer.from(jwk.y,'base64url')]])),len=Buffer.alloc(2);len.writeUInt16BE(credential.length);
 const data=Buffer.concat([authData(0x45,0),Buffer.alloc(16),len,credential,cose]);
 const attestation=cbor(new Map([['fmt','none'],['attStmt',new Map()],['authData',data]]));
 const response={id,rawId:id,type:'public-key',clientExtensionResults:{},response:{clientDataJSON:b64(clientData('webauthn.create',challenge)),attestationObject:b64(attestation),transports:['internal']}};
 return {id,privateKey,challenge,response,cose};
}
function assertion(f,challenge,{flags=5,count=1,site=origin,tamper=false}={}){
 const client=clientData('webauthn.get',challenge,site),data=authData(flags,count),signature=sign('sha256',Buffer.concat([data,hash(client)]),f.privateKey);if(tamper)signature[signature.length-1]^=1;
 return {id:f.id,rawId:f.id,type:'public-key',clientExtensionResults:{},response:{clientDataJSON:b64(client),authenticatorData:b64(data),signature:b64(signature),userHandle:b64(Buffer.from(member.replaceAll('-',''),'hex'))}};
}
test('real library verifies a P-256 registration and signed user-verified assertion; tampering fails',async()=>{
 const f=fixture(),registered=await verifyRegistration({verifier,response:f.response,scope:scope('register',f.challenge),configuration:config});
 assert.equal(registered.credentialId,f.id);assert.equal(registered.publicKey,'\\x'+f.cose.toString('hex'));assert.equal(registered.counter,0);
 const ch=b64(randomBytes(32)),s=scope('attendance_checkin',ch),credential={credential_id:f.id,member_id:member,binding_id:binding,rp_id:rpID,public_key:registered.publicKey,sign_count:0,revoked_at:null,backup_eligible:false};
 const verified=await verifyAssertion({verifier,response:assertion(f,ch),scope:s,credential,configuration:config});assert.equal(verified.counter,1);
 for(const response of [assertion(f,ch,{tamper:true}),assertion(f,ch,{flags:1}),assertion(f,ch,{site:'https://wrong.invalid'}),assertion(f,b64(randomBytes(32)))])await assert.rejects(verifyAssertion({verifier,response,scope:s,credential,configuration:config}));
 await assert.rejects(verifyAssertion({verifier,response:assertion(f,ch),scope:s,credential:{...credential,sign_count:1},configuration:config}));
});
test('QR API produces an actual PNG and never accepts an invalid signature or unauthorized manager',async()=>{
 const configuration={origin,serviceRoleKey:'fixture-only-key-not-real-0123456789abcdef'};
 let calls=[];const requireAccess=async(_,p)=>{if(p==='attendance.manage'&&denyManager)throw Object.assign(Error('denied'),{status:403});return {memberId:member,authUserId:user,sessionId:session,role:'admin'};};let denyManager=false;
 const handler=createAttendanceService({configuration,requireAccess,limit:async()=>{},rpc:async(name,args)=>{calls.push({name,args});if(name==='get_qr_window')return {session_id:session,activity_id:activity,version:'1',slot:'0',purpose:'attendance_checkin',expires_at:new Date(Date.now()+30000).toISOString()};throw Error('unexpected rpc');}});
 const d=await handler({operation:'qr-display',body:{activityId:activity,sessionId:session},authorization:'Bearer fixture'});assert.match(d.token,/^rq1\./);const png=Buffer.from(d.image.split(',')[1],'base64');assert.deepEqual([...png.subarray(0,8)],[137,80,78,71,13,10,26,10]);assert.equal(calls[0].args.p_user,user);
 await assert.rejects(handler({operation:'qr-scan-options',body:{token:d.token.slice(0,-1)+(d.token.endsWith('A')?'B':'A')},authorization:'Bearer fixture',cookie:'__Host-rotaract-browser='+b64(randomBytes(32))}));assert.equal(calls.length,1);
 denyManager=true;await assert.rejects(handler({operation:'qr-display',body:{activityId:activity,sessionId:session},authorization:'Bearer fixture'}));assert.equal(calls.length,1);
});
test('server does not commit a forged cryptographic assertion',async()=>{
 const f=fixture(),ch=b64(randomBytes(32)),s=scope('attendance_checkin',ch),credential={credential_id:f.id,member_id:member,binding_id:binding,rp_id:rpID,public_key:'\\x'+f.cose.toString('hex'),sign_count:0,revoked_at:null,backup_eligible:false};
 let writes=0;const handle=createAttendanceService({configuration:{origin,serviceRoleKey:'fixture-only-key-not-real-0123456789abcdef'},requireAccess:async()=>({memberId:member,authUserId:user,sessionId:session,role:'member'}),limit:async()=>{},rpc:async(name)=>{if(name==='get_verified_passkey_scope')return {scope:s,credential};if(name==='commit_verified_qr_attendance'){writes++;return {status:'present'};}throw Error('unexpected');}});
 const cookie='__Host-rotaract-browser='+b64(randomBytes(32)),body={challengeId,response:assertion(f,ch,{tamper:true}),latitude:19,longitude:72,accuracy:15};
 await assert.rejects(handle({operation:'qr-scan-finish',body,authorization:'Bearer fixture',cookie}));assert.equal(writes,0);
 const r=await handle({operation:'qr-scan-finish',body:{...body,response:assertion(f,ch)},authorization:'Bearer fixture',cookie});assert.equal(r.status,'present');assert.equal(writes,1);
});
