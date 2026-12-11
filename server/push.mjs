import {createECDH,createHmac,createPrivateKey,sign} from 'node:crypto';
const hosts=new Set(['fcm.googleapis.com','updates.push.services.mozilla.com','push.services.mozilla.com','web.push.apple.com']);
export function pushEndpoint(value){
 if(typeof value!=='string'||value.length>2048)return false;
 try{const u=new URL(value);return u.protocol==='https:'&&hosts.has(u.hostname)&&!u.port&&!u.username&&!u.password&&!u.hash&&u.pathname.length>1;}catch{return false;}
}
export function pushKeys(seed){
 const priv=createHmac('sha256',seed).update('Rotaract Web Push VAPID key v1').digest();
 const ec=createECDH('prime256v1');ec.setPrivateKey(priv);
 const pub=ec.getPublicKey();
 return {publicKey:pub.toString('base64url'),key:createPrivateKey({format:'jwk',key:{kty:'EC',crv:'P-256',x:pub.subarray(1,33).toString('base64url'),y:pub.subarray(33).toString('base64url'),d:priv.toString('base64url')}})};
}
export async function notify(endpoint,keys,origin){
 if(!pushEndpoint(endpoint))return 410;
 const enc=obj=>Buffer.from(JSON.stringify(obj)).toString('base64url');
 const unsigned=enc({typ:'JWT',alg:'ES256'})+'.'+enc({aud:new URL(endpoint).origin,exp:Math.floor(Date.now()/1000)+3600,sub:origin});
 const jwt=unsigned+'.'+sign('sha256',Buffer.from(unsigned),{key:keys.key,dsaEncoding:'ieee-p1363'}).toString('base64url');
 const response=await fetch(endpoint,{method:'POST',headers:{TTL:'3600',Authorization:'vapid t='+jwt+', k='+keys.publicKey},redirect:'error',signal:AbortSignal.timeout(4000)});
 return response.status;
}
export async function drainPush(rpc,seed,origin){
 const jobs=await rpc('claim_club_push',{}),keys=pushKeys(seed);
 await Promise.all(jobs.map(async j=>{
  let status=503;try{status=await notify(j.endpoint,keys,origin);}catch{}
  await rpc('finish_club_push',{p_id:j.id,p_claim:j.claim,p_status:status});
 }));
}
