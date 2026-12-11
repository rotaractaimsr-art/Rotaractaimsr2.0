import {randomBytes,createHash} from 'node:crypto';
const cookieName='__Host-rotaract-recovery';
const cookie=(value,seconds)=>cookieName+'='+value+'; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age='+seconds;
export async function recover({operation,b,c,req,limit,json,deny,call}){
 const headers={apikey:c.publishableKey,'content-type':'application/json'};
 if(operation==='recovery-start'){
  if(typeof b.email!=='string'||b.email.length>254||!/^\S+@[^@\s]+\.[^@\s]+$/.test(b.email))deny(400);
  const email=b.email.trim().toLowerCase();
  await limit('reset_account',email);
  const verifier=randomBytes(48).toString('base64url'),challenge=createHash('sha256').update(verifier).digest('base64url');
  const response=await fetch(c.url+'/auth/v1/recover?redirect_to='+encodeURIComponent(c.origin+'/reset.html'),{
   method:'POST',headers,redirect:'error',signal:AbortSignal.timeout(10000),
   body:JSON.stringify({email,code_challenge:challenge,code_challenge_method:'s256'})});
  if(response.status===429)deny(429);
  if(response.status>=500)deny(503);
  return json({data:{requested:true}},200,cookie(verifier,3600));
 }
 const verifier=(req.headers.get('cookie')||'').split(';').map(v=>v.trim()).find(v=>v.startsWith(cookieName+'='))?.slice(cookieName.length+1);
 if(!/^[\w-]{64}$/.test(verifier??'')||typeof b.code!=='string'||!/^[-\w]{16,160}$/.test(b.code)||typeof b.password!=='string'||b.password.length<12||Buffer.byteLength(b.password)>72)deny(400);
 const session=await (await call('/auth/v1/token?grant_type=pkce','POST',headers,{auth_code:b.code,code_verifier:verifier})).json();
 if(!session.access_token)deny(403);
 const bearer={...headers,authorization:'Bearer '+session.access_token};
 await call('/auth/v1/user','PUT',bearer,{password:b.password});
 await call('/auth/v1/logout?scope=global','POST',bearer);
 return json({data:{updated:true}},200,cookie('',0));
}
