import {randomUUID} from 'node:crypto';
const uuid=v=>typeof v==='string'&&/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/i.test(v);
const deny=(status=403)=>{throw Object.assign(new Error('Account operation rejected'),{status});};
export function createPasswordService({url,publishableKey,serviceRoleKey,fetcher=fetch}){
 const u=new URL(url);if(u.protocol!=='https:'||u.href!==u.origin+'/'||![publishableKey,serviceRoleKey].every(v=>typeof v==='string'&&v.length>0&&!/[\r\n]/.test(v)))throw Error('Invalid server configuration');
 const admin={apikey:serviceRoleKey,authorization:'Bearer '+serviceRoleKey,'content-type':'application/json'};
 async function call(path,method,headers,body){const r=await fetcher(u.origin+path,{method,headers,redirect:'error',cache:'no-store',signal:AbortSignal.timeout(10000),...(body===undefined?{}:{body:JSON.stringify(body)})});if(!r.ok)deny(r.status===401||r.status===403?403:503);return r;}
 async function rpc(name,args){return (await call('/rest/v1/rpc/'+name,'POST',admin,args)).json();}
 async function identity(authorization){
  const m=typeof authorization==='string'&&authorization.match(/^Bearer ([A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)$/i);if(!m||m[1].length>16000)deny(401);
  const headers={apikey:publishableKey,authorization:'Bearer '+m[1],'content-type':'application/json'};
  const user=await (await call('/auth/v1/user','GET',headers)).json();let c;try{c=JSON.parse(Buffer.from(m[1].split('.')[1],'base64url').toString('utf8'));}catch{deny(401);}
  if(!c||c.iss!==u.origin+'/auth/v1'||c.role!=='authenticated'||c.aud!=='authenticated'||!uuid(c.sub)||!uuid(c.session_id)||!Number.isFinite(c.exp)||c.exp*1000<=Date.now()||user?.id!==c.sub)deny(401);
  return {headers,user,args:{p_user:c.sub,p_session:c.session_id}};
 }
 async function providerLogout(headers,scope){try{await call('/auth/v1/logout?scope='+scope,'POST',headers);return true;}catch{return false;}}
 async function changeInitialPassword({authorization,currentPassword,newPassword}){
  if(typeof currentPassword!=='string'||!currentPassword||Buffer.byteLength(currentPassword)>72||typeof newPassword!=='string'||newPassword.length<12||Buffer.byteLength(newPassword)>72||newPassword===currentPassword)deny(400);
  const {headers,user,args}=await identity(authorization);if(!Number.isFinite(Date.parse(user.email_confirmed_at)))deny();
  const attempt={...args,p_attempt:randomUUID()};
  const member=await rpc('begin_initial_password_change',attempt);if(!uuid(member))deny(503);
  // Never retry an uncertain password update; the DB attempt stays locked for reconciliation.
  const updated=await (await call('/auth/v1/user','PUT',headers,{password:newPassword,current_password:currentPassword})).json();
  if(updated?.id!==args.p_user)deny(503);
  const complete=await rpc('complete_initial_password_change',attempt);if(complete!==member)deny(503);
  return {passwordChanged:true,requiresFreshLogin:true,providerLogoutConfirmed:await providerLogout(headers,'global')};
 }
 async function logout({authorization}){
  const {headers,args}=await identity(authorization);const revoked=await rpc('revoke_my_app_session',args);if(typeof revoked!=='boolean')deny(503);
  return {appSessionRevoked:true,providerLogoutConfirmed:await providerLogout(headers,'local')};
 }
 return Object.freeze({changeInitialPassword,logout});
}
