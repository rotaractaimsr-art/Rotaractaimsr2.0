// Server only. Supabase validates the exact bearer before claims are used.
const uuid=v=>typeof v==='string'&&/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/i.test(v);
const deny=(status=403)=>{throw Object.assign(new Error('Session rejected'),{status});};
export function createSessionBootstrap({url,publishableKey,serviceRoleKey,fetcher=fetch}){
 const u=new URL(url);if(u.protocol!=='https:'||u.href!==u.origin+'/'||![publishableKey,serviceRoleKey].every(v=>typeof v==='string'&&v.length>0&&!/[\r\n]/.test(v)))throw Error('Invalid server configuration');
 const base=u.origin;
 async function request(path,headers,body){const r=await fetcher(base+path,{method:body===undefined?'GET':'POST',headers,redirect:'error',cache:'no-store',signal:AbortSignal.timeout(10000),...(body===undefined?{}:{body:JSON.stringify(body)})});if(!r.ok)deny(r.status===401||r.status===403?403:503);return r.json();}
 const admin={apikey:serviceRoleKey,authorization:'Bearer '+serviceRoleKey,'content-type':'application/json'};
 return async function bootstrap({authorization,remember=false,label=null}){
  if(typeof remember!=='boolean'||(label!==null&&(typeof label!=='string'||label.length>120||/[\x00-\x1f\x7f]/.test(label))))deny(400);
  const match=typeof authorization==='string'&&authorization.match(/^Bearer ([A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)$/i);
  if(!match||match[1].length>16000)deny(401);
  const token=match[1],user=await request('/auth/v1/user',{apikey:publishableKey,authorization:'Bearer '+token});
  let c;try{c=JSON.parse(Buffer.from(token.split('.')[1],'base64url').toString('utf8'));}catch{deny(401);}
  if(!c||c.iss!==base+'/auth/v1'||c.role!=='authenticated'||c.aud!=='authenticated'||!Number.isFinite(c.exp)||c.exp*1000<=Date.now()||!uuid(c.sub)||!uuid(c.session_id)||user?.id!==c.sub||!user.email_confirmed_at||!Number.isFinite(Date.parse(user.email_confirmed_at)))deny(401);
  const members=await request('/rest/v1/members?'+new URLSearchParams({select:'id,role,status,password_change_required',auth_user_id:'eq.'+c.sub,limit:'2'}),admin);
  if(!Array.isArray(members)||members.length!==1)deny();
  const m=members[0];if(!uuid(m.id)||m.status!=='active'||m.password_change_required!==false||!['member','admin','super_admin'].includes(m.role))deny();
  if(m.role==='super_admin'&&c.aal!=='aal2')deny();
  // Database rechecks provider session, MFA, profile, expiry and prior revocation.
  const memberId=await request('/rest/v1/rpc/register_app_session',admin,{p_user:c.sub,p_session:c.session_id,p_remember:remember&&m.role!=='super_admin',p_label:label});
  if(memberId!==m.id)deny();
  return {memberId,role:m.role};
 };
}
