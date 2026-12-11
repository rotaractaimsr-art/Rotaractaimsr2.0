import {authorize} from './access.mjs';
const uuid=/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
export class AuthError extends Error {
  constructor(status=401){super('Authentication or authorization failed');this.status=status;}
}
export function createAuthContext({url,publishableKey,serviceRoleKey,fetcher=fetch}){
  const base=new URL(url);
  if(base.protocol!=='https:'||base.pathname!=='/'||base.search||base.hash||base.username||base.password||!publishableKey||!serviceRoleKey)throw new Error('Invalid server configuration');
  const origin=base.origin;
  const request=async(path,options)=>{
    const response=await fetcher(origin+path,{...options,redirect:'error',cache:'no-store',signal:AbortSignal.timeout(10000)});
    if(!response.ok)throw new AuthError(response.status===401||response.status===403?401:503);
    return response.json();
  };
  const adminHeaders={apikey:serviceRoleKey,Authorization:'Bearer '+serviceRoleKey,'Content-Type':'application/json'};
  const query=async(table,params)=>request('/rest/v1/'+table+'?'+new URLSearchParams(params),{headers:adminHeaders});
  return async function requireAccess(authorization,permission){
    const match=typeof authorization==='string'&&authorization.match(/^Bearer ([A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)$/i);
    if(!match||match[1].length>16000)throw new AuthError();
    const token=match[1];
    // Validate the exact token with Supabase Auth before reading any claims.
    const user=await request('/auth/v1/user',{headers:{apikey:publishableKey,Authorization:'Bearer '+token}});
    let claims;try{claims=JSON.parse(Buffer.from(token.split('.')[1],'base64url').toString('utf8'));}catch{throw new AuthError();}
    const now=Date.now();
    if(!claims||claims.iss!==origin+'/auth/v1'||claims.role!=='authenticated'||claims.aud!=='authenticated'||!Number.isFinite(claims.exp)||claims.exp*1000<=now||!uuid.test(claims.sub)||!uuid.test(claims.session_id)||user.id!==claims.sub)throw new AuthError();
    const [live,members,sessions]=await Promise.all([
      request('/rest/v1/rpc/provider_session_active',{method:'POST',headers:adminHeaders,body:JSON.stringify({p_session:claims.session_id,p_user:claims.sub})}),
      query('members',{select:'id,auth_user_id,role,status,password_change_required',auth_user_id:'eq.'+claims.sub,limit:'2'}),
      query('app_sessions',{select:'session_id,member_id,expires_at,last_seen_at,revoked_at,workspace_role',session_id:'eq.'+claims.session_id,limit:'2'})
    ]);
    if(live!==true)throw new AuthError();
    if(!Array.isArray(members)||members.length!==1)throw new AuthError(403);
    const member=members[0];
    if(!Array.isArray(sessions)||sessions.length!==1||sessions[0].member_id!==member.id)throw new AuthError();
    const grants=permission&&member.role==='admin'?await query('admin_permissions',{select:'permission_key',member_id:'eq.'+member.id}):[];
    const decision=authorize({member,session:sessions[0],claims,permissions:grants.map(g=>g.permission_key),permission,now});
    if(!decision.allowed)throw new AuthError(403);
    // Resource-level checks and transaction-time authorization still required for writes.
    return Object.freeze({memberId:decision.memberId,authUserId:claims.sub,role:decision.role,...(member.role!==decision.role?{accountRole:member.role}:{}),sessionId:claims.session_id});
  };
}
