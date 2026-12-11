import {randomUUID} from 'node:crypto';
import {usernameCandidate,temporaryPassword} from './account-credentials.mjs';
import {createAuthContext,AuthError} from './auth-context.mjs';

export class ProvisionError extends Error {
  constructor(requestId){super('Account provisioning incomplete; reconcile before retrying');this.requestId=requestId;}
}
// All arguments except authorization/name/email come from the trusted server.
// Do not expose this service as a route until rate limits, origin checks, and
// the private credential-delivery and email-verification flows are implemented.
export function createProvisioner({requireAccess,rpc,createUser}){
  return async function provision({authorization,fullName,email}){
    const actor=await requireAccess(authorization);
    if(actor.role!=='super_admin')throw new AuthError(403);
    if(typeof fullName!=='string'||!fullName.trim()||fullName.length>150||
      typeof email!=='string'||email.length>254||!/^\S+@[^@\s]+\.[^@\s]+$/.test(email.trim()))throw new TypeError('Invalid account details');
    const normalizedEmail=email.trim().toLowerCase();
    const requestId=randomUUID();
    const common={p_actor:actor.memberId,p_session:actor.sessionId,p_request:requestId};
    let memberId,username;
    for(let attempt=0;attempt<5;attempt++){
      username=usernameCandidate(fullName,attempt);
      try{
        memberId=await rpc('reserve_member_account',{...common,p_username:username,p_full_name:fullName,p_email:normalizedEmail});
        break;
      }catch(error){
        // Only retry a known username collision; never retry an ambiguous write.
        if(error.code==='23505'&&error.constraint==='members_username_key')continue;
        throw new ProvisionError(requestId);
      }
    }
    if(!memberId)throw new ProvisionError(requestId);
    const password=temporaryPassword();
    try{
      const user=await createUser({email:normalizedEmail,password,email_confirm:false});
      if(!user?.id||user.email?.toLowerCase()!==normalizedEmail)throw new Error('Unexpected provider response');
      const linkedId=await rpc('link_member_account',{...common,p_auth_user:user.id});
      if(linkedId!==memberId)throw new Error('Link mismatch');
      // Return the secret only to the authorized server caller, once. No logs,
      // database storage or automatic email of this secret.
      return {memberId,username,temporaryPassword:password,requestId,emailVerificationRequired:true};
    }catch{
      // Preserve the reservation for manual reconciliation. A network failure
      // may have committed, so never blindly delete or recreate a provider user.
      throw new ProvisionError(requestId);
    }
  };
}

export function createSupabaseProvisioner({url,publishableKey,serviceRoleKey,fetcher=fetch}){
  const requireAccess=createAuthContext({url,publishableKey,serviceRoleKey,fetcher});
  const origin=new URL(url).origin;
  const headers={apikey:serviceRoleKey,Authorization:'Bearer '+serviceRoleKey,'Content-Type':'application/json'};
  const post=async(path,payload)=>{
    const response=await fetcher(origin+path,{method:'POST',headers,body:JSON.stringify(payload),redirect:'error',cache:'no-store',signal:AbortSignal.timeout(10000)});
    if(!response.ok){
      const data=await response.json().catch(()=>({}));
      const error=new Error('Provider request failed');
      error.code=data.code;
      if(data.code==='23505'&&typeof data.message==='string'&&data.message.includes('"members_username_key"'))error.constraint='members_username_key';
      throw error;
    }
    return response.json();
  };
  return createProvisioner({requireAccess,rpc:(name,args)=>post('/rest/v1/rpc/'+name,args),createUser:args=>post('/auth/v1/admin/users',args)});
}
