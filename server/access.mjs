// Pure authorization checks. Caller MUST validate the access token with the
// identity provider and load fresh profile, session and permission records.
export function authorize({member, session, claims, permissions=[], permission, now=Date.now()}) {
  const reject = (reason) => ({allowed:false, reason});
  if (!claims?.sub || !member || member.auth_user_id !== claims.sub) return reject('identity');
  if (member.status !== 'active' || member.password_change_required !== false) return reject('onboarding_or_status');
  if (!['super_admin','admin','member'].includes(member.role)) return reject('role');
  if (!session || !claims.session_id || session.session_id !== claims.session_id || session.member_id !== member.id || session.revoked_at) return reject('session');
  const expiry=Date.parse(session.expires_at), seen=Date.parse(session.last_seen_at);
  if (!Number.isFinite(expiry)||!Number.isFinite(seen)||expiry<=now||seen>now||now-seen>30*60*1000) return reject('expiry');
  if (member.role==='super_admin' && claims.aal!=='aal2') return reject('mfa');
  let role=member.role;
  if(role==='super_admin' && session.workspace_role!=null){
    role=session.workspace_role;
    if(!['admin','member'].includes(role))return reject('role');
    permissions=role==='admin'?['activities.manage','reports.view','tasks.manage','polls.manage','announcements.manage']:[];
  }
  if (permission && role!=='super_admin' && (role!=='admin'||!permissions.includes(permission))) return reject('permission');
  return {allowed:true, memberId:member.id, role};
}
