-- Role changes are a service-only transaction. The caller must validate the
-- bearer token and pass the authenticated owner and session IDs, never body IDs.
grant delete on public.admin_permissions to service_role;
create function public.set_member_admin_access(p_actor uuid,p_session uuid,p_target uuid,p_make_admin boolean,p_permissions text[],p_reason text)
returns jsonb language plpgsql security invoker set search_path = '' as $$
declare
  v_old_role text;
  v_old_permissions text[];
  v_new_role text;
  v_new_permissions text[];
  v_revoked integer;
begin
  perform public.require_provisioning_owner(p_actor,p_session);
  if p_target is null or p_target=p_actor or p_make_admin is null or p_reason is null or length(trim(p_reason)) not between 1 and 500 then
    raise exception 'Invalid role change' using errcode='22023';
  end if;
  select role into v_old_role from public.members
  where id=p_target and status='active' and auth_user_id is not null and not password_change_required for update;
  if not found or v_old_role not in ('member','admin') then
    raise exception 'Target is not an eligible member' using errcode='22023';
  end if;
  if p_permissions is null or cardinality(p_permissions)>13 or exists(
    select 1 from unnest(p_permissions) k where k is null or k not in (
    'activities.manage','attendance.manage','attendance.review','members.designation','reports.view','reports.export','media.upload','tasks.manage','polls.manage','documents.manage','announcements.manage','certificates.manage','alerts.review')
  ) or (not p_make_admin and cardinality(p_permissions)>0) then
    raise exception 'Invalid permission selection' using errcode='22023';
  end if;
  select coalesce(array_agg(permission_key order by permission_key),'{}'::text[]) into v_old_permissions
  from public.admin_permissions where member_id=p_target;
  select coalesce(array_agg(distinct k order by k),'{}'::text[]) into v_new_permissions from unnest(p_permissions) k;
  v_new_role:=case when p_make_admin then 'admin' else 'member' end;
  if v_new_role=v_old_role and v_new_permissions=v_old_permissions then
    return jsonb_build_object('changed',false,'member_id',p_target,'role',v_new_role,'permissions',v_new_permissions);
  end if;
  update public.members set role=v_new_role where id=p_target;
  delete from public.admin_permissions where member_id=p_target;
  insert into public.admin_permissions(member_id,permission_key,granted_by)
  select p_target,k,p_actor from unnest(v_new_permissions) k;
  update public.app_sessions set revoked_at=now() where member_id=p_target and revoked_at is null;
  get diagnostics v_revoked = row_count;
  insert into public.audit_events(actor_id,action,target_type,target_id,reason)
  values(p_actor,'admin_access_changed','member',p_target::text,
    jsonb_build_object('reason',trim(p_reason),'before_role',v_old_role,'after_role',v_new_role,
    'before_permissions',v_old_permissions,'after_permissions',v_new_permissions,'revoked_sessions',v_revoked)::text);
  return jsonb_build_object('changed',true,'member_id',p_target,'role',v_new_role,'permissions',v_new_permissions,'revoked_sessions',v_revoked);
end $$;
revoke all on function public.set_member_admin_access(uuid,uuid,uuid,boolean,text[],text) from public,anon,authenticated;
grant execute on function public.set_member_admin_access(uuid,uuid,uuid,boolean,text[],text) to service_role;
