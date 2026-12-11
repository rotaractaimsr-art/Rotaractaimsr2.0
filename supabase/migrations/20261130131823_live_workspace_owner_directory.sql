-- Live role/profile and owner management; no Auth identifiers or credentials in responses.
create function public.get_my_workspace(p_user uuid,p_session uuid) returns jsonb
language plpgsql security invoker set search_path='' as $$
declare v_actor uuid; result jsonb;
begin
 v_actor:=public.require_activity_actor(p_user,p_session);
 select jsonb_build_object('full_name',m.full_name,'username',m.username,'role',m.role,'designation',d.name,'permissions',coalesce((select jsonb_agg(g.permission_key order by g.permission_key) from public.admin_permissions g where g.member_id=m.id),'[]'::jsonb))
 into result from public.members m left join public.designations d on d.id=m.designation_id where m.id=v_actor;
 return result;
end $$;
create function public.get_owner_directory(p_user uuid,p_session uuid,p_limit integer default 50,p_offset integer default 0) returns jsonb
language plpgsql security invoker set search_path='' as $$
declare v_actor uuid;
begin
 v_actor:=public.require_activity_actor(p_user,p_session);
 perform public.require_provisioning_owner(v_actor,p_session);
 if p_limit is null or p_limit not between 1 and 100 or p_offset is null or p_offset not between 0 and 100000 then raise exception 'Invalid page' using errcode='22023';end if;
 return jsonb_build_object('members',(select coalesce(jsonb_agg(to_jsonb(q) order by full_name,id),'[]'::jsonb) from
 (select m.id,m.full_name,m.username,m.role,m.status,m.designation_id,d.name as designation,m.password_change_required,
 coalesce((select jsonb_agg(g.permission_key order by g.permission_key) from public.admin_permissions g where g.member_id=m.id),'[]'::jsonb) permissions
 from public.members m left join public.designations d on d.id=m.designation_id order by m.full_name,m.id limit p_limit offset p_offset)q),
 'designations',(select coalesce(jsonb_agg(jsonb_build_object('id',d.id,'name',d.name) order by d.name),'[]'::jsonb) from public.designations d where d.archived_at is null));
end $$;
create function public.owner_set_admin_access(p_user uuid,p_session uuid,p_target uuid,p_make_admin boolean,p_permissions text[],p_reason text) returns jsonb
language plpgsql security invoker set search_path='' as $$
declare v_actor uuid;
begin v_actor:=public.require_activity_actor(p_user,p_session);
return public.set_member_admin_access(v_actor,p_session,p_target,p_make_admin,p_permissions,p_reason);end $$;
create function public.owner_set_member_status(p_user uuid,p_session uuid,p_target uuid,p_active boolean,p_reason text) returns boolean
language plpgsql security invoker set search_path='' as $$
declare v_actor uuid;
begin v_actor:=public.require_activity_actor(p_user,p_session);
return public.set_member_active_status(v_actor,p_session,p_target,p_active,p_reason);end $$;
create function public.owner_create_designation(p_user uuid,p_session uuid,p_name text) returns uuid
language plpgsql security invoker set search_path='' as $$
declare v_actor uuid;
begin v_actor:=public.require_activity_actor(p_user,p_session);
return public.create_designation(v_actor,p_session,p_name);end $$;
revoke all on function public.get_my_workspace(uuid,uuid),public.get_owner_directory(uuid,uuid,integer,integer),public.owner_set_admin_access(uuid,uuid,uuid,boolean,text[],text),public.owner_set_member_status(uuid,uuid,uuid,boolean,text),public.owner_create_designation(uuid,uuid,text) from public,anon,authenticated;
grant execute on function public.get_my_workspace(uuid,uuid),public.get_owner_directory(uuid,uuid,integer,integer),public.owner_set_admin_access(uuid,uuid,uuid,boolean,text[],text),public.owner_set_member_status(uuid,uuid,uuid,boolean,text),public.owner_create_designation(uuid,uuid,text) to service_role;