-- Owner-managed status changes preserve historical records and invalidate earlier sessions.
alter table public.members add column session_not_before timestamptz;
CREATE OR REPLACE FUNCTION public.register_app_session(p_user uuid, p_session uuid, p_remember boolean DEFAULT false, p_label text DEFAULT NULL::text)
 RETURNS uuid
 LANGUAGE plpgsql
 SET search_path TO ''
AS $function$
declare v_member uuid; v_role text; v_created timestamptz; v_expiry timestamptz; v_aal text; v_changed timestamptz; v_not_before timestamptz;
begin
 select id,role,initial_password_changed_at,session_not_before into v_member,v_role,v_changed,v_not_before from public.members where auth_user_id=p_user and status='active' and not password_change_required for update;
 if not found then raise exception 'Session authorization required' using errcode='42501'; end if;
 select created_at,aal::text into v_created,v_aal from auth.sessions where id=p_session and user_id=p_user and (not_after is null or not_after>now());
 if not found or v_created is null or (v_changed is not null and v_created<=v_changed) or (v_not_before is not null and v_created<=v_not_before) or (v_role='super_admin' and v_aal is distinct from 'aal2') then raise exception 'Session authorization required' using errcode='42501'; end if;
 v_expiry:=v_created+case when p_remember is true and v_role<>'super_admin' then interval '7 days' else interval '12 hours' end;
 if v_expiry<=now() then raise exception 'Session expired' using errcode='42501'; end if;
 insert into public.app_sessions(session_id,member_id,issued_at,last_seen_at,expires_at,remembered,device_label)
 values(p_session,v_member,v_created,now(),v_expiry,p_remember is true and v_role<>'super_admin',left(p_label,120))
 on conflict(session_id) do nothing;
 if not exists(select 1 from public.app_sessions where session_id=p_session and member_id=v_member and revoked_at is null and expires_at>now() and last_seen_at>now()-interval '30 minutes' and last_seen_at<=now()) then raise exception 'Session expired or revoked' using errcode='42501'; end if;
 return v_member;
end $function$;
create function public.set_member_active_status(p_actor uuid,p_session uuid,p_target uuid,p_active boolean,p_reason text)
returns boolean language plpgsql security invoker set search_path='' as $$
declare m public.members%rowtype; v_now timestamptz; v_next text;
begin
 perform public.require_provisioning_owner(p_actor,p_session);
 if p_target is null or p_target=p_actor or p_active is null or p_reason is null or length(trim(p_reason)) not between 1 and 500 then raise exception 'Invalid status change' using errcode='22023'; end if;
 select * into m from public.members where id=p_target and role in ('member','admin') and status in ('active','suspended') and auth_user_id is not null and not password_change_required for update;
 if not found then raise exception 'Member unavailable' using errcode='22023'; end if;
 v_next:=case when p_active then 'active' else 'suspended' end;
 if m.status=v_next then return false; end if;
 v_now:=clock_timestamp();
 update public.members set status=v_next,session_not_before=v_now where id=p_target;
 update public.app_sessions set revoked_at=v_now where member_id=p_target and revoked_at is null;
 insert into public.audit_events(actor_id,action,target_type,target_id,reason) values(p_actor,'member.status_changed','member',p_target::text,jsonb_build_object('before',m.status,'after',v_next,'reason',trim(p_reason))::text);
 return true;
end $$;
create function public.create_designation(p_actor uuid,p_session uuid,p_name text)
returns uuid language plpgsql security invoker set search_path='' as $$
declare v_id uuid;
begin
 perform public.require_provisioning_owner(p_actor,p_session);
 if p_name is null or length(trim(p_name)) not between 1 and 100 or p_name ~ '[[:cntrl:]]' then raise exception 'Invalid designation' using errcode='22023'; end if;
 if exists(select 1 from public.designations where lower(name)=lower(trim(p_name))) then raise exception 'Designation already exists' using errcode='22023'; end if;
 insert into public.designations(name) values(trim(p_name)) returning id into v_id;
 insert into public.audit_events(actor_id,action,target_type,target_id) values(p_actor,'designation.created','designation',v_id::text);
 return v_id;
end $$;
create function public.assign_member_designation(p_user uuid,p_session uuid,p_target uuid,p_designation uuid)
returns boolean language plpgsql security invoker set search_path='' as $$
declare v_actor uuid; v_old uuid;
begin
 v_actor:=public.require_activity_actor(p_user,p_session,'members.designation');
 if p_target is null then raise exception 'Invalid member' using errcode='22023'; end if;
 select designation_id into v_old from public.members where id=p_target and status='active' and (role<>'super_admin' or id=v_actor) for update;
 if not found then raise exception 'Member unavailable' using errcode='42501'; end if;
 if p_designation is not null then
 perform 1 from public.designations where id=p_designation and archived_at is null for share;
 if not found then raise exception 'Designation unavailable' using errcode='22023'; end if;
 end if;
 if v_old is not distinct from p_designation then return false; end if;
 update public.members set designation_id=p_designation where id=p_target;
 insert into public.audit_events(actor_id,action,target_type,target_id,reason) values(v_actor,'member.designation_changed','member',p_target::text,jsonb_build_object('before',v_old,'after',p_designation)::text);
 return true;
end $$;
create function public.list_member_designations(p_user uuid,p_session uuid)
returns jsonb language plpgsql security invoker set search_path='' as $$
begin
 perform public.require_activity_actor(p_user,p_session,'members.designation');
 return (select coalesce(jsonb_agg(jsonb_build_object('id',id,'name',name) order by name,id),'[]'::jsonb) from public.designations where archived_at is null);
end $$;
revoke all on function public.register_app_session(uuid,uuid,boolean,text),public.set_member_active_status(uuid,uuid,uuid,boolean,text),public.create_designation(uuid,uuid,text),public.assign_member_designation(uuid,uuid,uuid,uuid),public.list_member_designations(uuid,uuid) from public,anon,authenticated;
grant execute on function public.register_app_session(uuid,uuid,boolean,text),public.set_member_active_status(uuid,uuid,uuid,boolean,text),public.create_designation(uuid,uuid,text),public.assign_member_designation(uuid,uuid,uuid,uuid),public.list_member_designations(uuid,uuid) to service_role;