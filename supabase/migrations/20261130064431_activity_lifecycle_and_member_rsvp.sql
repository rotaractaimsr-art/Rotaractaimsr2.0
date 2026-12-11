-- Operational alpha: server-only activity management and self-service RSVP.
-- Caller must derive p_user and p_session from the verified bearer token.
create function public.require_activity_actor(p_user uuid,p_session uuid,p_permission text default null)
returns uuid language plpgsql security invoker set search_path='' as $$
declare v_member uuid; v_role text;
begin
 if not public.touch_app_session(p_user,p_session) then raise exception 'Authorization required' using errcode='42501'; end if;
 select id,role into v_member,v_role from public.members where auth_user_id=p_user and status='active' and not password_change_required for update;
 if not found then raise exception 'Authorization required' using errcode='42501'; end if;
 if p_permission is not null and v_role<>'super_admin' and (v_role<>'admin' or not exists(select 1 from public.admin_permissions where member_id=v_member and permission_key=p_permission)) then
 raise exception 'Permission required' using errcode='42501'; end if;
 return v_member;
end $$;
create function public.create_activity_draft(p_user uuid,p_session uuid,p_title text,p_description text,p_category text,p_venue text,p_start timestamptz,p_end timestamptz,p_budget bigint)
returns uuid language plpgsql security invoker set search_path='' as $$
declare v_actor uuid; v_activity uuid;
begin
 v_actor:=public.require_activity_actor(p_user,p_session,'activities.manage');
 if p_title is null or length(trim(p_title)) not between 1 and 150 or length(coalesce(p_description,''))>5000 or length(coalesce(p_category,''))>100 or length(coalesce(p_venue,''))>300 or p_start is null or p_end is null or p_end<=p_start or not isfinite(p_start) or not isfinite(p_end) or p_budget is null or p_budget<0 then
 raise exception 'Invalid activity' using errcode='22023'; end if;
 insert into public.activities(title,description,category,venue,starts_at,ends_at,planned_budget_paise,created_by,status)
 values(trim(p_title),p_description,p_category,p_venue,p_start,p_end,p_budget,v_actor,'draft') returning id into v_activity;
 insert into public.audit_events(actor_id,action,target_type,target_id) values(v_actor,'activity.create','activity',v_activity::text);
 return v_activity;
end $$;
create function public.transition_activity(p_user uuid,p_session uuid,p_activity uuid,p_next text,p_roster uuid[],p_reason text)
returns text language plpgsql security invoker set search_path='' as $$
declare v_actor uuid; v_role text; v_activity public.activities%rowtype; v_count integer;
begin
 v_actor:=public.require_activity_actor(p_user,p_session,'activities.manage');
 select role into v_role from public.members where id=v_actor;
 select * into v_activity from public.activities where id=p_activity and archived_at is null for update;
 if not found then raise exception 'Activity unavailable' using errcode='22023'; end if;
 if p_next is null or p_reason is null or length(trim(p_reason)) not between 1 and 500 then raise exception 'Invalid transition' using errcode='22023'; end if;
 if p_next='pending_approval' and v_activity.status='draft' then
   if v_role<>'super_admin' and v_activity.created_by<>v_actor then raise exception 'Permission required' using errcode='42501'; end if;
 elsif v_role='super_admin' and p_next='published' and v_activity.status='pending_approval' then
   if v_activity.starts_at<=now() or p_roster is null or cardinality(p_roster) not between 1 and 10000 or array_position(p_roster,null) is not null then raise exception 'Invalid eligible roster' using errcode='22023'; end if;
   select count(distinct m.id) into v_count from public.members m where m.id=any(p_roster) and m.status='active' and not m.password_change_required and m.auth_user_id is not null;
   if v_count<>cardinality(p_roster) then raise exception 'Invalid eligible roster' using errcode='22023'; end if;
   insert into public.activity_roster(activity_id,member_id) select p_activity,m.id from public.members m where m.id=any(p_roster);
   update public.activities set approved_by=v_actor where id=p_activity;
 elsif v_role='super_admin' and p_next='draft' and v_activity.status='pending_approval' then null;
 elsif v_role='super_admin' and p_next='cancelled' and v_activity.status in ('draft','pending_approval','published') then
   if exists(select 1 from public.attendance_sessions where activity_id=p_activity and status='open') then raise exception 'Close attendance first' using errcode='22023'; end if;
 elsif v_role='super_admin' and p_next='completed' and v_activity.status='published' and v_activity.ends_at<=now() then
   if exists(select 1 from public.attendance_sessions where activity_id=p_activity and status='open') then raise exception 'Close attendance first' using errcode='22023'; end if;
 else raise exception 'Transition not permitted' using errcode='42501'; end if;
 update public.activities set status=p_next where id=p_activity;
 insert into public.audit_events(actor_id,action,target_type,target_id,reason) values(v_actor,'activity.transition','activity',p_activity::text,jsonb_build_object('before',v_activity.status,'after',p_next,'reason',trim(p_reason))::text);
 return p_next;
end $$;
create function public.set_my_rsvp(p_user uuid,p_session uuid,p_activity uuid,p_response text)
returns text language plpgsql security invoker set search_path='' as $$
declare v_actor uuid;
begin
 v_actor:=public.require_activity_actor(p_user,p_session);
 if p_response is null or p_response not in ('going','not_going','maybe') then raise exception 'Invalid response' using errcode='22023'; end if;
 perform 1 from public.activities a join public.activity_roster r on r.activity_id=a.id where a.id=p_activity and r.member_id=v_actor and a.status='published' and a.archived_at is null and a.starts_at>now() for update of a;
 if not found then raise exception 'Activity unavailable' using errcode='42501'; end if;
 insert into public.rsvps(activity_id,member_id,response,updated_at) values(p_activity,v_actor,p_response,now()) on conflict(activity_id,member_id) do update set response=excluded.response,updated_at=excluded.updated_at;
 return p_response;
end $$;
revoke all on function public.require_activity_actor(uuid,uuid,text),public.create_activity_draft(uuid,uuid,text,text,text,text,timestamptz,timestamptz,bigint),public.transition_activity(uuid,uuid,uuid,text,uuid[],text),public.set_my_rsvp(uuid,uuid,uuid,text) from public,anon,authenticated;
grant execute on function public.require_activity_actor(uuid,uuid,text),public.create_activity_draft(uuid,uuid,text,text,text,text,timestamptz,timestamptz,bigint),public.transition_activity(uuid,uuid,uuid,text,uuid[],text),public.set_my_rsvp(uuid,uuid,uuid,text) to service_role;