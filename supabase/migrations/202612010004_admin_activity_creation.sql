CREATE OR REPLACE FUNCTION public.require_activity_actor(p_user uuid, p_session uuid, p_permission text DEFAULT NULL::text)
 RETURNS uuid
 LANGUAGE plpgsql
 SET search_path TO ''
AS $function$
declare v_member uuid; v_role text;
begin
 if not public.touch_app_session(p_user,p_session) then raise exception 'Authorization required' using errcode='42501'; end if;
 select id,role into v_member,v_role from public.members where auth_user_id=p_user and status='active' and not password_change_required for update;
 if not found then raise exception 'Authorization required' using errcode='42501'; end if;
 if v_role='super_admin' then
   select workspace_role into v_role from public.app_sessions where session_id=p_session and member_id=v_member;
   if v_role is null or p_permission is null or (v_role='admin' and p_permission in ('activities.manage','reports.view','tasks.manage','polls.manage','announcements.manage')) then return v_member; end if;
   raise exception 'Permission required' using errcode='42501';
 end if;
 if p_permission is not null and v_role<>'super_admin' and (v_role<>'admin' or not exists(select 1 from public.admin_permissions where member_id=v_member and permission_key=p_permission)) then
 raise exception 'Permission required' using errcode='42501'; end if;
 return v_member;
end $function$;

CREATE OR REPLACE FUNCTION public.get_my_workspace(p_user uuid, p_session uuid)
 RETURNS jsonb
 LANGUAGE plpgsql
 SET search_path TO ''
AS $function$
declare v_actor uuid; result jsonb;
begin
 v_actor:=public.require_activity_actor(p_user,p_session);
 select jsonb_build_object('full_name',m.full_name,'username',m.username,'can_switch_role',m.role='super_admin','role',public.workspace_role_for(p_session,m.id,m.role),'designation',d.name,'permissions',case when m.role='super_admin' and public.workspace_role_for(p_session,m.id,m.role)='admin' then '["activities.manage","reports.view","tasks.manage","polls.manage","announcements.manage"]'::jsonb when m.role='super_admin' then '[]'::jsonb else coalesce((select jsonb_agg(g.permission_key order by g.permission_key) from public.admin_permissions g where g.member_id=m.id),'[]'::jsonb) end)
 into result from public.members m left join public.designations d on d.id=m.designation_id where m.id=v_actor;
 return result;
end $function$;

CREATE OR REPLACE FUNCTION public.list_live_activities(p_user uuid, p_session uuid, p_limit integer DEFAULT 50, p_offset integer DEFAULT 0)
 RETURNS jsonb
 LANGUAGE plpgsql
 SET search_path TO ''
AS $function$
declare a uuid; r text; manage boolean; attendance boolean;
begin
 a:=public.require_activity_actor(p_user,p_session);select public.workspace_role_for(p_session,id,role) into r from public.members where id=a;
 manage:=r='super_admin' or (r='admin' and (exists(select 1 from public.admin_permissions where member_id=a and permission_key='activities.manage') or exists(select 1 from public.app_sessions s join public.members owner on owner.id=s.member_id where s.session_id=p_session and s.member_id=a and s.workspace_role='admin' and owner.role='super_admin')));
 attendance:=r='super_admin' or (r='admin' and exists(select 1 from public.admin_permissions where member_id=a and permission_key in ('attendance.manage','attendance.review','alerts.review','reports.export')));
 if p_limit is null or p_limit not between 1 and 100 or p_offset is null or p_offset not between 0 and 100000 then raise exception 'Invalid page' using errcode='22023';end if;
 return jsonb_build_object('items',(select coalesce(jsonb_agg(to_jsonb(q) order by starts_at desc,id),'[]'::jsonb) from (
 select v.id,v.title,v.description,v.category,v.venue,v.starts_at,v.ends_at,v.status,v.attendance_finalised_at,v.participation_mode,v.registration_closed_at,
 case when manage or attendance then (select count(*) from public.activity_roster x where x.activity_id=v.id) else null end as participant_count,
 case when manage or attendance then (select count(*) from public.activity_voluntary_rsvps x where x.activity_id=v.id and x.response='going') else null end as voluntary_going_count,
 case when r='super_admin' or (manage and v.created_by=a) then v.planned_budget_paise::text else null end as planned_budget_paise,
 case when r='super_admin' or (manage and v.created_by=a) then v.actual_budget_paise::text else null end as actual_budget_paise,
 case when manage and (r='super_admin' or v.created_by=a) and v.status='pending_approval' then (select coalesce(jsonb_agg(jsonb_build_object('id',m.id,'full_name',m.full_name,'username',m.username) order by m.full_name,m.id),'[]'::jsonb) from public.activity_proposed_roster x join public.members m on m.id=x.member_id where x.activity_id=v.id) else null end as proposed_members,
 exists(select 1 from public.activity_roster x where x.activity_id=v.id and x.member_id=a) as my_participation,
 (v.participation_mode='voluntary' and exists(select 1 from public.activity_proposed_roster x where x.activity_id=v.id and x.member_id=a)) as my_invited,
 case when v.status in ('published','completed') then case when v.participation_mode='voluntary' then (select x.response from public.activity_voluntary_rsvps x where x.activity_id=v.id and x.member_id=a) else (select x.response from public.rsvps x where x.activity_id=v.id and x.member_id=a) end else null end as my_rsvp
 from public.activities v where v.archived_at is null and (r='super_admin' or (manage and v.created_by=a) or (attendance and v.status in ('published','completed')) or (v.status in ('published','completed') and (exists(select 1 from public.activity_roster x where x.activity_id=v.id and x.member_id=a) or (v.participation_mode='voluntary' and exists(select 1 from public.activity_proposed_roster x where x.activity_id=v.id and x.member_id=a))))) order by starts_at desc,id limit p_limit offset p_offset)q));
end $function$;

CREATE OR REPLACE FUNCTION public.list_activity_calendar(p_user uuid, p_session uuid, p_from date, p_until date)
 RETURNS jsonb
 LANGUAGE plpgsql
 SET search_path TO ''
AS $function$
declare actor uuid; r text; manage boolean; attendance boolean; result jsonb;
begin
 actor:=public.require_activity_actor(p_user,p_session);select public.workspace_role_for(p_session,id,role) into r from public.members where id=actor;
 if p_from is null or p_until is null or not isfinite(p_from) or not isfinite(p_until) or p_until<=p_from or p_until-p_from>62 then raise exception 'Invalid calendar range' using errcode='22023';end if;
 manage:=r='super_admin' or (r='admin' and (exists(select 1 from public.admin_permissions where member_id=actor and permission_key='activities.manage') or exists(select 1 from public.app_sessions s join public.members owner on owner.id=s.member_id where s.session_id=p_session and s.member_id=actor and s.workspace_role='admin' and owner.role='super_admin')));
 attendance:=r='super_admin' or (r='admin' and exists(select 1 from public.admin_permissions where member_id=actor and permission_key in ('attendance.manage','attendance.review','alerts.review','reports.export')));
 select coalesce(jsonb_agg(to_jsonb(q) order by starts_at,id),'[]'::jsonb) into result from (
 select v.id,v.title,v.starts_at,v.ends_at,v.status,v.venue,v.participation_mode
 from public.activities v where v.archived_at is null and v.starts_at<(p_until::timestamp at time zone 'Asia/Kolkata') and v.ends_at>=(p_from::timestamp at time zone 'Asia/Kolkata') and
 (r='super_admin' or (manage and v.created_by=actor) or (attendance and v.status in ('published','completed')) or (v.status in ('published','completed') and (exists(select 1 from public.activity_roster x where x.activity_id=v.id and x.member_id=actor) or (v.participation_mode='voluntary' and exists(select 1 from public.activity_proposed_roster x where x.activity_id=v.id and x.member_id=actor)))))
 order by starts_at,id limit 1001)q;
 if jsonb_array_length(result)>1000 then raise exception 'Calendar range too large' using errcode='22023';end if;
 return jsonb_build_object('items',result,'timezone','Asia/Kolkata');
end $function$;

CREATE OR REPLACE FUNCTION public.close_voluntary_registration(p_user uuid, p_session uuid, p_activity uuid, p_reason text)
 RETURNS jsonb
 LANGUAGE plpgsql
 SET search_path TO ''
AS $function$
declare a uuid; v public.activities%rowtype; n integer;
begin
 a:=public.require_activity_actor(p_user,p_session);
 if p_reason is null or length(trim(p_reason)) not between 1 and 500 then raise exception 'Invalid reason' using errcode='22023';end if;
 select * into v from public.activities where id=p_activity and archived_at is null and status='published' and participation_mode='voluntary' for update;
 if not found then raise exception 'Registration unavailable' using errcode='22023';end if;
 if not exists(select 1 from public.members m where m.id=a and (public.workspace_role_for(p_session,m.id,m.role)='super_admin' or (public.workspace_role_for(p_session,m.id,m.role)='admin' and (exists(select 1 from public.admin_permissions g where g.member_id=a and g.permission_key='attendance.manage') or (v.created_by=a and (exists(select 1 from public.admin_permissions g where g.member_id=a and g.permission_key='activities.manage') or exists(select 1 from public.app_sessions s join public.members owner on owner.id=s.member_id where s.session_id=p_session and s.member_id=a and s.workspace_role='admin' and owner.role='super_admin'))))))) then raise exception 'Permission required' using errcode='42501';end if;
 if v.registration_closed_at is not null then return jsonb_build_object('closed',true,'count',(select count(*) from public.activity_roster where activity_id=p_activity));end if;
 if v.attendance_finalised_at is not null or exists(select 1 from public.attendance_sessions where activity_id=p_activity) or exists(select 1 from public.activity_roster where activity_id=p_activity) then raise exception 'Registration state invalid' using errcode='22023';end if;
 insert into public.activity_roster(activity_id,member_id)
 select p_activity,r.member_id from public.activity_voluntary_rsvps r join public.members m on m.id=r.member_id where r.activity_id=p_activity and r.response='going' and m.status='active' and not m.password_change_required and m.auth_user_id is not null;
 get diagnostics n=row_count;
 if n=0 then raise exception 'No eligible confirmed RSVPs' using errcode='22023';end if;
 update public.activities set registration_closed_at=now() where id=p_activity;
 insert into public.audit_events(actor_id,action,target_type,target_id,reason) values(a,'activity.voluntary_roster_confirmed','activity',p_activity::text,jsonb_build_object('count',n,'reason',trim(p_reason))::text);
 return jsonb_build_object('closed',true,'count',n);
end $function$;

CREATE OR REPLACE FUNCTION public.list_live_activities_period(p_user uuid, p_session uuid, p_months integer, p_limit integer DEFAULT 50, p_offset integer DEFAULT 0)
 RETURNS jsonb
 LANGUAGE plpgsql
 SET search_path TO ''
AS $function$
declare a uuid; r text; manage boolean; attendance boolean;
begin
 a:=public.require_activity_actor(p_user,p_session);select public.workspace_role_for(p_session,id,role) into r from public.members where id=a;
 manage:=r='super_admin' or (r='admin' and (exists(select 1 from public.admin_permissions where member_id=a and permission_key='activities.manage') or exists(select 1 from public.app_sessions s join public.members owner on owner.id=s.member_id where s.session_id=p_session and s.member_id=a and s.workspace_role='admin' and owner.role='super_admin')));
 attendance:=r='super_admin' or (r='admin' and exists(select 1 from public.admin_permissions where member_id=a and permission_key in ('attendance.manage','attendance.review','alerts.review','reports.export')));
 if p_months is null or p_months not in (1,6,12) then raise exception 'Invalid period' using errcode='22023';end if;
 if p_limit is null or p_limit not between 1 and 100 or p_offset is null or p_offset not between 0 and 100000 then raise exception 'Invalid page' using errcode='22023';end if;
 return jsonb_build_object('items',(select coalesce(jsonb_agg(to_jsonb(q) order by starts_at desc,id),'[]'::jsonb) from (
 select v.id,v.title,v.description,v.category,v.venue,v.starts_at,v.ends_at,v.status,v.attendance_finalised_at,v.participation_mode,v.registration_closed_at,
 case when manage or attendance then (select count(*) from public.activity_roster x where x.activity_id=v.id) else null end as participant_count,
 case when manage or attendance then (select count(*) from public.activity_voluntary_rsvps x where x.activity_id=v.id and x.response='going') else null end as voluntary_going_count,
 case when r='super_admin' or (manage and v.created_by=a) then v.planned_budget_paise::text else null end as planned_budget_paise,
 case when r='super_admin' or (manage and v.created_by=a) then v.actual_budget_paise::text else null end as actual_budget_paise,
 case when manage and (r='super_admin' or v.created_by=a) and v.status='pending_approval' then (select coalesce(jsonb_agg(jsonb_build_object('id',m.id,'full_name',m.full_name,'username',m.username) order by m.full_name,m.id),'[]'::jsonb) from public.activity_proposed_roster x join public.members m on m.id=x.member_id where x.activity_id=v.id) else null end as proposed_members,
 exists(select 1 from public.activity_roster x where x.activity_id=v.id and x.member_id=a) as my_participation,
 (v.participation_mode='voluntary' and exists(select 1 from public.activity_proposed_roster x where x.activity_id=v.id and x.member_id=a)) as my_invited,
 case when v.status in ('published','completed') then case when v.participation_mode='voluntary' then (select x.response from public.activity_voluntary_rsvps x where x.activity_id=v.id and x.member_id=a) else (select x.response from public.rsvps x where x.activity_id=v.id and x.member_id=a) end else null end as my_rsvp
 from public.activities v where v.archived_at is null and v.starts_at >= ((date_trunc('day',now() at time zone 'Asia/Kolkata') + interval '1 day' - make_interval(months=>p_months)) at time zone 'Asia/Kolkata') and v.starts_at < ((date_trunc('day',now() at time zone 'Asia/Kolkata') + interval '1 day') at time zone 'Asia/Kolkata') and (r='super_admin' or (manage and v.created_by=a) or (attendance and v.status in ('published','completed')) or (v.status in ('published','completed') and (exists(select 1 from public.activity_roster x where x.activity_id=v.id and x.member_id=a) or (v.participation_mode='voluntary' and exists(select 1 from public.activity_proposed_roster x where x.activity_id=v.id and x.member_id=a))))) order by starts_at desc,id limit p_limit offset p_offset)q));
end $function$;
