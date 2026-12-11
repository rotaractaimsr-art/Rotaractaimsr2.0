create table public.dashboard_preferences (
 member_id uuid primary key references public.members(id),
 insights boolean not null default true,
 goals boolean not null default true,
 calendar boolean not null default true,
 updated_at timestamptz not null default now()
);
alter table public.dashboard_preferences enable row level security;
revoke all on public.dashboard_preferences from public,anon,authenticated,service_role;
grant select,insert,update on public.dashboard_preferences to service_role;
create function public.get_my_dashboard_preferences(p_user uuid,p_session uuid) returns jsonb
language plpgsql security invoker set search_path='' as $$
declare actor uuid; result jsonb;
begin
 actor:=public.require_activity_actor(p_user,p_session);
 select jsonb_build_object('insights',insights,'goals',goals,'calendar',calendar) into result from public.dashboard_preferences where member_id=actor;
 return coalesce(result,jsonb_build_object('insights',true,'goals',true,'calendar',true));
end $$;
create function public.save_my_dashboard_preferences(p_user uuid,p_session uuid,p_insights boolean,p_goals boolean,p_calendar boolean) returns jsonb
language plpgsql security invoker set search_path='' as $$
declare actor uuid;
begin
 actor:=public.require_activity_actor(p_user,p_session);
 if p_insights is null or p_goals is null or p_calendar is null then raise exception 'Invalid preferences' using errcode='22023';end if;
 insert into public.dashboard_preferences(member_id,insights,goals,calendar) values(actor,p_insights,p_goals,p_calendar)
 on conflict(member_id) do update set insights=excluded.insights,goals=excluded.goals,calendar=excluded.calendar,updated_at=clock_timestamp();
 return jsonb_build_object('insights',p_insights,'goals',p_goals,'calendar',p_calendar);
end $$;
revoke all on function public.get_my_dashboard_preferences(uuid,uuid),public.save_my_dashboard_preferences(uuid,uuid,boolean,boolean,boolean) from public,anon,authenticated;
grant execute on function public.get_my_dashboard_preferences(uuid,uuid),public.save_my_dashboard_preferences(uuid,uuid,boolean,boolean,boolean) to service_role;

CREATE OR REPLACE FUNCTION public.list_live_activities_period(p_user uuid, p_session uuid, p_months integer, p_limit integer DEFAULT 50, p_offset integer DEFAULT 0)
 RETURNS jsonb
 LANGUAGE plpgsql
 SET search_path TO ''
AS $function$
declare a uuid; r text; manage boolean; attendance boolean;
begin
 a:=public.require_activity_actor(p_user,p_session);select public.workspace_role_for(p_session,id,role) into r from public.members where id=a;
 manage:=r='super_admin' or (r='admin' and exists(select 1 from public.admin_permissions where member_id=a and permission_key='activities.manage'));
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
revoke all on function public.list_live_activities_period(uuid,uuid,integer,integer,integer) from public,anon,authenticated;
grant execute on function public.list_live_activities_period(uuid,uuid,integer,integer,integer) to service_role;
