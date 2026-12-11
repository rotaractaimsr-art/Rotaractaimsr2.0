CREATE OR REPLACE FUNCTION public.attendance_report_metrics(p_from date, p_until date, p_member uuid)
 RETURNS jsonb
 LANGUAGE plpgsql
 SET search_path TO ''
AS $function$
declare result jsonb;
begin
 if (p_from is null)<>(p_until is null) or (p_from is not null and (not isfinite(p_from) or not isfinite(p_until) or p_until<=p_from or p_until-p_from>3660)) then raise exception 'Invalid report range' using errcode='22023'; end if;
 with events as (
  select a.* from public.activities a where a.archived_at is null and a.status in ('published','completed')
  and (p_from is null or (a.starts_at >= (p_from::timestamp at time zone 'Asia/Kolkata') and a.starts_at < (p_until::timestamp at time zone 'Asia/Kolkata')))
  and (p_member is null or exists(select 1 from public.activity_roster r where r.activity_id=a.id and r.member_id=p_member))
 ), records as (
  select e.id,e.attendance_finalised_at,e.starts_at,r.member_id,coalesce(t.status,'unmarked') as status,t.method,coalesce(t.credited_minutes,0) credited,coalesce(t.provisional_minutes,0) provisional
  from events e join public.activity_roster r on r.activity_id=e.id left join public.attendance_records t on t.activity_id=r.activity_id and t.member_id=r.member_id
  where p_member is null or r.member_id=p_member
 ), totals as (
  select count(*) filter(where attendance_finalised_at is not null and status='present') as present,
  count(*) filter(where attendance_finalised_at is not null and status='late') as late,
  count(*) filter(where attendance_finalised_at is not null and status='absent') as absent,
  count(*) filter(where attendance_finalised_at is not null and status='excused') as excused,
  count(*) filter(where attendance_finalised_at is not null and status='unmarked') as unmarked_finalised,
  count(*) filter(where attendance_finalised_at is null and starts_at<=now() and status='unmarked') as unmarked_open,
  count(*) filter(where attendance_finalised_at is null and starts_at<=now()) as unfinalised_entries,
  count(distinct member_id) filter(where attendance_finalised_at is not null) as eligible_unique,
  count(distinct member_id) filter(where attendance_finalised_at is not null and status in ('present','late')) as attending_unique,
  coalesce(sum(credited) filter(where attendance_finalised_at is not null and status in ('present','late')),0) as approved_minutes,
  coalesce(sum(greatest(provisional-case when attendance_finalised_at is not null then credited else 0 end,0)) filter(where status in ('present','late')),0) as provisional_minutes,
  count(*) filter(where attendance_finalised_at is not null and status in ('present','late') and method='qr') as qr_attended,
  count(*) filter(where attendance_finalised_at is not null and status in ('present','late') and method='manual') as manual_attended,
  count(*) filter(where attendance_finalised_at is not null and status in ('present','late') and method='fallback') as fallback_attended
  from records
 )
 select to_jsonb(t)||jsonb_build_object('attendance_rate_pct',public.report_attendance_rate(t.present,t.late,t.absent),
 'participation_pct',case when t.eligible_unique>0 then round(100*t.attending_unique::numeric/t.eligible_unique,2) else null end,
 'activity_count',(select count(*) from events),
 'finalised_activity_count',(select count(*) from events where attendance_finalised_at is not null),
 'upcoming_activity_count',(select count(*) from events where starts_at>now()),
 'timezone','Asia/Kolkata') into result from totals t;
 return result;
end $function$
;
CREATE OR REPLACE FUNCTION public.list_live_activities(p_user uuid, p_session uuid, p_limit integer DEFAULT 50, p_offset integer DEFAULT 0)
 RETURNS jsonb
 LANGUAGE plpgsql
 SET search_path TO ''
AS $function$
declare a uuid; r text; manage boolean; attendance boolean;
begin
 a:=public.require_activity_actor(p_user,p_session);select role into r from public.members where id=a;
 manage:=r='super_admin' or (r='admin' and exists(select 1 from public.admin_permissions where member_id=a and permission_key='activities.manage'));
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
end $function$
;
