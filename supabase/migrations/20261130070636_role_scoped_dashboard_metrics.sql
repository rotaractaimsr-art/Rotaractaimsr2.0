-- Reporting uses Asia/Kolkata calendar dates (inclusive start, exclusive end).
-- Null/null denotes all time; rates use only finalised registers.
create function public.report_attendance_rate(p_present bigint,p_late bigint,p_absent bigint)
returns numeric language sql immutable security invoker set search_path='' as $$
 select case when p_present>=0 and p_late>=0 and p_absent>=0 and (p_present::numeric+p_late+p_absent)>0 then round(100*(p_present::numeric+p_late)/(p_present::numeric+p_late+p_absent),2) else null end
$$;
create function public.attendance_report_metrics(p_from date,p_until date,p_member uuid)
returns jsonb language plpgsql security invoker set search_path='' as $$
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
  coalesce(sum(provisional) filter(where status in ('present','late')),0) as provisional_minutes,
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
end $$;
create function public.get_club_report(p_user uuid,p_session uuid,p_from date default null,p_until date default null)
returns jsonb language plpgsql security invoker set search_path='' as $$
declare v_result jsonb; v_planned numeric; v_actual numeric;
begin
 perform public.require_activity_actor(p_user,p_session,'reports.view');
 v_result:=public.attendance_report_metrics(p_from,p_until,null);
 select coalesce(sum(a.planned_budget_paise),0),coalesce(sum(a.actual_budget_paise),0) into v_planned,v_actual from public.activities a
 where a.archived_at is null and a.status in ('published','completed')
 and (p_from is null or (a.starts_at >= (p_from::timestamp at time zone 'Asia/Kolkata') and a.starts_at < (p_until::timestamp at time zone 'Asia/Kolkata')));
 return v_result||jsonb_build_object('active_members',(select count(*) from public.members where status='active'),'planned_budget_paise',v_planned::text,'actual_budget_paise',v_actual::text,'budget_variance_paise',(v_planned-v_actual)::text);
end $$;
create function public.get_my_report(p_user uuid,p_session uuid,p_from date default null,p_until date default null)
returns jsonb language plpgsql security invoker set search_path='' as $$
declare v_member uuid;
begin
 v_member:=public.require_activity_actor(p_user,p_session);
 return public.attendance_report_metrics(p_from,p_until,v_member);
end $$;
revoke all on function public.report_attendance_rate(bigint,bigint,bigint),public.attendance_report_metrics(date,date,uuid),public.get_club_report(uuid,uuid,date,date),public.get_my_report(uuid,uuid,date,date) from public,anon,authenticated;
grant execute on function public.report_attendance_rate(bigint,bigint,bigint),public.attendance_report_metrics(date,date,uuid),public.get_club_report(uuid,uuid,date,date),public.get_my_report(uuid,uuid,date,date) to service_role;