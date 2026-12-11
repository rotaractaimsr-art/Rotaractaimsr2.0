-- Manual register and correction workflow; QR writers must use the same activity lock.
alter table public.activities add column attendance_finalised_at timestamptz, add column attendance_finalised_by uuid references public.members(id);
alter table public.activities add constraint attendance_finalisation_pair check ((attendance_finalised_at is null) = (attendance_finalised_by is null));
create unique index one_pending_attendance_request_per_kind on public.attendance_requests(activity_id,member_id,kind) where status='pending';

create function public.lock_attendance_register(p_activity uuid)
returns public.activities language plpgsql security invoker set search_path='' as $$
declare a public.activities%rowtype;
begin
 select * into a from public.activities where id=p_activity and archived_at is null and status in ('published','completed') for update;
 if not found then raise exception 'Activity unavailable' using errcode='22023'; end if;
 if a.attendance_finalised_at is not null then raise exception 'Register finalised' using errcode='22023'; end if;
 return a;
end $$;

create function public.write_manual_attendance(p_actor uuid,p_activity uuid,p_member uuid,p_status text,p_method text,p_reason text)
returns void language plpgsql security invoker set search_path='' as $$
declare a public.activities%rowtype; old_record public.attendance_records%rowtype;
begin
 a:=public.lock_attendance_register(p_activity);
 if p_actor=p_member then raise exception 'Self approval prohibited' using errcode='42501'; end if;
 if p_status is null or p_status not in ('unmarked','present','late','absent','excused') or p_method is null or p_method not in ('manual','fallback') or p_reason is null or length(trim(p_reason)) not between 1 and 500 then raise exception 'Invalid attendance' using errcode='22023'; end if;
 if a.starts_at>now() and p_status not in ('excused','unmarked') then raise exception 'Event has not started' using errcode='22023'; end if;
 if not exists(select 1 from public.activity_roster where activity_id=p_activity and member_id=p_member) then raise exception 'Member outside eligible roster' using errcode='22023'; end if;
 select * into old_record from public.attendance_records where activity_id=p_activity and member_id=p_member for update;
 -- Preserve timestamped QR evidence; explicit reviewed QR correction policy remains a separate task.
 if old_record.method='qr' or old_record.checked_in_at is not null or old_record.checked_out_at is not null or coalesce(old_record.credited_minutes,0)>0 then raise exception 'Recorded check-in or credit requires dedicated review' using errcode='22023'; end if;
 insert into public.attendance_records(activity_id,member_id,status,method,credited_minutes,updated_by,updated_at)
 values(p_activity,p_member,p_status,case when p_status='unmarked' then null else p_method end,0,p_actor,now())
 on conflict(activity_id,member_id) do update set status=excluded.status,method=excluded.method,updated_by=excluded.updated_by,updated_at=excluded.updated_at;
 insert into public.audit_events(actor_id,action,target_type,target_id,reason) values(p_actor,'attendance.manual_write','attendance_record',p_activity::text||':'||p_member::text,jsonb_build_object('before',old_record.status,'after',p_status,'method',p_method,'reason',trim(p_reason))::text);
end $$;

create function public.mark_manual_attendance(p_user uuid,p_session uuid,p_activity uuid,p_member uuid,p_status text,p_reason text)
returns void language plpgsql security invoker set search_path='' as $$
declare v_actor uuid;
begin
 v_actor:=public.require_activity_actor(p_user,p_session,'attendance.manage');
 perform public.write_manual_attendance(v_actor,p_activity,p_member,p_status,'manual',p_reason);
end $$;

create function public.submit_my_attendance_request(p_user uuid,p_session uuid,p_activity uuid,p_kind text,p_reason text)
returns uuid language plpgsql security invoker set search_path='' as $$
declare v_actor uuid; v_id uuid;
begin
 v_actor:=public.require_activity_actor(p_user,p_session);
 if p_kind is null or p_kind not in ('correction','excused_absence','manual_fallback') or p_reason is null or length(trim(p_reason)) not between 1 and 1000 then raise exception 'Invalid request' using errcode='22023'; end if;
 perform 1 from public.activities a join public.activity_roster r on r.activity_id=a.id where a.id=p_activity and r.member_id=v_actor and a.archived_at is null and a.status in ('published','completed') and (p_kind='excused_absence' or a.starts_at<=now()) for update of a;
 if not found then raise exception 'Activity unavailable' using errcode='42501'; end if;
 insert into public.attendance_requests(activity_id,member_id,kind,reason) values(p_activity,v_actor,p_kind,trim(p_reason)) returning id into v_id;
 insert into public.audit_events(actor_id,action,target_type,target_id) values(v_actor,'attendance.request','attendance_request',v_id::text);
 return v_id;
end $$;

create function public.review_attendance_request(p_user uuid,p_session uuid,p_request uuid,p_approve boolean,p_status text,p_reason text)
returns text language plpgsql security invoker set search_path='' as $$
declare v_actor uuid; r public.attendance_requests%rowtype; a public.activities%rowtype; v_result text;
begin
 v_actor:=public.require_activity_actor(p_user,p_session,'attendance.review');
 if p_approve is null or p_reason is null or length(trim(p_reason)) not between 1 and 500 then raise exception 'Invalid review' using errcode='22023'; end if;
 select * into r from public.attendance_requests where id=p_request;
 if not found or r.member_id=v_actor then raise exception 'Request unavailable or self review' using errcode='42501'; end if;
 -- Serialise with attendance writes and finalisation.
 select * into a from public.activities where id=r.activity_id for update;
 select * into r from public.attendance_requests where id=p_request and status='pending' for update;
 if not found then raise exception 'Request unavailable' using errcode='22023'; end if;
 if p_approve then
   if p_status is null or (r.kind='excused_absence' and p_status<>'excused') or (r.kind='manual_fallback' and p_status not in ('present','late')) then raise exception 'Invalid approved status' using errcode='22023'; end if;
   perform public.write_manual_attendance(v_actor,r.activity_id,r.member_id,p_status,case when r.kind='manual_fallback' then 'fallback' else 'manual' end,p_reason);
 end if;
 v_result:=case when p_approve then 'approved' else 'rejected' end;
 update public.attendance_requests set status=v_result,reviewed_by=v_actor,reviewed_at=now() where id=p_request;
 insert into public.audit_events(actor_id,action,target_type,target_id,reason) values(v_actor,'attendance.request_review','attendance_request',p_request::text,jsonb_build_object('decision',v_result,'reason',trim(p_reason))::text);
 return v_result;
end $$;

create function public.set_attendance_finalised(p_user uuid,p_session uuid,p_activity uuid,p_finalise boolean,p_reason text)
returns boolean language plpgsql security invoker set search_path='' as $$
declare v_actor uuid; a public.activities%rowtype;
begin
 v_actor:=public.require_activity_actor(p_user,p_session,'attendance.manage');
 if p_finalise is null or p_reason is null or length(trim(p_reason)) not between 1 and 500 then raise exception 'Invalid action' using errcode='22023'; end if;
 select * into a from public.activities where id=p_activity and status in ('published','completed') and archived_at is null for update;
 if not found then raise exception 'Activity unavailable' using errcode='22023'; end if;
 if p_finalise then
   if a.attendance_finalised_at is not null then return false; end if;
   if a.ends_at>now() or exists(select 1 from public.attendance_sessions where activity_id=p_activity and status='open') or exists(select 1 from public.attendance_requests where activity_id=p_activity and status='pending') or not exists(select 1 from public.activity_roster where activity_id=p_activity) or exists(select 1 from public.activity_roster e left join public.attendance_records t on t.activity_id=e.activity_id and t.member_id=e.member_id where e.activity_id=p_activity and (t.status is null or t.status='unmarked')) then raise exception 'Resolve session, roster and pending requests before finalisation' using errcode='22023'; end if;
   update public.activities set attendance_finalised_at=now(),attendance_finalised_by=v_actor where id=p_activity;
 else
   if not exists(select 1 from public.members where id=v_actor and role='super_admin') then raise exception 'Owner required' using errcode='42501'; end if;
   if a.attendance_finalised_at is null then return false; end if;
   update public.activities set attendance_finalised_at=null,attendance_finalised_by=null where id=p_activity;
 end if;
 insert into public.audit_events(actor_id,action,target_type,target_id,reason) values(v_actor,case when p_finalise then 'attendance.finalise' else 'attendance.reopen' end,'activity',p_activity::text,trim(p_reason));
 return true;
end $$;

revoke all on function public.lock_attendance_register(uuid),public.write_manual_attendance(uuid,uuid,uuid,text,text,text),public.mark_manual_attendance(uuid,uuid,uuid,uuid,text,text),public.submit_my_attendance_request(uuid,uuid,uuid,text,text),public.review_attendance_request(uuid,uuid,uuid,boolean,text,text),public.set_attendance_finalised(uuid,uuid,uuid,boolean,text) from public,anon,authenticated;
grant execute on function public.lock_attendance_register(uuid),public.write_manual_attendance(uuid,uuid,uuid,text,text,text),public.mark_manual_attendance(uuid,uuid,uuid,uuid,text,text),public.submit_my_attendance_request(uuid,uuid,uuid,text,text),public.review_attendance_request(uuid,uuid,uuid,boolean,text,text),public.set_attendance_finalised(uuid,uuid,uuid,boolean,text) to service_role;