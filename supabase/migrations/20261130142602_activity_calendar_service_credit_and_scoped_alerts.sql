create function public.list_activity_calendar(p_user uuid,p_session uuid,p_from date,p_until date)
returns jsonb language plpgsql security invoker set search_path='' as $$
declare actor uuid; r text; manage boolean; attendance boolean; result jsonb;
begin
 actor:=public.require_activity_actor(p_user,p_session);select role into r from public.members where id=actor;
 if p_from is null or p_until is null or not isfinite(p_from) or not isfinite(p_until) or p_until<=p_from or p_until-p_from>62 then raise exception 'Invalid calendar range' using errcode='22023';end if;
 manage:=r='super_admin' or (r='admin' and exists(select 1 from public.admin_permissions where member_id=actor and permission_key='activities.manage'));
 attendance:=r='super_admin' or (r='admin' and exists(select 1 from public.admin_permissions where member_id=actor and permission_key in ('attendance.manage','attendance.review','alerts.review','reports.export')));
 select coalesce(jsonb_agg(to_jsonb(q) order by starts_at,id),'[]'::jsonb) into result from (
 select v.id,v.title,v.starts_at,v.ends_at,v.status,v.venue,v.participation_mode
 from public.activities v where v.archived_at is null and v.starts_at<(p_until::timestamp at time zone 'Asia/Kolkata') and v.ends_at>=(p_from::timestamp at time zone 'Asia/Kolkata') and
 (r='super_admin' or (manage and v.created_by=actor) or (attendance and v.status in ('published','completed')) or (v.status in ('published','completed') and (exists(select 1 from public.activity_roster x where x.activity_id=v.id and x.member_id=actor) or (v.participation_mode='voluntary' and exists(select 1 from public.activity_proposed_roster x where x.activity_id=v.id and x.member_id=actor)))))
 order by starts_at,id limit 1001)q;
 if jsonb_array_length(result)>1000 then raise exception 'Calendar range too large' using errcode='22023';end if;
 return jsonb_build_object('items',result,'timezone','Asia/Kolkata');
end $$;
-- A separate, explicit hours approval decision; never automatically award service credit.
create function public.approve_recorded_service_minutes(p_user uuid,p_session uuid,p_activity uuid,p_reason text)
returns jsonb language plpgsql security invoker set search_path='' as $$
declare actor uuid; a public.activities%rowtype; n integer;
begin
 actor:=public.require_activity_actor(p_user,p_session,'attendance.review');
 if p_reason is null or length(trim(p_reason)) not between 1 and 500 then raise exception 'Invalid reason' using errcode='22023';end if;
 select * into a from public.activities where id=p_activity and archived_at is null and status in ('published','completed') and attendance_finalised_at is not null for update;
 if not found then raise exception 'Finalise attendance first' using errcode='22023';end if;
 if exists(select 1 from public.attendance_requests where activity_id=p_activity and status='pending') or exists(select 1 from public.security_events where activity_id=p_activity and reviewed_at is null) then raise exception 'Resolve pending exceptions' using errcode='22023';end if;
 update public.attendance_records set credited_minutes=provisional_minutes,updated_by=actor,updated_at=now()
 where activity_id=p_activity and member_id<>actor and status in ('present','late') and method='qr' and checked_in_at is not null and checked_out_at is not null and provisional_minutes>0 and credited_minutes=0;
 get diagnostics n=row_count;
 insert into public.audit_events(actor_id,action,target_type,target_id,reason) values(actor,'attendance.approve_recorded_minutes','activity',p_activity::text,jsonb_build_object('count',n,'reason',trim(p_reason))::text);
 return jsonb_build_object('approved_count',n);
end $$;
create function public.record_scoped_qr_verification_alert(p_user uuid,p_session uuid,p_binding_hash text,p_challenge uuid)
returns boolean language plpgsql security invoker set search_path='' as $$
declare actor uuid; a_id uuid;
begin
 actor:=public.require_activity_actor(p_user,p_session);
 select s.activity_id into a_id from public.passkey_challenges c join public.device_bindings b on b.id=c.binding_id join public.attendance_sessions s on s.id=c.qr_session_id
 where c.id=p_challenge and c.member_id=actor and c.session_id=p_session and c.purpose in ('attendance_checkin','attendance_checkout') and c.consumed_at is null and c.expires_at>clock_timestamp() and b.member_id=actor and b.status='active' and b.binding_hash=p_binding_hash;
 if not found then raise exception 'Challenge unavailable' using errcode='42501';end if;
 perform 1 from public.activities where id=a_id and status='published' and archived_at is null and attendance_finalised_at is null for update;
 if not found then return false;end if;
 if exists(select 1 from public.security_events where member_id=actor and activity_id=a_id and event_type='passkey_verification_rejected' and reviewed_at is null) then return false;end if;
 insert into public.security_events(member_id,activity_id,event_type,reason_code) values(actor,a_id,'passkey_verification_rejected','assertion_rejected');
 return true;
end $$;
revoke all on function public.list_activity_calendar(uuid,uuid,date,date),public.approve_recorded_service_minutes(uuid,uuid,uuid,text),public.record_scoped_qr_verification_alert(uuid,uuid,text,uuid) from public,anon,authenticated;
grant execute on function public.list_activity_calendar(uuid,uuid,date,date),public.approve_recorded_service_minutes(uuid,uuid,uuid,text),public.record_scoped_qr_verification_alert(uuid,uuid,text,uuid) to service_role;