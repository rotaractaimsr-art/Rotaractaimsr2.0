-- Only the trusted WebAuthn verifier may call the attendance commit function.
-- Do not expose an endpoint which accepts client-supplied verification results.
alter table public.attendance_records add column provisional_minutes integer not null default 0 check(provisional_minutes>=0);
alter table public.attendance_sessions add column late_grace_minutes integer not null default 10 check(late_grace_minutes between 0 and 180);

create function public.location_inside_radius(p_center_lat numeric,p_center_lon numeric,p_radius integer,p_lat numeric,p_lon numeric,p_accuracy numeric)
returns boolean language plpgsql immutable security invoker set search_path='' as $$
declare h double precision; distance_m double precision;
begin
 if p_center_lat is null or p_center_lat not between -90 and 90 or p_center_lon is null or p_center_lon not between -180 and 180 or p_radius is null or p_radius not between 10 and 5000 or p_lat is null or p_lat not between -90 and 90 or p_lon is null or p_lon not between -180 and 180 or p_accuracy is null or p_accuracy<=0 or p_accuracy>p_radius then return false; end if;
 h:=power(sin(radians((p_lat-p_center_lat)::double precision)/2),2)+cos(radians(p_center_lat::double precision))*cos(radians(p_lat::double precision))*power(sin(radians((p_lon-p_center_lon)::double precision)/2),2);
 distance_m:=6371000*2*asin(sqrt(least(1::double precision,greatest(0::double precision,h))));
 return distance_m+p_accuracy::double precision<=p_radius;
end $$;

create function public.commit_verified_qr_attendance(p_user uuid,p_session uuid,p_binding_hash text,p_challenge uuid,p_challenge_hash text,p_credential text,p_counter bigint,p_rp text,p_origin text,p_backup_eligible boolean,p_backup_state boolean,p_lat numeric,p_lon numeric,p_accuracy numeric)
returns jsonb language plpgsql security invoker set search_path='' as $$
declare v_member uuid; b public.device_bindings%rowtype; c public.passkey_challenges%rowtype; s public.attendance_sessions%rowtype; a public.activities%rowtype; k public.passkey_credentials%rowtype; r public.attendance_records%rowtype; w jsonb; v_now timestamptz; v_status text; v_minutes integer;
begin
 v_member:=public.require_activity_actor(p_user,p_session);
 if p_binding_hash is null or p_binding_hash !~ '^[a-f0-9]{64}$' or p_counter is null or p_counter not between 0 and 4294967295 or p_backup_eligible is null or p_backup_state is null or (p_backup_state and not p_backup_eligible) then raise exception 'Invalid scan' using errcode='22023'; end if;
 select * into b from public.device_bindings where member_id=v_member and binding_hash=p_binding_hash and status='active' for update;
 if not found then raise exception 'Device unavailable' using errcode='42501'; end if;
 select * into c from public.passkey_challenges where id=p_challenge and challenge_hash=p_challenge_hash and member_id=v_member and binding_id=b.id and session_id=p_session and purpose in ('attendance_checkin','attendance_checkout') and rp_id=p_rp and expected_origin=p_origin and consumed_at is null and expires_at>clock_timestamp();
 if not found then raise exception 'Challenge unavailable' using errcode='42501'; end if;
 select * into s from public.attendance_sessions where id=c.qr_session_id;
 if not found then raise exception 'QR unavailable' using errcode='22023'; end if;
 a:=public.lock_attendance_register(s.activity_id);
 select * into s from public.attendance_sessions where id=c.qr_session_id and activity_id=a.id and status='open' and purpose=c.purpose for update;
 if not found or a.status<>'published' then raise exception 'QR unavailable' using errcode='22023'; end if;
 if not exists(select 1 from public.activity_roster where activity_id=a.id and member_id=v_member) then raise exception 'Not eligible' using errcode='42501'; end if;
 select * into k from public.passkey_credentials where credential_id=p_credential and member_id=v_member and binding_id=b.id and rp_id=p_rp and revoked_at is null for update;
 if not found or k.backup_eligible is distinct from p_backup_eligible or ((k.sign_count>0 or p_counter>0) and p_counter<=k.sign_count) then raise exception 'Passkey verification state invalid' using errcode='42501'; end if;
 if not public.location_inside_radius(s.latitude,s.longitude,s.radius_meters,p_lat,p_lon,p_accuracy) then raise exception 'Location outside verified radius' using errcode='22023'; end if;
 -- Check current window after locks; a stale QR cannot be accepted at commit.
 v_now:=clock_timestamp();
 w:=public.qr_window_at(s.opens_at,s.closes_at,s.rotation_seconds,v_now);
 if w is null or s.config_version is distinct from c.qr_version or (w->>'slot')::bigint is distinct from c.qr_slot or c.expires_at<=v_now then raise exception 'QR expired' using errcode='22023'; end if;
 update public.passkey_challenges set consumed_at=v_now where id=c.id and consumed_at is null and expires_at>v_now;
 if not found then raise exception 'Challenge already used' using errcode='42501'; end if;
 update public.passkey_credentials set sign_count=p_counter,backup_state=p_backup_state where credential_id=k.credential_id;
 select * into r from public.attendance_records where activity_id=a.id and member_id=v_member for update;
 if c.purpose='attendance_checkin' then
   if found and (r.status<>'unmarked' or r.checked_in_at is not null or r.checked_out_at is not null or r.credited_minutes>0) then raise exception 'Attendance already recorded' using errcode='22023'; end if;
   if v_now<a.starts_at or v_now>=a.ends_at then raise exception 'Check-in unavailable' using errcode='22023'; end if;
   v_status:=case when v_now>a.starts_at+make_interval(mins=>s.late_grace_minutes) then 'late' else 'present' end;
   insert into public.attendance_records(activity_id,member_id,status,method,checked_in_at,updated_by,updated_at)
   values(a.id,v_member,v_status,'qr',v_now,v_member,v_now) on conflict(activity_id,member_id) do update set status=excluded.status,method='qr',checked_in_at=excluded.checked_in_at,updated_by=excluded.updated_by,updated_at=excluded.updated_at;
   v_minutes:=0;
 else
   if not found or r.method is distinct from 'qr' or r.status not in ('present','late') or r.checked_in_at is null or r.checked_out_at is not null or v_now<r.checked_in_at then raise exception 'Checkout unavailable' using errcode='22023'; end if;
   v_status:=r.status;
   -- Conservative proposed policy: scheduled overlap only; provisional until approved.
   v_minutes:=least(2147483647::numeric,greatest(0::numeric,floor(extract(epoch from (least(v_now,a.ends_at)-greatest(r.checked_in_at,a.starts_at)))/60)))::integer;
   update public.attendance_records set checked_out_at=v_now,provisional_minutes=v_minutes,updated_by=v_member,updated_at=v_now where activity_id=a.id and member_id=v_member;
 end if;
 insert into public.audit_events(actor_id,action,target_type,target_id,reason) values(v_member,case when c.purpose='attendance_checkin' then 'attendance.qr_checkin' else 'attendance.qr_checkout' end,'attendance_record',a.id::text||':'||v_member::text,jsonb_build_object('session',s.id,'status',v_status,'provisional_minutes',v_minutes)::text);
 return jsonb_build_object('status',v_status,'timestamp',v_now,'provisional_minutes',v_minutes,'credited',false);
end $$;
revoke all on function public.location_inside_radius(numeric,numeric,integer,numeric,numeric,numeric),public.commit_verified_qr_attendance(uuid,uuid,text,uuid,text,text,bigint,text,text,boolean,boolean,numeric,numeric,numeric) from public,anon,authenticated;
grant execute on function public.location_inside_radius(numeric,numeric,integer,numeric,numeric,numeric),public.commit_verified_qr_attendance(uuid,uuid,text,uuid,text,text,bigint,text,text,boolean,boolean,numeric,numeric,numeric) to service_role;