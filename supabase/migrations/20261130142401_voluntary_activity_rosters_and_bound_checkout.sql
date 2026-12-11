-- Voluntary invitations remain distinct from attendance rosters.
alter table public.activities add column participation_mode text not null default 'confirmed' check(participation_mode in ('confirmed','voluntary'));
alter table public.activities add column registration_closed_at timestamptz;
alter table public.attendance_records add column qr_checkin_binding_id uuid references public.device_bindings(id);
create table public.activity_voluntary_rsvps(
 activity_id uuid not null,member_id uuid not null,response text not null check(response in ('going','not_going','maybe')),
 updated_at timestamptz not null default now(),primary key(activity_id,member_id),
 foreign key(activity_id,member_id) references public.activity_proposed_roster(activity_id,member_id)
);
alter table public.activity_voluntary_rsvps enable row level security;
revoke all on public.activity_voluntary_rsvps from public,anon,authenticated;
grant select,insert,update,delete on public.activity_voluntary_rsvps to service_role;
create function public.submit_voluntary_activity(p_user uuid,p_session uuid,p_title text,p_description text,p_category text,p_venue text,p_start timestamptz,p_end timestamptz,p_budget bigint,p_mode text,p_departments uuid[],p_members uuid[],p_exclude uuid[],p_confirmed uuid[])
returns uuid language plpgsql security invoker set search_path='' as $$
declare v_id uuid;
begin
 v_id:=public.submit_selected_activity(p_user,p_session,p_title,p_description,p_category,p_venue,p_start,p_end,p_budget,p_mode,p_departments,p_members,p_exclude,p_confirmed);
 update public.activities set participation_mode='voluntary' where id=v_id;
 return v_id;
end $$;
create or replace function public.owner_publish_selected_activity(p_user uuid,p_session uuid,p_activity uuid,p_reason text)
returns text language plpgsql security invoker set search_path='' as $$
declare a uuid; v_roster uuid[]; v public.activities%rowtype;
begin
 a:=public.require_activity_actor(p_user,p_session);perform public.require_provisioning_owner(a,p_session);
 select * into v from public.activities where id=p_activity and status='pending_approval' and archived_at is null for update;
 if not found then raise exception 'Activity unavailable' using errcode='22023';end if;
 select array_agg(member_id order by member_id) into v_roster from public.activity_proposed_roster where activity_id=p_activity;
 if v.participation_mode='confirmed' then return public.transition_activity(p_user,p_session,p_activity,'published',v_roster,p_reason);end if;
 if v.starts_at<=now() or v_roster is null or cardinality(v_roster) not between 1 and 1000 or p_reason is null or length(trim(p_reason)) not between 1 and 500 then raise exception 'Invalid invitation snapshot' using errcode='22023';end if;
 if exists(select 1 from unnest(v_roster) x where not exists(select 1 from public.members m where m.id=x and m.status='active' and not m.password_change_required and m.auth_user_id is not null)) then raise exception 'Invitation eligibility changed' using errcode='22023';end if;
 update public.activities set approved_by=a,status='published' where id=p_activity;
 insert into public.audit_events(actor_id,action,target_type,target_id,reason) values(a,'activity.publish_voluntary','activity',p_activity::text,trim(p_reason));
 return 'published';
end $$;
create function public.close_voluntary_registration(p_user uuid,p_session uuid,p_activity uuid,p_reason text)
returns jsonb language plpgsql security invoker set search_path='' as $$
declare a uuid; v public.activities%rowtype; n integer;
begin
 a:=public.require_activity_actor(p_user,p_session);
 if p_reason is null or length(trim(p_reason)) not between 1 and 500 then raise exception 'Invalid reason' using errcode='22023';end if;
 select * into v from public.activities where id=p_activity and archived_at is null and status='published' and participation_mode='voluntary' for update;
 if not found then raise exception 'Registration unavailable' using errcode='22023';end if;
 if not exists(select 1 from public.members m where m.id=a and (m.role='super_admin' or (m.role='admin' and (exists(select 1 from public.admin_permissions g where g.member_id=a and g.permission_key='attendance.manage') or (v.created_by=a and exists(select 1 from public.admin_permissions g where g.member_id=a and g.permission_key='activities.manage')))))) then raise exception 'Permission required' using errcode='42501';end if;
 if v.registration_closed_at is not null then return jsonb_build_object('closed',true,'count',(select count(*) from public.activity_roster where activity_id=p_activity));end if;
 if v.attendance_finalised_at is not null or exists(select 1 from public.attendance_sessions where activity_id=p_activity) or exists(select 1 from public.activity_roster where activity_id=p_activity) then raise exception 'Registration state invalid' using errcode='22023';end if;
 insert into public.activity_roster(activity_id,member_id)
 select p_activity,r.member_id from public.activity_voluntary_rsvps r join public.members m on m.id=r.member_id where r.activity_id=p_activity and r.response='going' and m.status='active' and not m.password_change_required and m.auth_user_id is not null;
 get diagnostics n=row_count;
 if n=0 then raise exception 'No eligible confirmed RSVPs' using errcode='22023';end if;
 update public.activities set registration_closed_at=now() where id=p_activity;
 insert into public.audit_events(actor_id,action,target_type,target_id,reason) values(a,'activity.voluntary_roster_confirmed','activity',p_activity::text,jsonb_build_object('count',n,'reason',trim(p_reason))::text);
 return jsonb_build_object('closed',true,'count',n);
end $$;
create function public.owner_set_activity_expense(p_user uuid,p_session uuid,p_activity uuid,p_expense bigint,p_reason text)
returns boolean language plpgsql security invoker set search_path='' as $$
declare a uuid; old_amount bigint;
begin
 a:=public.require_activity_actor(p_user,p_session);perform public.require_provisioning_owner(a,p_session);
 if p_expense is null or p_expense not between 0 and 9007199254740991 or p_reason is null or length(trim(p_reason)) not between 1 and 500 then raise exception 'Invalid expense' using errcode='22023';end if;
 select actual_budget_paise into old_amount from public.activities where id=p_activity and status in ('published','completed') and archived_at is null for update;
 if not found then raise exception 'Activity unavailable' using errcode='22023';end if;
 update public.activities set actual_budget_paise=p_expense where id=p_activity;
 insert into public.audit_events(actor_id,action,target_type,target_id,reason) values(a,'activity.expense_update','activity',p_activity::text,jsonb_build_object('old',old_amount::text,'new',p_expense::text,'reason',trim(p_reason))::text);
 return true;
end $$;
CREATE OR REPLACE FUNCTION public.transition_activity(p_user uuid, p_session uuid, p_activity uuid, p_next text, p_roster uuid[], p_reason text)
 RETURNS text
 LANGUAGE plpgsql
 SET search_path TO ''
AS $function$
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
   if v_activity.participation_mode='voluntary' then raise exception 'Use voluntary publication workflow' using errcode='22023';end if;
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
end $function$
;
CREATE OR REPLACE FUNCTION public.set_my_rsvp(p_user uuid, p_session uuid, p_activity uuid, p_response text)
 RETURNS text
 LANGUAGE plpgsql
 SET search_path TO ''
AS $function$
declare v_actor uuid;
begin
 v_actor:=public.require_activity_actor(p_user,p_session);
 if p_response is null or p_response not in ('going','not_going','maybe') then raise exception 'Invalid response' using errcode='22023'; end if;
 if exists(select 1 from public.activities a where a.id=p_activity and a.participation_mode='voluntary') then
   perform 1 from public.activities a join public.activity_proposed_roster r on r.activity_id=a.id where a.id=p_activity and r.member_id=v_actor and a.status='published' and a.archived_at is null and a.starts_at>now() and a.registration_closed_at is null for update of a;
   if not found then raise exception 'Voluntary registration unavailable' using errcode='42501';end if;
   insert into public.activity_voluntary_rsvps(activity_id,member_id,response,updated_at) values(p_activity,v_actor,p_response,now()) on conflict(activity_id,member_id) do update set response=excluded.response,updated_at=excluded.updated_at;
   return p_response;
 end if;
 perform 1 from public.activities a join public.activity_roster r on r.activity_id=a.id where a.id=p_activity and r.member_id=v_actor and a.status='published' and a.archived_at is null and a.starts_at>now() for update of a;
 if not found then raise exception 'Activity unavailable' using errcode='42501'; end if;
 insert into public.rsvps(activity_id,member_id,response,updated_at) values(p_activity,v_actor,p_response,now()) on conflict(activity_id,member_id) do update set response=excluded.response,updated_at=excluded.updated_at;
 return p_response;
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
 case when manage or attendance then v.planned_budget_paise::text else null end as planned_budget_paise,
 case when manage or attendance then v.actual_budget_paise::text else null end as actual_budget_paise,
 case when manage and (r='super_admin' or v.created_by=a) and v.status='pending_approval' then (select coalesce(jsonb_agg(jsonb_build_object('id',m.id,'full_name',m.full_name,'username',m.username) order by m.full_name,m.id),'[]'::jsonb) from public.activity_proposed_roster x join public.members m on m.id=x.member_id where x.activity_id=v.id) else null end as proposed_members,
 exists(select 1 from public.activity_roster x where x.activity_id=v.id and x.member_id=a) as my_participation,
 (v.participation_mode='voluntary' and exists(select 1 from public.activity_proposed_roster x where x.activity_id=v.id and x.member_id=a)) as my_invited,
 case when v.status in ('published','completed') then case when v.participation_mode='voluntary' then (select x.response from public.activity_voluntary_rsvps x where x.activity_id=v.id and x.member_id=a) else (select x.response from public.rsvps x where x.activity_id=v.id and x.member_id=a) end else null end as my_rsvp
 from public.activities v where v.archived_at is null and (r='super_admin' or (manage and v.created_by=a) or (attendance and v.status in ('published','completed')) or (v.status in ('published','completed') and (exists(select 1 from public.activity_roster x where x.activity_id=v.id and x.member_id=a) or (v.participation_mode='voluntary' and exists(select 1 from public.activity_proposed_roster x where x.activity_id=v.id and x.member_id=a))))) order by starts_at desc,id limit p_limit offset p_offset)q));
end $function$
;
CREATE OR REPLACE FUNCTION public.open_qr_session(p_user uuid, p_session uuid, p_activity uuid, p_purpose text, p_lat numeric, p_lon numeric)
 RETURNS uuid
 LANGUAGE plpgsql
 SET search_path TO ''
AS $function$
declare v_actor uuid; a public.activities%rowtype; c public.club_settings%rowtype; v_id uuid; v_close timestamptz;
begin
 v_actor:=public.require_activity_actor(p_user,p_session,'attendance.manage');
 if p_purpose is null or p_purpose not in ('attendance_checkin','attendance_checkout') or p_lat is null or p_lat not between -90 and 90 or p_lon is null or p_lon not between -180 and 180 then raise exception 'Invalid session' using errcode='22023'; end if;
 select * into c from public.club_settings where singleton for share;
 if not found then raise exception 'Settings unavailable' using errcode='22023'; end if;
 a:=public.lock_attendance_register(p_activity);
 if (a.participation_mode='voluntary' and a.registration_closed_at is null) or not exists(select 1 from public.activity_roster where activity_id=p_activity) then raise exception 'Confirm participant roster first' using errcode='22023';end if;
 if a.status<>'published' or a.starts_at>now() or (p_purpose='attendance_checkin' and a.ends_at<=now()) then raise exception 'Activity unavailable for QR' using errcode='22023'; end if;
 update public.attendance_sessions set status='closed' where activity_id=p_activity and status='open' and closes_at<=now();
 if exists(select 1 from public.attendance_sessions where activity_id=p_activity and status='open') then raise exception 'Close existing session first' using errcode='22023'; end if;
 v_close:=now()+make_interval(mins=>c.attendance_session_minutes);
 if p_purpose='attendance_checkin' then v_close:=least(v_close,a.ends_at); end if;
 insert into public.attendance_sessions(activity_id,opened_by,opens_at,closes_at,rotation_seconds,config_version,latitude,longitude,radius_meters,purpose)
 values(p_activity,v_actor,now(),v_close,c.qr_rotation_seconds,c.version,p_lat,p_lon,c.radius_meters,p_purpose) returning id into v_id;
 insert into public.audit_events(actor_id,action,target_type,target_id,reason) values(v_actor,'attendance.qr_open','attendance_session',v_id::text,p_purpose);
 return v_id;
end $function$
;
CREATE OR REPLACE FUNCTION public.commit_verified_qr_attendance(p_user uuid, p_session uuid, p_binding_hash text, p_challenge uuid, p_challenge_hash text, p_credential text, p_counter bigint, p_rp text, p_origin text, p_backup_eligible boolean, p_backup_state boolean, p_lat numeric, p_lon numeric, p_accuracy numeric)
 RETURNS jsonb
 LANGUAGE plpgsql
 SET search_path TO ''
AS $function$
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
   insert into public.attendance_records(activity_id,member_id,status,method,checked_in_at,updated_by,updated_at,qr_checkin_binding_id)
   values(a.id,v_member,v_status,'qr',v_now,v_member,v_now,b.id) on conflict(activity_id,member_id) do update set status=excluded.status,method='qr',checked_in_at=excluded.checked_in_at,updated_by=excluded.updated_by,updated_at=excluded.updated_at,qr_checkin_binding_id=excluded.qr_checkin_binding_id;
   v_minutes:=0;
 else
   if not found or r.qr_checkin_binding_id is distinct from b.id or r.method is distinct from 'qr' or r.status not in ('present','late') or r.checked_in_at is null or r.checked_out_at is not null or v_now<r.checked_in_at then raise exception 'Checkout unavailable' using errcode='22023'; end if;
   v_status:=r.status;
   -- Conservative proposed policy: scheduled overlap only; provisional until approved.
   v_minutes:=least(2147483647::numeric,greatest(0::numeric,floor(extract(epoch from (least(v_now,a.ends_at)-greatest(r.checked_in_at,a.starts_at)))/60)))::integer;
   update public.attendance_records set checked_out_at=v_now,provisional_minutes=v_minutes,updated_by=v_member,updated_at=v_now where activity_id=a.id and member_id=v_member;
 end if;
 insert into public.audit_events(actor_id,action,target_type,target_id,reason) values(v_member,case when c.purpose='attendance_checkin' then 'attendance.qr_checkin' else 'attendance.qr_checkout' end,'attendance_record',a.id::text||':'||v_member::text,jsonb_build_object('session',s.id,'status',v_status,'provisional_minutes',v_minutes)::text);
 return jsonb_build_object('status',v_status,'timestamp',v_now,'provisional_minutes',v_minutes,'credited',false);
end $function$
;
revoke all on function public.submit_voluntary_activity(uuid,uuid,text,text,text,text,timestamptz,timestamptz,bigint,text,uuid[],uuid[],uuid[],uuid[]),public.close_voluntary_registration(uuid,uuid,uuid,text),public.owner_set_activity_expense(uuid,uuid,uuid,bigint,text) from public,anon,authenticated;
grant execute on function public.submit_voluntary_activity(uuid,uuid,text,text,text,text,timestamptz,timestamptz,bigint,text,uuid[],uuid[],uuid[],uuid[]),public.close_voluntary_registration(uuid,uuid,uuid,text),public.owner_set_activity_expense(uuid,uuid,uuid,bigint,text) to service_role;