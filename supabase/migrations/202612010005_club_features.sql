create table public.club_push_devices(
 id uuid primary key default gen_random_uuid(),member_id uuid not null references public.members(id),endpoint text unique not null,
 sent_at timestamptz not null default now(),queued_until timestamptz,claim uuid,retry_at timestamptz
);
alter table public.club_push_devices enable row level security;
revoke all on public.club_push_devices from public, anon, authenticated;
grant select,insert,update,delete on public.club_push_devices to service_role;
create function public.set_club_push(p_user uuid,p_session uuid,p_endpoint text,p_enable boolean) returns boolean language plpgsql set search_path='' as $$
declare actor uuid:=public.require_activity_actor(p_user,p_session);
begin
 if p_enable then
 insert into public.club_push_devices(member_id,endpoint) values(actor,p_endpoint)
 on conflict(endpoint) do update set member_id=excluded.member_id,sent_at=now(),claim=null,retry_at=null,queued_until=null;
 else delete from public.club_push_devices where member_id=actor and endpoint=p_endpoint;
 end if;return true;
end $$;
create function public.claim_club_push() returns jsonb language sql set search_path='' as $$
 with batch as (select d.id,(select max(n.created_at) from public.club_notifications n where n.member_id=d.member_id and n.read_at is null and n.created_at>d.sent_at) latest
 from public.club_push_devices d join public.members m on m.id=d.member_id and m.status='active'
 where coalesce(d.retry_at,'-infinity')<=now() and exists(select from public.club_notifications n where n.member_id=d.member_id and n.read_at is null and n.created_at>d.sent_at)
 order by d.sent_at limit 16 for update of d skip locked),
 claimed as(update public.club_push_devices d set queued_until=b.latest,claim=gen_random_uuid(),retry_at=now()+interval '2 minutes' from batch b where d.id=b.id returning d.id,d.endpoint,d.claim)
 select coalesce(jsonb_agg(to_jsonb(claimed)),'[]'::jsonb) from claimed
$$;
create function public.finish_club_push(p_id uuid,p_claim uuid,p_status integer) returns boolean language plpgsql set search_path='' as $$
begin
 if p_status in (404,410) then delete from public.club_push_devices where id=p_id and claim=p_claim;
 else update public.club_push_devices set sent_at=case when p_status between 200 and 299 then queued_until else sent_at end,claim=null,retry_at=case when p_status between 200 and 299 then null else now()+interval '10 minutes' end where id=p_id and claim=p_claim;end if;
 return found;
end $$;
revoke all on function public.set_club_push(uuid,uuid,text,boolean),public.claim_club_push(),public.finish_club_push(uuid,uuid,integer) from public,anon,authenticated;
grant execute on function public.set_club_push(uuid,uuid,text,boolean),public.claim_club_push(),public.finish_club_push(uuid,uuid,integer) to service_role;
create function public.review_activity_sheet_edits(p_user uuid,p_session uuid,p_rows jsonb,p_apply boolean) returns integer
language plpgsql set search_path='' as $$
declare actor uuid:=public.require_activity_actor(p_user,p_session);item jsonb;a public.activities%rowtype;counter integer:=0;
begin
 perform public.require_provisioning_owner(actor,p_session);
 if jsonb_typeof(p_rows)<>'array' or jsonb_array_length(p_rows) not between 1 and 50 then raise exception 'Invalid batch' using errcode='22023'; end if;
 for item in select value from jsonb_array_elements(p_rows) order by value->>'id' loop
 select * into strict a from public.activities where id=(item->>'id')::uuid for update;
 if a.status not in ('draft','pending_approval') or a.archived_at is not null or a.title is distinct from item->>'title' or coalesce(a.venue,'') is distinct from item->>'venue'
 or length(trim(item->>'newTitle')) not between 1 and 150 or length(item->>'newVenue')>300 then raise exception 'Changed or ineligible activity' using errcode='22023'; end if;
 if p_apply then
 update public.activities set title=trim(item->>'newTitle'),venue=item->>'newVenue' where id=a.id;
 insert into public.audit_events(actor_id,action,target_type,target_id,reason) values(actor,'activity.sheet_edit','activity',a.id::text,jsonb_build_object('old_title',a.title,'old_venue',a.venue,'new_title',item->>'newTitle','new_venue',item->>'newVenue')::text);
 end if;counter:=counter+1;
 end loop;return counter;
end $$;
revoke all on function public.review_activity_sheet_edits(uuid,uuid,jsonb,boolean) from public,anon,authenticated;
grant execute on function public.review_activity_sheet_edits(uuid,uuid,jsonb,boolean) to service_role;
create function public.department_member_allowed(p_actor uuid,p_member uuid) returns boolean language sql stable set search_path='' as $$
 select not exists(select from public.members where id=p_actor and role='admin') or exists(
 select from public.club_department_members a join public.club_departments d on d.id=a.department_id and d.archived_at is null
 join public.club_department_members m using(department_id) where a.member_id=p_actor and m.member_id=p_member)
$$;
create function public.department_activity_allowed(p_user uuid,p_activity uuid) returns boolean language sql stable set search_path='' as $$
 select case when m.role<>'admin' then true else
 exists(select from public.activity_proposed_roster where activity_id=p_activity union all select from public.activity_roster where activity_id=p_activity)
 and not exists(select from (select member_id from public.activity_proposed_roster where activity_id=p_activity union select member_id from public.activity_roster where activity_id=p_activity) participants where not public.department_member_allowed(m.id,participants.member_id)) end
 from public.members m where auth_user_id=p_user and status='active'
$$;
revoke all on function public.department_member_allowed(uuid,uuid),public.department_activity_allowed(uuid,uuid) from public,anon,authenticated;
grant execute on function public.department_member_allowed(uuid,uuid),public.department_activity_allowed(uuid,uuid) to service_role;
CREATE OR REPLACE FUNCTION public.mark_manual_attendance(p_user uuid, p_session uuid, p_activity uuid, p_member uuid, p_status text, p_reason text)
 RETURNS void
 LANGUAGE plpgsql
 SET search_path TO ''
AS $function$
declare v_actor uuid;
begin
 if p_activity is not null and public.department_activity_allowed(p_user,p_activity) is not true then raise exception 'Activity outside assigned departments' using errcode='42501'; end if;
 v_actor:=public.require_activity_actor(p_user,p_session,'attendance.manage');
 perform public.write_manual_attendance(v_actor,p_activity,p_member,p_status,'manual',p_reason);
end $function$;

CREATE OR REPLACE FUNCTION public.transition_activity(p_user uuid, p_session uuid, p_activity uuid, p_next text, p_roster uuid[], p_reason text)
 RETURNS text
 LANGUAGE plpgsql
 SET search_path TO ''
AS $function$
declare v_actor uuid; v_role text; v_activity public.activities%rowtype; v_count integer;
begin
 if p_activity is not null and public.department_activity_allowed(p_user,p_activity) is not true then raise exception 'Activity outside assigned departments' using errcode='42501'; end if;
 v_actor:=public.require_activity_actor(p_user,p_session,'activities.manage');
 select public.workspace_role_for(p_session,id,role) into v_role from public.members where id=v_actor;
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
end $function$;

CREATE OR REPLACE FUNCTION public.review_attendance_request(p_user uuid, p_session uuid, p_request uuid, p_approve boolean, p_status text, p_reason text)
 RETURNS text
 LANGUAGE plpgsql
 SET search_path TO ''
AS $function$
declare v_actor uuid; r public.attendance_requests%rowtype; a public.activities%rowtype; v_result text;
begin
 v_actor:=public.require_activity_actor(p_user,p_session,'attendance.review');
 if p_approve is null or p_reason is null or length(trim(p_reason)) not between 1 and 500 then raise exception 'Invalid review' using errcode='22023'; end if;
 select * into r from public.attendance_requests where id=p_request;
 if not found or not public.department_activity_allowed(p_user,r.activity_id) or r.member_id=v_actor then raise exception 'Request unavailable or self review' using errcode='42501'; end if;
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
end $function$;

CREATE OR REPLACE FUNCTION public.set_attendance_finalised(p_user uuid, p_session uuid, p_activity uuid, p_finalise boolean, p_reason text)
 RETURNS boolean
 LANGUAGE plpgsql
 SET search_path TO ''
AS $function$
declare v_actor uuid; a public.activities%rowtype;
begin
 if p_activity is not null and public.department_activity_allowed(p_user,p_activity) is not true then raise exception 'Activity outside assigned departments' using errcode='42501'; end if;
 v_actor:=public.require_activity_actor(p_user,p_session,'attendance.manage');
 if p_finalise is null or p_reason is null or length(trim(p_reason)) not between 1 and 500 then raise exception 'Invalid action' using errcode='22023'; end if;
 select * into a from public.activities where id=p_activity and status in ('published','completed') and archived_at is null for update;
 if not found then raise exception 'Activity unavailable' using errcode='22023'; end if;
 if p_finalise then
   if a.attendance_finalised_at is not null then return false; end if;
   if a.ends_at>now() or exists(select 1 from public.attendance_sessions where activity_id=p_activity and status='open') or exists(select 1 from public.attendance_requests where activity_id=p_activity and status='pending') or not exists(select 1 from public.activity_roster where activity_id=p_activity) or exists(select 1 from public.activity_roster e left join public.attendance_records t on t.activity_id=e.activity_id and t.member_id=e.member_id where e.activity_id=p_activity and (t.status is null or t.status='unmarked')) then raise exception 'Resolve session, roster and pending requests before finalisation' using errcode='22023'; end if;
   update public.activities set attendance_finalised_at=now(),attendance_finalised_by=v_actor where id=p_activity;
 else
   if not exists(select 1 from public.members where id=v_actor and public.workspace_role_for(p_session,id,role)='super_admin') then raise exception 'Owner required' using errcode='42501'; end if;
   if a.attendance_finalised_at is null then return false; end if;
   update public.activities set attendance_finalised_at=null,attendance_finalised_by=null where id=p_activity;
 end if;
 insert into public.audit_events(actor_id,action,target_type,target_id,reason) values(v_actor,case when p_finalise then 'attendance.finalise' else 'attendance.reopen' end,'activity',p_activity::text,trim(p_reason));
 return true;
end $function$;

CREATE OR REPLACE FUNCTION public.open_qr_session(p_user uuid, p_session uuid, p_activity uuid, p_purpose text, p_lat numeric, p_lon numeric)
 RETURNS uuid
 LANGUAGE plpgsql
 SET search_path TO ''
AS $function$
declare v_actor uuid; a public.activities%rowtype; c public.club_settings%rowtype; v_id uuid; v_close timestamptz;
begin
 if p_activity is not null and public.department_activity_allowed(p_user,p_activity) is not true then raise exception 'Activity outside assigned departments' using errcode='42501'; end if;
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
end $function$;

CREATE OR REPLACE FUNCTION public.close_qr_session(p_user uuid, p_session uuid, p_activity uuid, p_qr_session uuid, p_reason text)
 RETURNS boolean
 LANGUAGE plpgsql
 SET search_path TO ''
AS $function$
declare v_actor uuid;
begin
 if p_activity is not null and public.department_activity_allowed(p_user,p_activity) is not true then raise exception 'Activity outside assigned departments' using errcode='42501'; end if;
 v_actor:=public.require_activity_actor(p_user,p_session,'attendance.manage');
 if p_reason is null or length(trim(p_reason)) not between 1 and 500 then raise exception 'Invalid reason' using errcode='22023'; end if;
 perform public.lock_attendance_register(p_activity);
 update public.attendance_sessions set status='closed' where id=p_qr_session and activity_id=p_activity and status='open';
 if not found then return false; end if;
 insert into public.audit_events(actor_id,action,target_type,target_id,reason) values(v_actor,'attendance.qr_close','attendance_session',p_qr_session::text,trim(p_reason));
 return true;
end $function$;

CREATE OR REPLACE FUNCTION public.get_qr_window(p_user uuid, p_session uuid, p_activity uuid, p_qr_session uuid)
 RETURNS jsonb
 LANGUAGE plpgsql
 SET search_path TO ''
AS $function$
declare s public.attendance_sessions%rowtype; w jsonb;
begin
 if p_activity is not null and public.department_activity_allowed(p_user,p_activity) is not true then raise exception 'Activity outside assigned departments' using errcode='42501'; end if;
 perform public.require_activity_actor(p_user,p_session,'attendance.manage');
 perform public.lock_attendance_register(p_activity);
 select * into s from public.attendance_sessions where id=p_qr_session and activity_id=p_activity and status='open' for share;
 if not found then raise exception 'QR unavailable' using errcode='22023'; end if;
 w:=public.qr_window_at(s.opens_at,s.closes_at,s.rotation_seconds,clock_timestamp());
 if w is null then raise exception 'QR unavailable' using errcode='22023'; end if;
 return w||jsonb_build_object('session_id',s.id,'activity_id',s.activity_id,'version',s.config_version::text,'purpose',s.purpose);
end $function$;

CREATE OR REPLACE FUNCTION public.export_finalised_event_csv(p_user uuid, p_session uuid, p_activity uuid)
 RETURNS text
 LANGUAGE plpgsql
 SET search_path TO ''
AS $function$
declare v_actor uuid; a public.activities%rowtype; v_count bigint; v_csv text;
begin
 if p_activity is not null and public.department_activity_allowed(p_user,p_activity) is not true then raise exception 'Activity outside assigned departments' using errcode='42501'; end if;
 v_actor:=public.require_activity_actor(p_user,p_session,'reports.export');
 select * into a from public.activities where id=p_activity and status in ('published','completed') and archived_at is null and attendance_finalised_at is not null for share;
 if not found then raise exception 'Finalised activity unavailable' using errcode='22023'; end if;
 select count(*) into v_count from public.activity_roster where activity_id=p_activity;
 if v_count>10000 then raise exception 'Export exceeds row limit' using errcode='22023'; end if;
 select 'username,member_name,activity,activity_date_ist,attendance_status,method,approved_minutes,provisional_minutes'||chr(13)||chr(10)||
 coalesce(string_agg(public.csv_text_cell(m.username)||','||public.csv_text_cell(m.full_name)||','||public.csv_text_cell(a.title)||','||public.csv_text_cell(to_char(a.starts_at at time zone 'Asia/Kolkata','YYYY-MM-DD'))||','||public.csv_text_cell(coalesce(t.status,'unmarked'))||','||public.csv_text_cell(t.method)||','||(case when t.status in ('present','late') then coalesce(t.credited_minutes,0) else 0 end)::text||','||coalesce(t.provisional_minutes,0)::text,chr(13)||chr(10) order by m.username,m.id),'') into v_csv
 from public.activity_roster e join public.members m on m.id=e.member_id left join public.attendance_records t on t.activity_id=e.activity_id and t.member_id=e.member_id
 where e.activity_id=p_activity;
 if octet_length(v_csv)>2000000 then raise exception 'Export exceeds size limit' using errcode='22023'; end if;
 insert into public.audit_events(actor_id,action,target_type,target_id,reason) values(v_actor,'reports.csv_export','activity',p_activity::text,jsonb_build_object('rows',v_count,'finalised_only',true)::text);
 return v_csv;
end $function$;

CREATE OR REPLACE FUNCTION public.register_private_activity_media(p_user uuid, p_session uuid, p_activity uuid, p_drive_file_id text, p_kind text, p_mime text, p_bytes bigint)
 RETURNS uuid
 LANGUAGE plpgsql
 SET search_path TO ''
AS $function$
declare v_actor uuid; v_id uuid;
begin
 if p_activity is not null and public.department_activity_allowed(p_user,p_activity) is not true then raise exception 'Activity outside assigned departments' using errcode='42501'; end if;
 v_actor:=public.require_activity_actor(p_user,p_session,'media.upload');
 if p_drive_file_id is null or p_drive_file_id !~ '^[A-Za-z0-9_-]{1,200}$' or p_kind is null or p_kind not in ('photo','video') or p_mime is null or p_bytes is null or p_bytes<1 or
 not ((p_kind='photo' and p_mime in ('image/jpeg','image/png','image/webp') and p_bytes<=10485760) or (p_kind='video' and p_mime in ('video/mp4','video/webm') and p_bytes<=104857600)) then raise exception 'Invalid media' using errcode='22023'; end if;
 perform 1 from public.activities where id=p_activity and archived_at is null and status in ('published','completed') for share;
 if not found then raise exception 'Activity unavailable' using errcode='22023'; end if;
 -- The trusted upload handler must verify the real private file and metadata before calling.
 insert into public.media_assets(activity_id,uploaded_by,drive_file_id,kind,mime_type,byte_size,visibility)
 values(p_activity,v_actor,p_drive_file_id,p_kind,p_mime,p_bytes,'admin_only') returning id into v_id;
 insert into public.audit_events(actor_id,action,target_type,target_id) values(v_actor,'media.register','media_asset',v_id::text);
 return v_id;
end $function$;

CREATE OR REPLACE FUNCTION public.set_activity_media_visibility(p_user uuid, p_session uuid, p_asset uuid, p_visibility text, p_reason text)
 RETURNS boolean
 LANGUAGE plpgsql
 SET search_path TO ''
AS $function$
declare v_actor uuid; m public.media_assets%rowtype;
begin
 v_actor:=public.require_activity_actor(p_user,p_session);
 if not exists(select 1 from public.members where id=v_actor and public.workspace_role_for(p_session,id,role)='super_admin') then raise exception 'Owner required' using errcode='42501'; end if;
 if p_visibility is null or p_visibility not in ('published','admin_only','owner_only') or p_reason is null or length(trim(p_reason)) not between 1 and 500 then raise exception 'Invalid visibility' using errcode='22023'; end if;
 select * into m from public.media_assets where id=p_asset and activity_id is not null and archived_at is null and kind in ('photo','video') for update;
 if not found then raise exception 'Media unavailable' using errcode='22023'; end if;
 if m.visibility=p_visibility then return false; end if;
 update public.media_assets set visibility=p_visibility where id=p_asset;
 insert into public.audit_events(actor_id,action,target_type,target_id,reason) values(v_actor,'media.visibility','media_asset',p_asset::text,jsonb_build_object('before',m.visibility,'after',p_visibility,'reason',trim(p_reason))::text);
 return true;
end $function$;

CREATE OR REPLACE FUNCTION public.request_sheets_report(p_user uuid, p_session uuid, p_activity uuid, p_request uuid)
 RETURNS uuid
 LANGUAGE plpgsql
 SET search_path TO ''
AS $function$
declare v_actor uuid; v_key text; v_id uuid;
begin
 if p_activity is not null and public.department_activity_allowed(p_user,p_activity) is not true then raise exception 'Activity outside assigned departments' using errcode='42501'; end if;
 v_actor:=public.require_activity_actor(p_user,p_session,'reports.export');
 if p_request is null then raise exception 'Request required' using errcode='22023'; end if;
 perform 1 from public.activities where id=p_activity and archived_at is null and status in ('published','completed') and attendance_finalised_at is not null for share;
 if not found then raise exception 'Finalised event unavailable' using errcode='22023'; end if;
 v_key:='sheets_export:'||v_actor::text||':'||p_activity::text||':'||p_request::text;
 insert into public.integration_jobs(kind,idempotency_key,requested_by,activity_id) values('sheets_export',v_key,v_actor,p_activity) on conflict(idempotency_key) do nothing returning id into v_id;
 if v_id is null then select id into v_id from public.integration_jobs where idempotency_key=v_key and requested_by=v_actor and activity_id=p_activity and kind='sheets_export';
 else insert into public.audit_events(actor_id,action,target_type,target_id) values(v_actor,'reports.sheets_request','integration_job',v_id::text); end if;
 return v_id;
end $function$;

CREATE OR REPLACE FUNCTION public.create_club_task(p_user uuid, p_session uuid, p_title text, p_description text, p_assignee uuid, p_activity uuid DEFAULT NULL::uuid, p_due timestamp with time zone DEFAULT NULL::timestamp with time zone)
 RETURNS uuid
 LANGUAGE plpgsql
 SET search_path TO ''
AS $function$
declare v_actor uuid; v_id uuid;
begin
 if p_activity is not null and public.department_activity_allowed(p_user,p_activity) is not true then raise exception 'Activity outside assigned departments' using errcode='42501'; end if;
 v_actor:=public.require_activity_actor(p_user,p_session,'tasks.manage');
 if p_title is null or length(trim(p_title)) not between 1 and 150 or p_description is null or length(p_description)>4000 or (p_due is not null and (not isfinite(p_due) or p_due<=now())) then raise exception 'Invalid task' using errcode='22023'; end if;
 perform 1 from public.members where id=p_assignee and status='active' and not password_change_required;
 if not found then raise exception 'Assignee unavailable' using errcode='22023'; end if;
 if p_activity is not null then
 perform 1 from public.activity_roster r join public.activities a on a.id=r.activity_id where r.activity_id=p_activity and r.member_id=p_assignee and a.status='published' and a.archived_at is null;
 if not found then raise exception 'Activity or eligibility unavailable' using errcode='22023'; end if;
 end if;
 insert into public.club_tasks(title,description,assignee_id,created_by,activity_id,due_at) values(trim(p_title),p_description,p_assignee,v_actor,p_activity,p_due) returning id into v_id;
 insert into public.audit_events(actor_id,action,target_type,target_id) values(v_actor,'task.created','task',v_id::text);
 return v_id;
end $function$;

CREATE OR REPLACE FUNCTION public.issue_club_certificate(p_user uuid, p_session uuid, p_activity uuid, p_member uuid, p_kind text)
 RETURNS uuid
 LANGUAGE plpgsql
 SET search_path TO ''
AS $function$
declare v_actor uuid; v_name text; v_title text; v_id uuid; v_template uuid; v_date date;
begin
 if p_activity is not null and public.department_activity_allowed(p_user,p_activity) is not true then raise exception 'Activity outside assigned departments' using errcode='42501'; end if;
 v_actor:=public.require_activity_actor(p_user,p_session,'certificates.manage');
 if p_kind is null or p_kind not in ('participation','appreciation','achievement','volunteering','committee_recognition') then raise exception 'Invalid certificate type' using errcode='22023'; end if;
 if p_kind<>'participation' and not exists(select 1 from public.members where id=v_actor and public.workspace_role_for(p_session,id,role)='super_admin') then raise exception 'Owner approval required' using errcode='42501'; end if;
 select a.title,(a.starts_at at time zone 'Asia/Kolkata')::date into v_title,v_date from public.activities a where a.id=p_activity and a.status in ('published','completed') and a.archived_at is null and a.attendance_finalised_at is not null for share;
 if not found then raise exception 'Finalised activity unavailable' using errcode='22023'; end if;
 select m.full_name into v_name from public.attendance_records t join public.members m on m.id=t.member_id where t.activity_id=p_activity and t.member_id=p_member and t.status in ('present','late') and m.status='active' and not m.password_change_required;
 if not found then raise exception 'Eligible attendance unavailable' using errcode='22023'; end if;
 select id into v_template from public.certificate_template_versions where kind=p_kind order by version desc limit 1;
 insert into public.club_certificates(activity_id,member_id,kind,recipient_name,activity_title,issued_by,template_version_id,activity_date) values(p_activity,p_member,p_kind,v_name,v_title,v_actor,v_template,v_date) on conflict(activity_id,member_id,kind) where revoked_at is null do nothing returning id into v_id;
 if v_id is null then select id into v_id from public.club_certificates where activity_id=p_activity and member_id=p_member and kind=p_kind and revoked_at is null;return v_id;end if;
 insert into public.club_notifications(member_id,kind,title,body,source_id) values(p_member,'certificate','Certificate issued','A certificate is available in your account.',v_id);
 insert into public.audit_events(actor_id,action,target_type,target_id) values(v_actor,'certificate.issued','certificate',v_id::text);
 return v_id;
end $function$;

CREATE OR REPLACE FUNCTION public.bulk_finalise_attendance(p_user uuid, p_session uuid, p_activity uuid, p_reason text)
 RETURNS jsonb
 LANGUAGE plpgsql
 SET search_path TO ''
AS $function$
declare a uuid; v public.activities%rowtype; n integer;
begin
 if p_activity is not null and public.department_activity_allowed(p_user,p_activity) is not true then raise exception 'Activity outside assigned departments' using errcode='42501'; end if;
 a:=public.require_activity_actor(p_user,p_session,'attendance.manage');
 if p_reason is null or length(trim(p_reason)) not between 1 and 500 then raise exception 'Invalid reason' using errcode='22023';end if;
 select * into v from public.activities where id=p_activity and status in ('published','completed') and archived_at is null for update;
 if not found then raise exception 'Activity unavailable' using errcode='22023';end if;
 if v.attendance_finalised_at is not null then return jsonb_build_object('changed',false,'auto_absent',0);end if;
 if v.ends_at>now() or exists(select 1 from public.attendance_sessions where activity_id=p_activity and status='open') or exists(select 1 from public.attendance_requests where activity_id=p_activity and status='pending') or exists(select 1 from public.security_events where activity_id=p_activity and reviewed_at is null) or not exists(select 1 from public.activity_roster where activity_id=p_activity) then raise exception 'Resolve open sessions and exceptions first' using errcode='22023';end if;
 if exists(select 1 from public.attendance_records where activity_id=p_activity and status='unmarked' and (method='qr' or checked_in_at is not null or checked_out_at is not null or credited_minutes>0 or provisional_minutes>0)) then raise exception 'Unresolved attendance evidence' using errcode='22023';end if;
 insert into public.attendance_records(activity_id,member_id,status,method,credited_minutes,updated_by,updated_at)
 select r.activity_id,r.member_id,'absent','manual',0,a,now() from public.activity_roster r left join public.attendance_records t on t.activity_id=r.activity_id and t.member_id=r.member_id where r.activity_id=p_activity and (t.status is null or t.status='unmarked')
 on conflict(activity_id,member_id) do update set status='absent',method='manual',updated_by=a,updated_at=now() where public.attendance_records.status='unmarked' and public.attendance_records.method is distinct from 'qr' and public.attendance_records.checked_in_at is null and public.attendance_records.checked_out_at is null and public.attendance_records.credited_minutes=0 and public.attendance_records.provisional_minutes=0;
 get diagnostics n=row_count;
 if not public.set_attendance_finalised(p_user,p_session,p_activity,true,p_reason) then raise exception 'Finalisation failed' using errcode='22023';end if;
 insert into public.audit_events(actor_id,action,target_type,target_id,reason) values(a,'attendance.bulk_absent','activity',p_activity::text,jsonb_build_object('auto_absent',n,'reason',trim(p_reason))::text);
 return jsonb_build_object('changed',true,'auto_absent',n);
end $function$;

CREATE OR REPLACE FUNCTION public.get_activity_selection_catalogue(p_user uuid, p_session uuid)
 RETURNS jsonb
 LANGUAGE plpgsql
 SET search_path TO ''
AS $function$
declare a uuid;
begin
 a:=public.require_activity_actor(p_user,p_session,'activities.manage');
 if (select count(*) from public.members where public.department_member_allowed(a,id) and status='active' and not password_change_required and auth_user_id is not null)>1000 or (select count(*) from public.club_departments d where (not exists(select from public.members where id=a and role='admin') or exists(select from public.club_department_members dm where dm.member_id=a and dm.department_id=d.id)) and archived_at is null)>100 then raise exception 'Catalogue exceeds limit' using errcode='22023';end if;
 return jsonb_build_object('departments',(select coalesce(jsonb_agg(jsonb_build_object('id',id,'name',name) order by name,id),'[]'::jsonb) from public.club_departments d where (not exists(select from public.members where id=a and role='admin') or exists(select from public.club_department_members dm where dm.member_id=a and dm.department_id=d.id)) and archived_at is null),
 'members',(select coalesce(jsonb_agg(jsonb_build_object('id',id,'full_name',full_name,'username',username) order by full_name,id),'[]'::jsonb) from public.members where public.department_member_allowed(a,id) and status='active' and not password_change_required and auth_user_id is not null));
end $function$;

CREATE OR REPLACE FUNCTION public.owner_publish_selected_activity(p_user uuid, p_session uuid, p_activity uuid, p_reason text)
 RETURNS text
 LANGUAGE plpgsql
 SET search_path TO ''
AS $function$
declare a uuid; v_roster uuid[]; v public.activities%rowtype;
begin
 if p_activity is not null and public.department_activity_allowed(p_user,p_activity) is not true then raise exception 'Activity outside assigned departments' using errcode='42501'; end if;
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
end $function$;

CREATE OR REPLACE FUNCTION public.get_activity_attendance_register(p_user uuid, p_session uuid, p_activity uuid, p_limit integer DEFAULT 50, p_offset integer DEFAULT 0)
 RETURNS jsonb
 LANGUAGE plpgsql
 SET search_path TO ''
AS $function$
declare actor uuid; role_name text; can_mark boolean; can_review boolean; can_alert boolean; a public.activities%rowtype;
begin
 if p_activity is not null and public.department_activity_allowed(p_user,p_activity) is not true then raise exception 'Activity outside assigned departments' using errcode='42501'; end if;
 actor:=public.require_activity_actor(p_user,p_session);
 select public.workspace_role_for(p_session,id,role) into role_name from public.members where id=actor;
 can_mark:=role_name='super_admin' or (role_name='admin' and exists(select 1 from public.admin_permissions where member_id=actor and permission_key='attendance.manage'));
 can_review:=role_name='super_admin' or (role_name='admin' and exists(select 1 from public.admin_permissions where member_id=actor and permission_key='attendance.review'));
 can_alert:=role_name='super_admin' or (role_name='admin' and exists(select 1 from public.admin_permissions where member_id=actor and permission_key='alerts.review'));
 if not (can_mark or can_review or can_alert) then raise exception 'Permission required' using errcode='42501';end if;
 if p_limit is null or p_limit not between 1 and 100 or p_offset is null or p_offset not between 0 and 100000 then raise exception 'Invalid page' using errcode='22023';end if;
 select * into a from public.activities where id=p_activity and archived_at is null and status in ('published','completed');
 if not found then raise exception 'Activity unavailable' using errcode='22023';end if;
 return jsonb_build_object('title',a.title,'finalised_at',a.attendance_finalised_at,'can_mark',can_mark,'can_review',can_review,'can_alert',can_alert,
 'counts',(select jsonb_build_object('expected',count(*),'present',count(*) filter(where t.status='present'),'late',count(*) filter(where t.status='late'),'absent',count(*) filter(where t.status='absent'),'excused',count(*) filter(where t.status='excused'),'unmarked',count(*) filter(where t.status is null or t.status='unmarked')) from public.activity_roster r left join public.attendance_records t on t.activity_id=r.activity_id and t.member_id=r.member_id where r.activity_id=p_activity),
 'pending_requests',(select count(*) from public.attendance_requests where activity_id=p_activity and status='pending'),
 'unreviewed_alerts',(select count(*) from public.security_events where activity_id=p_activity and reviewed_at is null),
 'open_sessions',(select count(*) from public.attendance_sessions where activity_id=p_activity and status='open'),
 'members',case when can_mark or can_review then (select coalesce(jsonb_agg(to_jsonb(q) order by full_name,id),'[]'::jsonb) from (select m.id,m.full_name,m.username,m.id=actor as is_self,coalesce(t.status,'unmarked') status,t.method,t.checked_in_at,t.checked_out_at,coalesce(t.credited_minutes,0) credited_minutes,coalesce(t.provisional_minutes,0) provisional_minutes from public.activity_roster r join public.members m on m.id=r.member_id left join public.attendance_records t on t.activity_id=r.activity_id and t.member_id=r.member_id where r.activity_id=p_activity order by m.full_name,m.id limit p_limit offset p_offset)q) else '[]'::jsonb end,
 'requests',case when can_review then (select coalesce(jsonb_agg(to_jsonb(q) order by created_at,id),'[]'::jsonb) from (select r.id,r.kind,r.reason,r.status,r.created_at,m.full_name,m.id=actor as is_self from public.attendance_requests r join public.members m on m.id=r.member_id where r.activity_id=p_activity and r.status='pending' order by r.created_at,r.id limit p_limit offset p_offset)q) else '[]'::jsonb end,
 'alerts',case when can_alert then (select coalesce(jsonb_agg(to_jsonb(q) order by created_at,id),'[]'::jsonb) from (select e.id::text id,e.event_type,e.reason_code,e.created_at,m.full_name,coalesce(m.id=actor,false) is_self from public.security_events e left join public.members m on m.id=e.member_id where e.activity_id=p_activity and e.reviewed_at is null order by e.created_at,e.id limit p_limit offset p_offset)q) else '[]'::jsonb end,
 'sessions',case when can_mark then (select coalesce(jsonb_agg(to_jsonb(q) order by opens_at desc,id),'[]'::jsonb) from (select id,purpose,opens_at,closes_at from public.attendance_sessions where activity_id=p_activity and status='open' order by opens_at desc,id limit p_limit offset p_offset)q) else '[]'::jsonb end);
end $function$;

CREATE OR REPLACE FUNCTION public.review_activity_security_alert(p_user uuid, p_session uuid, p_activity uuid, p_alert bigint, p_reason text)
 RETURNS boolean
 LANGUAGE plpgsql
 SET search_path TO ''
AS $function$
declare actor uuid;
begin
 if p_activity is not null and public.department_activity_allowed(p_user,p_activity) is not true then raise exception 'Activity outside assigned departments' using errcode='42501'; end if;
 actor:=public.require_activity_actor(p_user,p_session,'alerts.review');
 if p_alert is null or p_alert<1 or p_reason is null or length(trim(p_reason)) not between 1 and 500 then raise exception 'Invalid review' using errcode='22023';end if;
 perform 1 from public.activities where id=p_activity and archived_at is null for update;
 if not found then raise exception 'Activity unavailable' using errcode='22023';end if;
 update public.security_events set reviewed_by=actor,reviewed_at=now() where id=p_alert and activity_id=p_activity and reviewed_at is null and member_id is distinct from actor;
 if not found then raise exception 'Alert unavailable or self review prohibited' using errcode='42501';end if;
 insert into public.audit_events(actor_id,action,target_type,target_id,reason) values(actor,'security.alert_review','security_event',p_alert::text,trim(p_reason));
 return true;
end $function$;

CREATE OR REPLACE FUNCTION public.owner_set_activity_expense(p_user uuid, p_session uuid, p_activity uuid, p_expense bigint, p_reason text)
 RETURNS boolean
 LANGUAGE plpgsql
 SET search_path TO ''
AS $function$
declare a uuid; old_amount bigint;
begin
 if p_activity is not null and public.department_activity_allowed(p_user,p_activity) is not true then raise exception 'Activity outside assigned departments' using errcode='42501'; end if;
 a:=public.require_activity_actor(p_user,p_session);perform public.require_provisioning_owner(a,p_session);
 if p_expense is null or p_expense not between 0 and 9007199254740991 or p_reason is null or length(trim(p_reason)) not between 1 and 500 then raise exception 'Invalid expense' using errcode='22023';end if;
 select actual_budget_paise into old_amount from public.activities where id=p_activity and status in ('published','completed') and archived_at is null for update;
 if not found then raise exception 'Activity unavailable' using errcode='22023';end if;
 update public.activities set actual_budget_paise=p_expense where id=p_activity;
 insert into public.audit_events(actor_id,action,target_type,target_id,reason) values(a,'activity.expense_update','activity',p_activity::text,jsonb_build_object('old',old_amount::text,'new',p_expense::text,'reason',trim(p_reason))::text);
 return true;
end $function$;

CREATE OR REPLACE FUNCTION public.approve_recorded_service_minutes(p_user uuid, p_session uuid, p_activity uuid, p_reason text)
 RETURNS jsonb
 LANGUAGE plpgsql
 SET search_path TO ''
AS $function$
declare actor uuid; a public.activities%rowtype; n integer;
begin
 if p_activity is not null and public.department_activity_allowed(p_user,p_activity) is not true then raise exception 'Activity outside assigned departments' using errcode='42501'; end if;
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
end $function$;

CREATE OR REPLACE FUNCTION public.list_certificate_candidates(p_user uuid, p_session uuid, p_activity uuid, p_limit integer DEFAULT 50, p_offset integer DEFAULT 0)
 RETURNS jsonb
 LANGUAGE plpgsql
 SET search_path TO ''
AS $function$
declare a uuid;
begin
 if p_activity is not null and public.department_activity_allowed(p_user,p_activity) is not true then raise exception 'Activity outside assigned departments' using errcode='42501'; end if;
 a:=public.require_activity_actor(p_user,p_session,'certificates.manage');
 if p_limit is null or p_limit not between 1 and 100 or p_offset is null or p_offset not between 0 and 100000 then raise exception 'Invalid page' using errcode='22023';end if;
 return (select coalesce(jsonb_agg(to_jsonb(q) order by full_name,id),'[]'::jsonb) from (
 select m.id,m.full_name,t.status,(select coalesce(jsonb_agg(jsonb_build_object('id',c.id,'kind',c.kind,'issued_at',c.issued_at) order by c.kind),'[]'::jsonb) from public.club_certificates c where c.activity_id=p_activity and c.member_id=m.id and c.revoked_at is null) certificates
 from public.attendance_records t join public.members m on m.id=t.member_id join public.activities v on v.id=t.activity_id where t.activity_id=p_activity and v.attendance_finalised_at is not null and v.archived_at is null and v.status in ('published','completed') and t.status in ('present','late') and m.status='active' and not m.password_change_required order by m.full_name,m.id limit p_limit offset p_offset)q);
end $function$;

CREATE OR REPLACE FUNCTION public.bulk_issue_club_certificates(p_user uuid, p_session uuid, p_activity uuid, p_members uuid[], p_kind text)
 RETURNS jsonb
 LANGUAGE plpgsql
 SET search_path TO ''
AS $function$
declare a uuid; m uuid; ids uuid[]:='{}';
begin
 if p_activity is not null and public.department_activity_allowed(p_user,p_activity) is not true then raise exception 'Activity outside assigned departments' using errcode='42501'; end if;
 a:=public.require_activity_actor(p_user,p_session,'certificates.manage');
 if p_members is null or cardinality(p_members) not between 1 and 100 or array_position(p_members,null) is not null or cardinality(p_members)<>(select count(distinct x) from unnest(p_members)x) then raise exception 'Invalid selection' using errcode='22023';end if;
 foreach m in array p_members loop ids:=array_append(ids,public.issue_club_certificate(p_user,p_session,p_activity,m,p_kind));end loop;
 return jsonb_build_object('count',cardinality(ids),'ids',ids);
end $function$;

CREATE OR REPLACE FUNCTION public.get_authorised_activity_media(p_user uuid, p_session uuid, p_asset uuid)
 RETURNS jsonb
 LANGUAGE plpgsql
 SET search_path TO ''
AS $function$
declare v_actor uuid; v_role text; m public.media_assets%rowtype;
begin
 v_actor:=public.require_activity_actor(p_user,p_session);
 select public.workspace_role_for(p_session,id,role) into v_role from public.members where id=v_actor;
 select ma.* into m from public.media_assets ma join public.activities a on a.id=ma.activity_id where ma.id=p_asset and ma.archived_at is null and ma.kind in ('photo','video') and public.department_activity_allowed(p_user,a.id) and a.archived_at is null and a.status in ('published','completed');
 if not found then raise exception 'Media unavailable' using errcode='42501'; end if;
 if not (v_role='super_admin' or (v_role='admin' and m.visibility<>'owner_only' and exists(select 1 from public.admin_permissions where member_id=v_actor and permission_key='media.upload')) or (m.kind in ('photo','video') and m.visibility='published' and (exists(select from public.activity_roster where activity_id=m.activity_id and member_id=v_actor) or exists(select from public.activity_proposed_roster where activity_id=m.activity_id and member_id=v_actor)))) then raise exception 'Media unavailable' using errcode='42501'; end if;
 -- This value is for the server proxy only; never return provider file IDs to members.
 return jsonb_build_object('drive_file_id',m.drive_file_id,'mime_type',m.mime_type,'byte_size',m.byte_size);
end $function$;

CREATE OR REPLACE FUNCTION public.close_voluntary_registration(p_user uuid, p_session uuid, p_activity uuid, p_reason text)
 RETURNS jsonb
 LANGUAGE plpgsql
 SET search_path TO ''
AS $function$
declare a uuid; v public.activities%rowtype; n integer;
begin
 if p_activity is not null and public.department_activity_allowed(p_user,p_activity) is not true then raise exception 'Activity outside assigned departments' using errcode='42501'; end if;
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
 from public.activities v where public.department_activity_allowed(p_user,v.id) and v.archived_at is null and v.starts_at<(p_until::timestamp at time zone 'Asia/Kolkata') and v.ends_at>=(p_from::timestamp at time zone 'Asia/Kolkata') and
 (r='super_admin' or (manage and v.created_by=actor) or (attendance and v.status in ('published','completed')) or (v.status in ('published','completed') and (exists(select 1 from public.activity_roster x where x.activity_id=v.id and x.member_id=actor) or (v.participation_mode='voluntary' and exists(select 1 from public.activity_proposed_roster x where x.activity_id=v.id and x.member_id=actor)))))
 order by starts_at,id limit 1001)q;
 if jsonb_array_length(result)>1000 then raise exception 'Calendar range too large' using errcode='22023';end if;
 return jsonb_build_object('items',result,'timezone','Asia/Kolkata');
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
 from public.activities v where public.department_activity_allowed(p_user,v.id) and v.archived_at is null and (r='super_admin' or (manage and v.created_by=a) or (attendance and v.status in ('published','completed')) or (v.status in ('published','completed') and (exists(select 1 from public.activity_roster x where x.activity_id=v.id and x.member_id=a) or (v.participation_mode='voluntary' and exists(select 1 from public.activity_proposed_roster x where x.activity_id=v.id and x.member_id=a))))) order by starts_at desc,id limit p_limit offset p_offset)q));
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
 from public.activities v where public.department_activity_allowed(p_user,v.id) and v.archived_at is null and v.starts_at >= ((date_trunc('day',now() at time zone 'Asia/Kolkata') + interval '1 day' - make_interval(months=>p_months)) at time zone 'Asia/Kolkata') and v.starts_at < ((date_trunc('day',now() at time zone 'Asia/Kolkata') + interval '1 day') at time zone 'Asia/Kolkata') and (r='super_admin' or (manage and v.created_by=a) or (attendance and v.status in ('published','completed')) or (v.status in ('published','completed') and (exists(select 1 from public.activity_roster x where x.activity_id=v.id and x.member_id=a) or (v.participation_mode='voluntary' and exists(select 1 from public.activity_proposed_roster x where x.activity_id=v.id and x.member_id=a))))) order by starts_at desc,id limit p_limit offset p_offset)q));
end $function$;

CREATE OR REPLACE FUNCTION public.preview_activity_participants(p_user uuid, p_session uuid, p_mode text, p_departments uuid[], p_members uuid[], p_exclude uuid[])
 RETURNS jsonb
 LANGUAGE plpgsql
 SET search_path TO ''
AS $function$
declare a uuid; result jsonb;
begin
 a:=public.require_activity_actor(p_user,p_session,'activities.manage');
 if p_mode is null or p_mode not in ('all','departments','individual','combined') or p_departments is null or p_members is null or p_exclude is null or cardinality(p_departments)>100 or cardinality(p_members)>1000 or cardinality(p_exclude)>1000 or array_position(p_departments,null) is not null or array_position(p_members,null) is not null or array_position(p_exclude,null) is not null then raise exception 'Invalid selection' using errcode='22023';end if;
 if (p_mode in ('departments','combined') and cardinality(p_departments)=0) or (p_mode='individual' and cardinality(p_members)=0) or (p_mode not in ('departments','combined') and cardinality(p_departments)>0) or (p_mode not in ('individual','combined') and cardinality(p_members)>0) then raise exception 'Invalid selection mode' using errcode='22023';end if;
 if exists(select 1 from unnest(p_departments) x where not exists(select 1 from public.club_departments d where d.id=x and d.archived_at is null and (not exists(select from public.members where id=a and role='admin') or exists(select from public.club_department_members dm where dm.member_id=a and dm.department_id=d.id)))) then raise exception 'Department unavailable' using errcode='22023';end if;
 select jsonb_build_object('count',count(*),'members',coalesce(jsonb_agg(jsonb_build_object('id',m.id,'full_name',m.full_name,'username',m.username) order by m.full_name,m.id),'[]'::jsonb)) into result from public.members m
 where public.department_member_allowed(a,m.id) and m.status='active' and not m.password_change_required and m.auth_user_id is not null and not(m.id=any(p_exclude))
 and (p_mode='all' or m.id=any(p_members) or exists(select 1 from public.club_department_members dm where dm.member_id=m.id and dm.department_id=any(p_departments)));
 if (result->>'count')::int>1000 then raise exception 'Participant selection exceeds limit' using errcode='22023';end if;
 return result;
end $function$;


alter table public.media_assets drop constraint media_assets_check;
create table public.club_media_limits(singleton boolean primary key default true check(singleton),photo integer not null check(photo between 1 and 3000000),video integer not null check(video between 1 and 3000000));
alter table public.club_media_limits enable row level security;
revoke all on public.club_media_limits from public,anon,authenticated;
grant select,update on public.club_media_limits to service_role;
insert into public.club_media_limits values(true,3000000,3000000);
create function public.club_upload_limits(p_user uuid,p_session uuid,p_photo integer default null,p_video integer default null) returns jsonb language plpgsql set search_path='' as $$
declare actor uuid:=public.require_activity_actor(p_user,p_session);
begin
 if p_photo is not null or p_video is not null then
 perform public.require_provisioning_owner(actor,p_session);
 update public.club_media_limits set photo=p_photo,video=p_video where singleton;
 insert into public.audit_events(actor_id,action,target_type,reason) values(actor,'media.limits','settings',jsonb_build_object('photo',p_photo,'video',p_video)::text);
 end if;
 return (select jsonb_build_object('photo',photo,'video',video) from public.club_media_limits where singleton);
end $$;
revoke all on function public.club_upload_limits(uuid,uuid,integer,integer) from public,anon,authenticated;
grant execute on function public.club_upload_limits(uuid,uuid,integer,integer) to service_role;
create table public.private_upload_jobs (
 asset_id uuid primary key default gen_random_uuid(),
 actor_id uuid not null references public.members(id),
 request_id uuid not null,
 activity_id uuid references public.activities(id),
 document_id uuid references public.club_documents(id),
 mime_type text not null check(mime_type in ('application/pdf','image/jpeg','image/png','image/webp','video/mp4','video/webm')),
 byte_size bigint not null check(byte_size between 1 and 3000000),
 sha256 text not null check(sha256 ~ '^[a-f0-9]{64}$'),
 drive_file_id text unique check(drive_file_id ~ '^[A-Za-z0-9_-]{1,200}$'),
 claim_token uuid not null default gen_random_uuid(),
 status text not null default 'claimed' check(status in ('claimed','succeeded','reconcile')),
 created_at timestamptz not null default now(),
 completed_at timestamptz,
 unique(actor_id,request_id),
 check((activity_id is null) <> (document_id is null)),
 check(activity_id is null or mime_type<>'application/pdf'),
 check(status<>'succeeded' or (drive_file_id is not null and completed_at is not null))
);
alter table public.private_upload_jobs enable row level security;
revoke all on public.private_upload_jobs from public,anon,authenticated,service_role;
grant select,insert,update on public.private_upload_jobs to service_role;
-- All mutations authorize the target before touching provider data. The document must still be editable.
create function public.require_upload_target(p_user uuid,p_session uuid,p_kind text,p_target uuid) returns uuid
language plpgsql security invoker set search_path='' as $$
declare actor uuid;
begin
 if p_kind='activity' then
  actor:=public.require_activity_actor(p_user,p_session,'media.upload');
  perform 1 from public.activities where id=p_target and public.department_activity_allowed(p_user,p_target) and archived_at is null and status in ('published','completed') for share;
 elsif p_kind='document' then
  actor:=public.require_activity_actor(p_user,p_session,'documents.manage');
  perform 1 from public.club_documents d where d.id=p_target and d.status='draft' and (d.created_by=actor or exists(select 1 from public.members m where m.id=actor and public.workspace_role_for(p_session,m.id,m.role)='super_admin')) for share;
 else raise exception 'Invalid target' using errcode='22023';
 end if;
 if not found then raise exception 'Target unavailable' using errcode='42501';end if;
 return actor;
end $$;
create function public.begin_private_upload(p_user uuid,p_session uuid,p_target uuid,p_kind text,p_request uuid,p_mime text,p_bytes bigint,p_sha256 text) returns jsonb
language plpgsql security invoker set search_path='' as $$
declare actor uuid;j public.private_upload_jobs%rowtype; aid uuid;did uuid;
begin
 actor:=public.require_upload_target(p_user,p_session,p_kind,p_target);
 if p_bytes>(select case when p_mime like 'video/%' then video else photo end from public.club_media_limits where singleton) then raise exception 'Upload exceeds club limit' using errcode='22023'; end if;
 if p_kind='activity' then aid:=p_target;else did:=p_target;end if;
 insert into public.private_upload_jobs(actor_id,request_id,activity_id,document_id,mime_type,byte_size,sha256)
 values(actor,p_request,aid,did,p_mime,p_bytes,p_sha256) on conflict(actor_id,request_id) do nothing returning * into j;
 if found then
  insert into public.audit_events(actor_id,action,target_type,target_id) values(actor,'upload.claimed','attachment',j.asset_id::text);
  return jsonb_build_object('asset_id',j.asset_id,'claim_token',j.claim_token,'status','claimed');
 end if;
 select * into j from public.private_upload_jobs where actor_id=actor and request_id=p_request for update;
 if not found or j.activity_id is distinct from aid or j.document_id is distinct from did or j.mime_type is distinct from p_mime or j.byte_size is distinct from p_bytes or j.sha256 is distinct from p_sha256 then raise exception 'Conflicting request' using errcode='22023';end if;
 return jsonb_build_object('asset_id',j.asset_id,'status',case when j.status='succeeded' then 'succeeded' else 'reconcile' end);
end $$;
create function public.bind_private_upload_file(p_user uuid,p_session uuid,p_asset uuid,p_claim uuid,p_file text) returns boolean
language plpgsql security invoker set search_path='' as $$
declare actor uuid;j public.private_upload_jobs%rowtype;
begin
 select * into j from public.private_upload_jobs where asset_id=p_asset and claim_token=p_claim and status='claimed';
 if not found or p_file is null then return false;end if;
 actor:=public.require_upload_target(p_user,p_session,case when j.activity_id is not null then 'activity' else 'document' end,coalesce(j.activity_id,j.document_id));
 if actor<>j.actor_id then return false;end if;
 update public.private_upload_jobs set drive_file_id=p_file where asset_id=p_asset and claim_token=p_claim and actor_id=actor and status='claimed' and drive_file_id is null;
 return found;
end $$;
create function public.finish_private_upload(p_user uuid,p_session uuid,p_asset uuid,p_claim uuid) returns boolean
language plpgsql security invoker set search_path='' as $$
declare actor uuid;j public.private_upload_jobs%rowtype;
begin
 select * into j from public.private_upload_jobs where asset_id=p_asset and claim_token=p_claim and status='claimed' and drive_file_id is not null;
 if not found then return false;end if;
 actor:=public.require_upload_target(p_user,p_session,case when j.activity_id is not null then 'activity' else 'document' end,coalesce(j.activity_id,j.document_id));
 if actor<>j.actor_id then return false;end if;
 update public.private_upload_jobs set status='succeeded',completed_at=clock_timestamp() where asset_id=p_asset and claim_token=p_claim and actor_id=actor and status='claimed' and drive_file_id is not null returning * into j;
 if not found then return false;end if;
 -- Document jobs are the attachment mapping. Activity photos use the existing private media table.
 if j.activity_id is not null then
  insert into public.media_assets(id,activity_id,uploaded_by,drive_file_id,kind,mime_type,byte_size,visibility)
  values(j.asset_id,j.activity_id,actor,j.drive_file_id,case when j.mime_type like 'video/%' then 'video' else 'photo' end,j.mime_type,j.byte_size,'admin_only');
 end if;
 insert into public.audit_events(actor_id,action,target_type,target_id) values(actor,'upload.succeeded','attachment',p_asset::text);
 return true;
end $$;
create function public.flag_private_upload_reconcile(p_user uuid,p_session uuid,p_asset uuid,p_claim uuid) returns boolean
language plpgsql security invoker set search_path='' as $$
declare actor uuid;
begin
 actor:=public.require_activity_actor(p_user,p_session);
 update public.private_upload_jobs set status='reconcile' where asset_id=p_asset and claim_token=p_claim and actor_id=actor and status='claimed';
 if not found then return false;end if;
 insert into public.audit_events(actor_id,action,target_type,target_id) values(actor,'upload.reconcile','attachment',p_asset::text);
 return true;
end $$;
-- Access follows current document state and audience, not the original uploader's privileges.
create function public.list_document_attachments(p_user uuid,p_session uuid,p_document uuid) returns jsonb
language plpgsql security invoker set search_path='' as $$
declare actor uuid; role_name text;
begin
 actor:=public.require_activity_actor(p_user,p_session);
 select public.workspace_role_for(p_session,id,role) into role_name from public.members where id=actor;
 perform 1 from public.club_documents d where d.id=p_document and d.status<>'archived' and
 ((d.status='published' and (d.audience='members' or role_name in ('admin','super_admin'))) or role_name='super_admin' or (role_name='admin' and d.created_by=actor and exists(select 1 from public.admin_permissions g where g.member_id=actor and g.permission_key='documents.manage')));
 if not found then raise exception 'Document unavailable' using errcode='42501';end if;
 return coalesce((select jsonb_agg(jsonb_build_object('id',asset_id,'mime_type',mime_type,'byte_size',byte_size,'created_at',created_at) order by created_at,asset_id) from public.private_upload_jobs where document_id=p_document and status='succeeded'),'[]'::jsonb);
end $$;
revoke all on function public.require_upload_target(uuid,uuid,text,uuid),public.begin_private_upload(uuid,uuid,uuid,text,uuid,text,bigint,text),public.bind_private_upload_file(uuid,uuid,uuid,uuid,text),public.finish_private_upload(uuid,uuid,uuid,uuid),public.flag_private_upload_reconcile(uuid,uuid,uuid,uuid),public.list_document_attachments(uuid,uuid,uuid) from public,anon,authenticated;
grant execute on function public.require_upload_target(uuid,uuid,text,uuid),public.begin_private_upload(uuid,uuid,uuid,text,uuid,text,bigint,text),public.bind_private_upload_file(uuid,uuid,uuid,uuid,text),public.finish_private_upload(uuid,uuid,uuid,uuid),public.flag_private_upload_reconcile(uuid,uuid,uuid,uuid),public.list_document_attachments(uuid,uuid,uuid) to service_role;

create function public.get_authorised_document_attachment(p_user uuid,p_session uuid,p_asset uuid) returns jsonb
language plpgsql security invoker set search_path='' as $$
declare actor uuid; role_name text; j public.private_upload_jobs%rowtype;
begin
 actor:=public.require_activity_actor(p_user,p_session);
 select public.workspace_role_for(p_session,id,role) into role_name from public.members where id=actor;
 select u.* into j from public.private_upload_jobs u join public.club_documents d on d.id=u.document_id
 where u.asset_id=p_asset and u.status='succeeded' and d.status<>'archived' and
 ((d.status='published' and (d.audience='members' or role_name in ('admin','super_admin'))) or role_name='super_admin' or (role_name='admin' and d.created_by=actor and exists(select 1 from public.admin_permissions g where g.member_id=actor and g.permission_key='documents.manage')));
 if not found then raise exception 'Attachment unavailable' using errcode='42501';end if;
 return jsonb_build_object('drive_file_id',j.drive_file_id,'mime_type',j.mime_type,'byte_size',j.byte_size);
end $$;
revoke all on function public.get_authorised_document_attachment(uuid,uuid,uuid) from public,anon,authenticated;
grant execute on function public.get_authorised_document_attachment(uuid,uuid,uuid) to service_role;

-- List only safe internal metadata; never expose Drive IDs. Match the existing media authorization policy.
create function public.list_authorised_activity_media(p_user uuid,p_session uuid,p_activity uuid) returns jsonb
language plpgsql security invoker set search_path='' as $$
declare actor uuid; role_name text; media_admin boolean;
begin
 actor:=public.require_activity_actor(p_user,p_session);
 select public.workspace_role_for(p_session,id,role) into role_name from public.members where id=actor;
 media_admin:=role_name='admin' and exists(select 1 from public.admin_permissions where member_id=actor and permission_key='media.upload');
 perform 1 from public.activities where id=p_activity and archived_at is null and status in ('published','completed');
 if not found then raise exception 'Activity unavailable' using errcode='42501'; end if;
 return coalesce((select jsonb_agg(to_jsonb(q) order by id) from (select id,kind,mime_type,byte_size,visibility from public.media_assets where activity_id=p_activity and public.department_activity_allowed(p_user,p_activity) and archived_at is null and kind in ('photo','video') and (role_name='super_admin' or (media_admin and visibility<>'owner_only') or (visibility='published' and (exists(select from public.activity_roster where activity_id=p_activity and member_id=actor) or exists(select from public.activity_proposed_roster where activity_id=p_activity and member_id=actor)))) order by id limit 100)q),'[]'::jsonb);
end $$;
revoke all on function public.list_authorised_activity_media(uuid,uuid,uuid) from public,anon,authenticated;
grant execute on function public.list_authorised_activity_media(uuid,uuid,uuid) to service_role;

