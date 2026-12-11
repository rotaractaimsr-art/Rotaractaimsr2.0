-- Workspace selection belongs to a verified application session.
alter table public.app_sessions add column workspace_role text
  check (workspace_role in ('admin','member'));

create function public.workspace_role_for(p_session uuid, p_member uuid, p_account_role text)
returns text language sql stable set search_path = '' as $$
  select case when p_account_role = 'super_admin'
    then coalesce((select s.workspace_role from public.app_sessions s
                   where s.session_id=p_session and s.member_id=p_member), p_account_role)
    else p_account_role end
$$;

create function public.switch_workspace_role(p_user uuid, p_session uuid, p_role text)
returns text language plpgsql set search_path = '' as $$
declare actor uuid; previous text;
begin
  if p_role is null or p_role not in ('super_admin','admin','member') then
    raise exception 'Invalid workspace' using errcode='22023';
  end if;
  if not public.touch_app_session(p_user,p_session) then
    raise exception 'Session required' using errcode='42501';
  end if;
  select m.id,coalesce(s.workspace_role,'super_admin') into strict actor,previous
    from public.members m join public.app_sessions s on s.member_id=m.id
    join auth.sessions a on a.id=s.session_id and a.user_id=m.auth_user_id
    where m.auth_user_id=p_user and s.session_id=p_session and m.role='super_admin'
    and m.status='active' and not m.password_change_required and a.aal::text='aal2'
    for update of s;
  if previous <> p_role then
    update public.app_sessions set workspace_role=nullif(p_role,'super_admin') where session_id=p_session;
    insert into public.audit_events(actor_id,action,target_type,target_id,reason)
      values(actor,'workspace.role_switched','member',actor::text,previous || ' to ' || p_role);
  end if;
  return p_role;
exception when no_data_found then raise exception 'Super Admin required' using errcode='42501';
end $$;
revoke all on function public.workspace_role_for(uuid,uuid,text),public.switch_workspace_role(uuid,uuid,text) from public,anon,authenticated;
grant execute on function public.workspace_role_for(uuid,uuid,text),public.switch_workspace_role(uuid,uuid,text) to service_role;

CREATE OR REPLACE FUNCTION public.require_provisioning_owner(p_actor uuid, p_session uuid)
 RETURNS void
 LANGUAGE plpgsql
 SET search_path TO ''
AS $function$
begin
 perform 1 from public.members m join public.app_sessions s on s.member_id=m.id
 join auth.sessions a on a.id=s.session_id and a.user_id=m.auth_user_id
 where m.id=p_actor and m.role='super_admin' and m.status='active' and not m.password_change_required
 and s.workspace_role is null and s.session_id=p_session and s.revoked_at is null and s.expires_at>now()
 and s.last_seen_at<=now() and s.last_seen_at>now()-interval '30 minutes'
 and a.aal::text='aal2' and (a.not_after is null or a.not_after>now())
 for update of m,s;
 if not found then raise exception 'Owner authorization required' using errcode='42501'; end if;
end $function$;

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
   if v_role is null or p_permission is null or (v_role='admin' and p_permission in ('reports.view','tasks.manage','polls.manage','announcements.manage')) then return v_member; end if;
   raise exception 'Permission required' using errcode='42501';
 end if;
 if p_permission is not null and v_role<>'super_admin' and (v_role<>'admin' or not exists(select 1 from public.admin_permissions where member_id=v_member and permission_key=p_permission)) then
 raise exception 'Permission required' using errcode='42501'; end if;
 return v_member;
end $function$;

CREATE OR REPLACE FUNCTION public.transition_activity(p_user uuid, p_session uuid, p_activity uuid, p_next text, p_roster uuid[], p_reason text)
 RETURNS text
 LANGUAGE plpgsql
 SET search_path TO ''
AS $function$
declare v_actor uuid; v_role text; v_activity public.activities%rowtype; v_count integer;
begin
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

CREATE OR REPLACE FUNCTION public.set_attendance_finalised(p_user uuid, p_session uuid, p_activity uuid, p_finalise boolean, p_reason text)
 RETURNS boolean
 LANGUAGE plpgsql
 SET search_path TO ''
AS $function$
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
   if not exists(select 1 from public.members where id=v_actor and public.workspace_role_for(p_session,id,role)='super_admin') then raise exception 'Owner required' using errcode='42501'; end if;
   if a.attendance_finalised_at is null then return false; end if;
   update public.activities set attendance_finalised_at=null,attendance_finalised_by=null where id=p_activity;
 end if;
 insert into public.audit_events(actor_id,action,target_type,target_id,reason) values(v_actor,case when p_finalise then 'attendance.finalise' else 'attendance.reopen' end,'activity',p_activity::text,trim(p_reason));
 return true;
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
 if not found or (p_visibility='published' and m.kind<>'photo') then raise exception 'Media unavailable' using errcode='22023'; end if;
 if m.visibility=p_visibility then return false; end if;
 update public.media_assets set visibility=p_visibility where id=p_asset;
 insert into public.audit_events(actor_id,action,target_type,target_id,reason) values(v_actor,'media.visibility','media_asset',p_asset::text,jsonb_build_object('before',m.visibility,'after',p_visibility,'reason',trim(p_reason))::text);
 return true;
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
 select ma.* into m from public.media_assets ma join public.activities a on a.id=ma.activity_id where ma.id=p_asset and ma.archived_at is null and ma.kind in ('photo','video') and a.archived_at is null and a.status in ('published','completed');
 if not found then raise exception 'Media unavailable' using errcode='42501'; end if;
 if not (v_role='super_admin' or (v_role='admin' and m.visibility<>'owner_only' and exists(select 1 from public.admin_permissions where member_id=v_actor and permission_key='media.upload')) or (m.kind='photo' and m.visibility='published')) then raise exception 'Media unavailable' using errcode='42501'; end if;
 -- This value is for the server proxy only; never return provider file IDs to members.
 return jsonb_build_object('drive_file_id',m.drive_file_id,'mime_type',m.mime_type,'byte_size',m.byte_size);
end $function$;

CREATE OR REPLACE FUNCTION public.archive_activity_media(p_user uuid, p_session uuid, p_asset uuid, p_reason text)
 RETURNS boolean
 LANGUAGE plpgsql
 SET search_path TO ''
AS $function$
declare v_actor uuid;
begin
 v_actor:=public.require_activity_actor(p_user,p_session);
 if not exists(select 1 from public.members where id=v_actor and public.workspace_role_for(p_session,id,role)='super_admin') then raise exception 'Owner required' using errcode='42501'; end if;
 if p_reason is null or length(trim(p_reason)) not between 1 and 500 then raise exception 'Invalid reason' using errcode='22023'; end if;
 update public.media_assets set archived_at=now() where id=p_asset and activity_id is not null and kind in ('photo','video') and archived_at is null;
 if not found then return false; end if;
 insert into public.audit_events(actor_id,action,target_type,target_id,reason) values(v_actor,'media.archive','media_asset',p_asset::text,trim(p_reason));
 return true;
end $function$;

CREATE OR REPLACE FUNCTION public.resolve_expired_sheets_claim(p_user uuid, p_session uuid, p_job uuid, p_reason text)
 RETURNS boolean
 LANGUAGE plpgsql
 SET search_path TO ''
AS $function$
declare v_actor uuid;
begin
 v_actor:=public.require_activity_actor(p_user,p_session);
 if not exists(select 1 from public.members where id=v_actor and public.workspace_role_for(p_session,id,role)='super_admin') then raise exception 'Owner required' using errcode='42501'; end if;
 if p_reason is null or length(trim(p_reason)) not between 1 and 500 then raise exception 'Invalid reason' using errcode='22023'; end if;
 update public.integration_jobs set status='failed',completed_at=clock_timestamp(),error_code='reconcile_required' where id=p_job and kind='sheets_export' and status='running' and lease_expires_at<=clock_timestamp();
 if not found then return false; end if;
 insert into public.audit_events(actor_id,action,target_type,target_id,reason) values(v_actor,'reports.sheets_expired','integration_job',p_job::text,trim(p_reason));
 return true;
end $function$;

CREATE OR REPLACE FUNCTION public.transition_announcement(p_user uuid, p_session uuid, p_id uuid, p_next text)
 RETURNS boolean
 LANGUAGE plpgsql
 SET search_path TO ''
AS $function$
declare v_actor uuid; v_role text; a public.announcements%rowtype;
begin
 v_actor:=public.require_activity_actor(p_user,p_session,'announcements.manage');
 select public.workspace_role_for(p_session,id,role) into v_role from public.members where id=v_actor;
 select * into a from public.announcements where id=p_id for update;
 if not found or (v_role<>'super_admin' and a.created_by<>v_actor) then raise exception 'Announcement unavailable' using errcode='42501'; end if;
 if p_next='published' and a.status='draft' then
 update public.announcements set status='published',published_at=clock_timestamp() where id=p_id;
 elsif p_next='archived' and a.status in ('draft','published') then
 update public.announcements set status='archived',archived_at=clock_timestamp() where id=p_id;
 else raise exception 'Invalid transition' using errcode='22023'; end if;
 insert into public.audit_events(actor_id,action,target_type,target_id,reason) values(v_actor,'announcement.'||p_next,'announcement',p_id::text);
 return true;
end $function$;

CREATE OR REPLACE FUNCTION public.list_my_announcements(p_user uuid, p_session uuid, p_limit integer DEFAULT 50, p_offset integer DEFAULT 0)
 RETURNS jsonb
 LANGUAGE plpgsql
 SET search_path TO ''
AS $function$
declare v_actor uuid; v_role text;
begin
 v_actor:=public.require_activity_actor(p_user,p_session);
 select public.workspace_role_for(p_session,id,role) into v_role from public.members where id=v_actor;
 if p_limit is null or p_limit not between 1 and 100 or p_offset is null or p_offset not between 0 and 100000 then raise exception 'Invalid pagination' using errcode='22023'; end if;
 return (select coalesce(jsonb_agg(to_jsonb(a) order by published_at desc,id desc),'[]'::jsonb) from
 (select id,title,body,audience,published_at from public.announcements where status='published' and (audience='members' or v_role in ('admin','super_admin')) order by published_at desc,id desc limit p_limit offset p_offset) a);
end $function$;

CREATE OR REPLACE FUNCTION public.transition_club_poll(p_user uuid, p_session uuid, p_poll uuid, p_next text, p_roster uuid[] DEFAULT NULL::uuid[])
 RETURNS boolean
 LANGUAGE plpgsql
 SET search_path TO ''
AS $function$
declare v_actor uuid; p public.club_polls%rowtype; v_role text; v_now timestamptz;
begin
 v_actor:=public.require_activity_actor(p_user,p_session,'polls.manage');
 select public.workspace_role_for(p_session,id,role) into v_role from public.members where id=v_actor;
 select * into p from public.club_polls where id=p_poll for update;
 if not found or (v_role<>'super_admin' and p.created_by<>v_actor) then raise exception 'Poll unavailable' using errcode='42501'; end if;
 v_now:=clock_timestamp();
 if p.status='draft' and p_next='open' then
 if p.closes_at<=v_now or p_roster is null or cardinality(p_roster) not between 1 and 10000 or (select count(distinct x) from unnest(p_roster)x)<>cardinality(p_roster) or (select count(*) from public.members where id=any(p_roster) and status='active' and not password_change_required)<>cardinality(p_roster) then raise exception 'Invalid voter roster' using errcode='22023'; end if;
 insert into public.club_poll_roster(poll_id,member_id) select p_poll,x from unnest(p_roster)x;
 update public.club_polls set status='open',opened_at=v_now where id=p_poll;
 elsif p.status='open' and p_next='closed' and p_roster is null then
 update public.club_polls set status='closed',closed_at=v_now where id=p_poll;
 elsif p.status='draft' and p_next='cancelled' and p_roster is null then
 update public.club_polls set status='cancelled',closed_at=v_now where id=p_poll;
 else raise exception 'Invalid poll transition' using errcode='22023'; end if;
 insert into public.audit_events(actor_id,action,target_type,target_id) values(v_actor,'poll.'||p_next,'poll',p_poll::text);
 return true;
end $function$;

CREATE OR REPLACE FUNCTION public.issue_club_certificate(p_user uuid, p_session uuid, p_activity uuid, p_member uuid, p_kind text)
 RETURNS uuid
 LANGUAGE plpgsql
 SET search_path TO ''
AS $function$
declare v_actor uuid; v_name text; v_title text; v_id uuid; v_template uuid; v_date date;
begin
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

CREATE OR REPLACE FUNCTION public.revoke_club_certificate(p_user uuid, p_session uuid, p_certificate uuid, p_reason text)
 RETURNS boolean
 LANGUAGE plpgsql
 SET search_path TO ''
AS $function$
declare v_actor uuid;
begin
 v_actor:=public.require_activity_actor(p_user,p_session);
 if not exists(select 1 from public.members where id=v_actor and public.workspace_role_for(p_session,id,role)='super_admin') then raise exception 'Owner required' using errcode='42501'; end if;
 if p_reason is null or length(trim(p_reason)) not between 1 and 500 then raise exception 'Invalid reason' using errcode='22023'; end if;
 update public.club_certificates set revoked_at=clock_timestamp(),revoked_by=v_actor,revoke_reason=trim(p_reason) where id=p_certificate and revoked_at is null;
 if not found then return false;end if;
 insert into public.audit_events(actor_id,action,target_type,target_id,reason) values(v_actor,'certificate.revoked','certificate',p_certificate::text,trim(p_reason));
 return true;
end $function$;

CREATE OR REPLACE FUNCTION public.get_my_workspace(p_user uuid, p_session uuid)
 RETURNS jsonb
 LANGUAGE plpgsql
 SET search_path TO ''
AS $function$
declare v_actor uuid; result jsonb;
begin
 v_actor:=public.require_activity_actor(p_user,p_session);
 select jsonb_build_object('full_name',m.full_name,'username',m.username,'can_switch_role',m.role='super_admin','role',public.workspace_role_for(p_session,m.id,m.role),'designation',d.name,'permissions',case when m.role='super_admin' and public.workspace_role_for(p_session,m.id,m.role)='admin' then '["reports.view","tasks.manage","polls.manage","announcements.manage"]'::jsonb when m.role='super_admin' then '[]'::jsonb else coalesce((select jsonb_agg(g.permission_key order by g.permission_key) from public.admin_permissions g where g.member_id=m.id),'[]'::jsonb) end)
 into result from public.members m left join public.designations d on d.id=m.designation_id where m.id=v_actor;
 return result;
end $function$;

CREATE OR REPLACE FUNCTION public.get_activity_attendance_register(p_user uuid, p_session uuid, p_activity uuid, p_limit integer DEFAULT 50, p_offset integer DEFAULT 0)
 RETURNS jsonb
 LANGUAGE plpgsql
 SET search_path TO ''
AS $function$
declare actor uuid; role_name text; can_mark boolean; can_review boolean; can_alert boolean; a public.activities%rowtype;
begin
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

CREATE OR REPLACE FUNCTION public.list_live_activities(p_user uuid, p_session uuid, p_limit integer DEFAULT 50, p_offset integer DEFAULT 0)
 RETURNS jsonb
 LANGUAGE plpgsql
 SET search_path TO ''
AS $function$
declare a uuid; r text; manage boolean; attendance boolean;
begin
 a:=public.require_activity_actor(p_user,p_session);select public.workspace_role_for(p_session,id,role) into r from public.members where id=a;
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
 if not exists(select 1 from public.members m where m.id=a and (public.workspace_role_for(p_session,m.id,m.role)='super_admin' or (public.workspace_role_for(p_session,m.id,m.role)='admin' and (exists(select 1 from public.admin_permissions g where g.member_id=a and g.permission_key='attendance.manage') or (v.created_by=a and exists(select 1 from public.admin_permissions g where g.member_id=a and g.permission_key='activities.manage')))))) then raise exception 'Permission required' using errcode='42501';end if;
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
 manage:=r='super_admin' or (r='admin' and exists(select 1 from public.admin_permissions where member_id=actor and permission_key='activities.manage'));
 attendance:=r='super_admin' or (r='admin' and exists(select 1 from public.admin_permissions where member_id=actor and permission_key in ('attendance.manage','attendance.review','alerts.review','reports.export')));
 select coalesce(jsonb_agg(to_jsonb(q) order by starts_at,id),'[]'::jsonb) into result from (
 select v.id,v.title,v.starts_at,v.ends_at,v.status,v.venue,v.participation_mode
 from public.activities v where v.archived_at is null and v.starts_at<(p_until::timestamp at time zone 'Asia/Kolkata') and v.ends_at>=(p_from::timestamp at time zone 'Asia/Kolkata') and
 (r='super_admin' or (manage and v.created_by=actor) or (attendance and v.status in ('published','completed')) or (v.status in ('published','completed') and (exists(select 1 from public.activity_roster x where x.activity_id=v.id and x.member_id=actor) or (v.participation_mode='voluntary' and exists(select 1 from public.activity_proposed_roster x where x.activity_id=v.id and x.member_id=actor)))))
 order by starts_at,id limit 1001)q;
 if jsonb_array_length(result)>1000 then raise exception 'Calendar range too large' using errcode='22023';end if;
 return jsonb_build_object('items',result,'timezone','Asia/Kolkata');
end $function$;

CREATE OR REPLACE FUNCTION public.get_certificate_detail(p_user uuid, p_session uuid, p_certificate uuid)
 RETURNS jsonb
 LANGUAGE plpgsql
 SET search_path TO ''
AS $function$
declare a uuid; r jsonb;
begin
 a:=public.require_activity_actor(p_user,p_session);
 select jsonb_build_object('id',c.id,'kind',c.kind,'recipient_name',c.recipient_name,'activity_title',c.activity_title,'activity_date',c.activity_date,'issued_at',c.issued_at,'revoked_at',c.revoked_at,'version',coalesce(t.version,0),'design',t.design) into r
 from public.club_certificates c left join public.certificate_template_versions t on t.id=c.template_version_id
 where c.id=p_certificate and (c.member_id=a or exists(select 1 from public.members m where m.id=a and (public.workspace_role_for(p_session,m.id,m.role)='super_admin' or (public.workspace_role_for(p_session,m.id,m.role)='admin' and exists(select 1 from public.admin_permissions g where g.member_id=a and g.permission_key='certificates.manage')))));
 if not found then raise exception 'Certificate unavailable' using errcode='42501';end if;return r;
end $function$;

CREATE OR REPLACE FUNCTION public.list_management_records(p_user uuid, p_session uuid, p_kind text, p_limit integer DEFAULT 50, p_offset integer DEFAULT 0)
 RETURNS jsonb
 LANGUAGE plpgsql
 SET search_path TO ''
AS $function$
declare a uuid; r text; result jsonb;
begin
 if p_kind is null or p_kind not in ('tasks','polls','announcements','certificate_activities','audit') then raise exception 'Invalid management section' using errcode='22023';end if;
 a:=public.require_activity_actor(p_user,p_session,case p_kind when 'tasks' then 'tasks.manage' when 'polls' then 'polls.manage' when 'announcements' then 'announcements.manage' when 'certificate_activities' then 'certificates.manage' else null end);
 select public.workspace_role_for(p_session,id,role) into r from public.members where id=a;
 if p_limit is null or p_limit not between 1 and 100 or p_offset is null or p_offset not between 0 and 100000 then raise exception 'Invalid page' using errcode='22023';end if;
 if p_kind='tasks' then
 select coalesce(jsonb_agg(to_jsonb(q) order by created_at desc,id desc),'[]'::jsonb) into result from (select t.id,t.title,t.description,t.status,t.created_at,t.due_at,t.completed_at,m.full_name assignee from public.club_tasks t join public.members m on m.id=t.assignee_id order by t.created_at desc,t.id desc limit p_limit offset p_offset) q;
 elsif p_kind='polls' then
 select coalesce(jsonb_agg(to_jsonb(q) order by created_at desc,id desc),'[]'::jsonb) into result from (select p.id,p.question,p.status,p.created_at,p.closes_at,(select count(*) from public.club_poll_roster x where x.poll_id=p.id) voter_count,(select count(*) from public.club_poll_votes x where x.poll_id=p.id) votes_cast,(select coalesce(jsonb_agg(jsonb_build_object('label',o.label,'votes',case when p.status='closed' or (p.status='open' and p.closes_at<=now()) then (select count(*) from public.club_poll_votes v where v.poll_id=p.id and v.option_id=o.id) else null end) order by o.position),'[]'::jsonb) from public.club_poll_options o where o.poll_id=p.id) options from public.club_polls p where r='super_admin' or p.created_by=a order by p.created_at desc,p.id desc limit p_limit offset p_offset) q;
 elsif p_kind='announcements' then
 select coalesce(jsonb_agg(to_jsonb(q) order by created_at desc,id desc),'[]'::jsonb) into result from (select v.id,v.title,v.body,v.audience,v.status,v.created_at,v.published_at from public.announcements v where r='super_admin' or v.created_by=a order by v.created_at desc,v.id desc limit p_limit offset p_offset) q;
 elsif p_kind='certificate_activities' then
 select coalesce(jsonb_agg(to_jsonb(q) order by starts_at desc,id desc),'[]'::jsonb) into result from (select id,title,starts_at,attendance_finalised_at from public.activities where archived_at is null and status in ('published','completed') and attendance_finalised_at is not null order by starts_at desc,id desc limit p_limit offset p_offset) q;
 else
 perform public.require_provisioning_owner(a,p_session);
 select coalesce(jsonb_agg(to_jsonb(q) order by created_at desc,id desc),'[]'::jsonb) into result from (select v.id::text id,v.action,v.target_type,v.target_id,v.created_at,coalesce(m.full_name,'System') actor from public.audit_events v left join public.members m on m.id=v.actor_id order by v.created_at desc,v.id desc limit p_limit offset p_offset)q;
 end if;
 return jsonb_build_object('items',result);
end $function$;

CREATE OR REPLACE FUNCTION public.list_club_documents(p_user uuid, p_session uuid, p_limit integer DEFAULT 50, p_offset integer DEFAULT 0)
 RETURNS jsonb
 LANGUAGE plpgsql
 SET search_path TO ''
AS $function$
declare a uuid; r text; manage boolean;
begin
 a:=public.require_activity_actor(p_user,p_session);select public.workspace_role_for(p_session,id,role) into r from public.members where id=a;
 manage:=r='super_admin' or (r='admin' and exists(select 1 from public.admin_permissions where member_id=a and permission_key='documents.manage'));
 if p_limit is null or p_limit not between 1 and 100 or p_offset is null or p_offset not between 0 and 100000 then raise exception 'Invalid page' using errcode='22023';end if;
 return jsonb_build_object('can_manage',manage,'items',(select coalesce(jsonb_agg(to_jsonb(q) order by created_at desc,id),'[]'::jsonb) from (select id,title,body,audience,status,created_at,(r='super_admin' or (manage and created_by=a)) can_edit from public.club_documents where archived_at is null and ((status='published' and (audience='members' or r in ('admin','super_admin'))) or r='super_admin' or (manage and created_by=a)) order by created_at desc,id limit p_limit offset p_offset)q));
end $function$;

CREATE OR REPLACE FUNCTION public.save_club_document(p_user uuid, p_session uuid, p_document uuid, p_title text, p_body text, p_audience text)
 RETURNS uuid
 LANGUAGE plpgsql
 SET search_path TO ''
AS $function$
declare a uuid; r text; i uuid;
begin
 a:=public.require_activity_actor(p_user,p_session,'documents.manage');select public.workspace_role_for(p_session,id,role) into r from public.members where id=a;
 if p_title is null or length(trim(p_title)) not between 1 and 150 or p_body is null or length(trim(p_body)) not between 1 and 12000 or p_audience is null or p_audience not in ('members','admins') then raise exception 'Invalid document' using errcode='22023';end if;
 if p_document is null then insert into public.club_documents(title,body,audience,created_by) values(trim(p_title),p_body,p_audience,a) returning id into i;
 else update public.club_documents set title=trim(p_title),body=p_body,audience=p_audience where id=p_document and status='draft' and (r='super_admin' or created_by=a) returning id into i;if not found then raise exception 'Draft unavailable' using errcode='42501';end if;end if;
 insert into public.audit_events(actor_id,action,target_type,target_id) values(a,'document.save','document',i::text);return i;
end $function$;

CREATE OR REPLACE FUNCTION public.transition_club_document(p_user uuid, p_session uuid, p_document uuid, p_next text)
 RETURNS boolean
 LANGUAGE plpgsql
 SET search_path TO ''
AS $function$
declare a uuid; r text;
begin
 a:=public.require_activity_actor(p_user,p_session,'documents.manage');select public.workspace_role_for(p_session,id,role) into r from public.members where id=a;
 if p_next='published' then update public.club_documents set status='published' where id=p_document and status='draft' and (r='super_admin' or created_by=a);
 elsif p_next='archived' then update public.club_documents set status='archived',archived_at=now() where id=p_document and status in ('draft','published') and (r='super_admin' or created_by=a);
 else raise exception 'Invalid transition' using errcode='22023';end if;
 if not found then raise exception 'Document unavailable' using errcode='42501';end if;
 insert into public.audit_events(actor_id,action,target_type,target_id) values(a,'document.'||p_next,'document',p_document::text);return true;
end $function$;
