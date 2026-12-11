
create table public.designations (
 id uuid primary key default gen_random_uuid(), name text not null unique check(length(trim(name)) between 1 and 100), archived_at timestamptz
);
create table public.members (
 id uuid primary key default gen_random_uuid(), auth_user_id uuid unique references auth.users(id) on delete set null,
 username text not null unique check(username ~ '^[a-z0-9][a-z0-9._-]{2,63}$'), full_name text not null check(length(trim(full_name)) between 1 and 150),
 role text not null default 'member' check(role in ('super_admin','admin','member')), status text not null default 'pending' check(status in ('pending','active','suspended','archived')),
 designation_id uuid references public.designations(id), password_change_required boolean not null default true, onboarding_expires_at timestamptz, created_at timestamptz not null default now(),
 check(status <> 'active' or auth_user_id is not null)
);
create unique index one_super_admin on public.members(role) where role='super_admin';
create table public.admin_permissions (
 member_id uuid not null references public.members(id), permission_key text not null check(permission_key in ('activities.manage','attendance.manage','attendance.review','members.designation','reports.view','reports.export','media.upload','tasks.manage','polls.manage','documents.manage','announcements.manage','certificates.manage','alerts.review')),
 granted_by uuid not null references public.members(id), granted_at timestamptz not null default now(), primary key(member_id,permission_key)
);
create table public.club_settings (
 singleton boolean primary key default true check(singleton), qr_rotation_seconds integer not null default 30 check(qr_rotation_seconds in (10,15,20,30,45,60)),
 attendance_session_minutes integer not null default 15 check(attendance_session_minutes between 1 and 180), radius_meters integer not null default 100 check(radius_meters between 10 and 5000),
 version bigint not null default 1 check(version>0), updated_at timestamptz not null default now(), updated_by uuid references public.members(id)
);
insert into public.club_settings default values;
create table public.app_sessions (
 session_id uuid primary key, member_id uuid not null references public.members(id), issued_at timestamptz not null default now(), last_seen_at timestamptz not null default now(),
 expires_at timestamptz not null, revoked_at timestamptz, remembered boolean not null default false, device_label text,
 check(expires_at>issued_at)
);
create table public.login_events (
 id bigint generated always as identity primary key, member_id uuid references public.members(id), event_type text not null check(event_type in ('success','failure','logout','remote_logout','reset','mfa_failure')), reason_code text, created_at timestamptz not null default now()
);
create table public.device_bindings (
 id uuid primary key default gen_random_uuid(), member_id uuid not null references public.members(id),
 binding_hash text not null check(length(binding_hash)=64), status text not null default 'pending' check(status in ('pending','active','revoked','rejected')),
 created_at timestamptz not null default now(), approved_by uuid references public.members(id), approved_at timestamptz, revoked_at timestamptz, unique(id,member_id)
);
create unique index one_active_member_binding on public.device_bindings(member_id) where status='active';
create unique index one_active_binding_hash on public.device_bindings(binding_hash) where status='active';
create table public.device_change_requests (
 id uuid primary key default gen_random_uuid(), member_id uuid not null references public.members(id), requested_binding_id uuid not null,
 status text not null default 'pending' check(status in ('pending','approved','rejected')), reason text, requested_at timestamptz not null default now(), reviewed_by uuid references public.members(id), reviewed_at timestamptz,
 foreign key(requested_binding_id,member_id) references public.device_bindings(id,member_id)
);
create unique index one_pending_device_change on public.device_change_requests(member_id) where status='pending';
create table public.passkey_credentials (
 credential_id text primary key, binding_id uuid not null, member_id uuid not null, public_key bytea not null, sign_count bigint not null default 0 check(sign_count>=0),
 backup_eligible boolean not null default false, backup_state boolean not null default false, rp_id text not null, created_at timestamptz not null default now(), revoked_at timestamptz,
 foreign key(binding_id,member_id) references public.device_bindings(id,member_id)
);
create table public.activities (
 id uuid primary key default gen_random_uuid(), title text not null check(length(trim(title)) between 1 and 200), description text, category text, venue text,
 starts_at timestamptz not null, ends_at timestamptz not null, status text not null default 'draft' check(status in ('draft','pending_approval','published','completed','cancelled')),
 planned_budget_paise bigint not null default 0 check(planned_budget_paise>=0), actual_budget_paise bigint not null default 0 check(actual_budget_paise>=0),
 created_by uuid not null references public.members(id), approved_by uuid references public.members(id), created_at timestamptz not null default now(), archived_at timestamptz, check(ends_at>starts_at)
);
create table public.activity_roster (
 activity_id uuid not null references public.activities(id), member_id uuid not null references public.members(id), added_at timestamptz not null default now(), primary key(activity_id,member_id)
);
create table public.rsvps (
 activity_id uuid not null, member_id uuid not null, response text not null check(response in ('going','not_going','maybe')), updated_at timestamptz not null default now(),
 primary key(activity_id,member_id), foreign key(activity_id,member_id) references public.activity_roster(activity_id,member_id)
);
create table public.attendance_sessions (
 id uuid primary key default gen_random_uuid(), activity_id uuid not null references public.activities(id), opened_by uuid not null references public.members(id),
 opens_at timestamptz not null default now(), closes_at timestamptz not null, status text not null default 'open' check(status in ('open','closed','finalised')),
 rotation_seconds integer not null default 30 check(rotation_seconds in (10,15,20,30,45,60)), config_version bigint not null default 1,
 latitude numeric(9,6) check(latitude between -90 and 90), longitude numeric(9,6) check(longitude between -180 and 180), radius_meters integer check(radius_meters between 10 and 5000),
 check(closes_at>opens_at), check((latitude is null and longitude is null and radius_meters is null) or (latitude is not null and longitude is not null and radius_meters is not null))
);
create unique index one_open_attendance_session on public.attendance_sessions(activity_id) where status='open';
create table public.attendance_records (
 activity_id uuid not null, member_id uuid not null, status text not null default 'unmarked' check(status in ('unmarked','present','late','absent','excused')),
 method text check(method in ('qr','manual','fallback')), checked_in_at timestamptz, checked_out_at timestamptz, credited_minutes integer not null default 0 check(credited_minutes>=0),
 updated_by uuid references public.members(id), updated_at timestamptz not null default now(),
 primary key(activity_id,member_id), foreign key(activity_id,member_id) references public.activity_roster(activity_id,member_id),
 check(checked_out_at is null or (checked_in_at is not null and checked_out_at>=checked_in_at))
);
create table public.attendance_requests (
 id uuid primary key default gen_random_uuid(), activity_id uuid not null, member_id uuid not null, kind text not null check(kind in ('correction','excused_absence','manual_fallback')),
 reason text not null check(length(trim(reason)) between 1 and 2000), status text not null default 'pending' check(status in ('pending','approved','rejected')), created_at timestamptz not null default now(),
 reviewed_by uuid references public.members(id), reviewed_at timestamptz, foreign key(activity_id,member_id) references public.activity_roster(activity_id,member_id)
);
create table public.security_events (
 id bigint generated always as identity primary key, member_id uuid references public.members(id), activity_id uuid references public.activities(id), event_type text not null, reason_code text not null,
 created_at timestamptz not null default now(), reviewed_by uuid references public.members(id), reviewed_at timestamptz
);
create table public.media_assets (
 id uuid primary key default gen_random_uuid(), activity_id uuid references public.activities(id), member_id uuid references public.members(id), uploaded_by uuid not null references public.members(id),
 drive_file_id text not null unique, kind text not null check(kind in ('photo','video','document','certificate','profile_photo')), mime_type text not null, byte_size bigint not null check(byte_size>0),
 visibility text not null default 'admin_only' check(visibility in ('admin_only','published','owner_only')), created_at timestamptz not null default now(), archived_at timestamptz,
 check(kind <> 'video' or visibility <> 'published')
);
create table public.audit_events (
 id bigint generated always as identity primary key, actor_id uuid references public.members(id), action text not null, target_type text not null, target_id text, reason text, correlation_id uuid,
 created_at timestamptz not null default now()
);
create table public.integration_jobs (
 id uuid primary key default gen_random_uuid(), kind text not null check(kind in ('drive_upload','drive_delete','sheets_export','backup')), status text not null default 'pending' check(status in ('pending','running','succeeded','failed')),
 idempotency_key text not null unique, requested_by uuid references public.members(id), created_at timestamptz not null default now(), completed_at timestamptz, error_code text
);
create index activity_status_start on public.activities(status,starts_at);
create index roster_member on public.activity_roster(member_id);
create index attendance_member on public.attendance_records(member_id);
create index app_sessions_member on public.app_sessions(member_id);
create index media_activity on public.media_assets(activity_id);
create index audit_time on public.audit_events(created_at);
create index login_member_time on public.login_events(member_id,created_at);
do $$
declare t text;
begin
 foreach t in array array['designations','members','admin_permissions','club_settings','app_sessions','login_events','device_bindings','device_change_requests','passkey_credentials','activities','activity_roster','rsvps','attendance_sessions','attendance_records','attendance_requests','security_events','media_assets','audit_events','integration_jobs'] loop
 execute format('alter table public.%I enable row level security',t);
 execute format('revoke all on public.%I from public, anon, authenticated',t);
 execute format('grant select, insert, update on public.%I to service_role',t);
 end loop;
end $$;
revoke update, delete, truncate on public.audit_events, public.login_events from service_role;
grant usage, select on sequence public.audit_events_id_seq, public.login_events_id_seq, public.security_events_id_seq to service_role;
