-- Certificate issuance is restricted to finalised attendance, with an immutable recipient snapshot.
create table public.club_certificates(
 id uuid primary key default gen_random_uuid(),
 activity_id uuid not null,
 member_id uuid not null,
 kind text not null check(kind in ('participation','appreciation')),
 recipient_name text not null,
 activity_title text not null,
 issued_by uuid not null references public.members(id),
 issued_at timestamptz not null default now(),
 revoked_at timestamptz,
 revoked_by uuid references public.members(id),
 revoke_reason text,
 foreign key(activity_id,member_id) references public.activity_roster(activity_id,member_id),
 check((revoked_at is null and revoked_by is null and revoke_reason is null) or (revoked_at is not null and revoked_by is not null and length(trim(revoke_reason)) between 1 and 500))
);
create unique index club_certificates_active_unique on public.club_certificates(activity_id,member_id,kind) where revoked_at is null;
create index club_certificates_member_idx on public.club_certificates(member_id,issued_at desc,id);
create table public.club_notifications(
 id uuid primary key default gen_random_uuid(),
 member_id uuid not null references public.members(id),
 kind text not null check(kind in ('task','certificate','activity','attendance','announcement','security')),
 title text not null check(length(trim(title)) between 1 and 150),
 body text not null check(length(body)<=1000),
 created_at timestamptz not null default now(),
 read_at timestamptz,
 source_id uuid,
 unique(member_id,kind,source_id)
);
create index club_notifications_member_idx on public.club_notifications(member_id,created_at desc,id);
alter table public.club_certificates enable row level security;
alter table public.club_notifications enable row level security;
revoke all on public.club_certificates,public.club_notifications from public,anon,authenticated,service_role;
grant select,insert,update on public.club_certificates,public.club_notifications to service_role;
create function public.issue_club_certificate(p_user uuid,p_session uuid,p_activity uuid,p_member uuid,p_kind text)
returns uuid language plpgsql security invoker set search_path='' as $$
declare v_actor uuid; v_name text; v_title text; v_id uuid;
begin
 v_actor:=public.require_activity_actor(p_user,p_session,'certificates.manage');
 if p_kind is null or p_kind not in ('participation','appreciation') then raise exception 'Invalid certificate type' using errcode='22023'; end if;
 if p_kind='appreciation' and not exists(select 1 from public.members where id=v_actor and role='super_admin') then raise exception 'Owner approval required' using errcode='42501'; end if;
 select a.title into v_title from public.activities a where a.id=p_activity and a.status in ('published','completed') and a.archived_at is null and a.attendance_finalised_at is not null for share;
 if not found then raise exception 'Finalised activity unavailable' using errcode='22023'; end if;
 select m.full_name into v_name from public.attendance_records t join public.members m on m.id=t.member_id where t.activity_id=p_activity and t.member_id=p_member and t.status in ('present','late') and m.status='active' and not m.password_change_required;
 if not found then raise exception 'Eligible attendance unavailable' using errcode='22023'; end if;
 insert into public.club_certificates(activity_id,member_id,kind,recipient_name,activity_title,issued_by) values(p_activity,p_member,p_kind,v_name,v_title,v_actor) on conflict(activity_id,member_id,kind) where revoked_at is null do nothing returning id into v_id;
 if v_id is null then select id into v_id from public.club_certificates where activity_id=p_activity and member_id=p_member and kind=p_kind and revoked_at is null;return v_id;end if;
 insert into public.club_notifications(member_id,kind,title,body,source_id) values(p_member,'certificate','Certificate issued','A certificate is available in your account.',v_id);
 insert into public.audit_events(actor_id,action,target_type,target_id) values(v_actor,'certificate.issued','certificate',v_id::text);
 return v_id;
end $$;
create function public.revoke_club_certificate(p_user uuid,p_session uuid,p_certificate uuid,p_reason text)
returns boolean language plpgsql security invoker set search_path='' as $$
declare v_actor uuid;
begin
 v_actor:=public.require_activity_actor(p_user,p_session);
 if not exists(select 1 from public.members where id=v_actor and role='super_admin') then raise exception 'Owner required' using errcode='42501'; end if;
 if p_reason is null or length(trim(p_reason)) not between 1 and 500 then raise exception 'Invalid reason' using errcode='22023'; end if;
 update public.club_certificates set revoked_at=clock_timestamp(),revoked_by=v_actor,revoke_reason=trim(p_reason) where id=p_certificate and revoked_at is null;
 if not found then return false;end if;
 insert into public.audit_events(actor_id,action,target_type,target_id,reason) values(v_actor,'certificate.revoked','certificate',p_certificate::text,trim(p_reason));
 return true;
end $$;
create function public.list_my_certificates(p_user uuid,p_session uuid,p_limit integer default 50,p_offset integer default 0)
returns jsonb language plpgsql security invoker set search_path='' as $$
declare v_actor uuid;
begin
 v_actor:=public.require_activity_actor(p_user,p_session);
 if p_limit is null or p_limit not between 1 and 100 or p_offset is null or p_offset not between 0 and 100000 then raise exception 'Invalid page' using errcode='22023'; end if;
 return (select coalesce(jsonb_agg(to_jsonb(c) order by issued_at desc,id desc),'[]'::jsonb) from (select id,activity_id,kind,recipient_name,activity_title,issued_at,revoked_at from public.club_certificates where member_id=v_actor order by issued_at desc,id desc limit p_limit offset p_offset)c);
end $$;
create function public.list_my_notifications(p_user uuid,p_session uuid,p_limit integer default 50,p_offset integer default 0)
returns jsonb language plpgsql security invoker set search_path='' as $$
declare v_actor uuid;
begin
 v_actor:=public.require_activity_actor(p_user,p_session);
 if p_limit is null or p_limit not between 1 and 100 or p_offset is null or p_offset not between 0 and 100000 then raise exception 'Invalid page' using errcode='22023'; end if;
 return (select coalesce(jsonb_agg(to_jsonb(n) order by created_at desc,id desc),'[]'::jsonb) from (select id,kind,title,body,created_at,read_at,source_id from public.club_notifications where member_id=v_actor order by created_at desc,id desc limit p_limit offset p_offset)n);
end $$;
create function public.mark_my_notification_read(p_user uuid,p_session uuid,p_notification uuid)
returns boolean language plpgsql security invoker set search_path='' as $$
declare v_actor uuid;
begin
 v_actor:=public.require_activity_actor(p_user,p_session);
 update public.club_notifications set read_at=clock_timestamp() where id=p_notification and member_id=v_actor and read_at is null;
 return found;
end $$;
revoke all on function public.issue_club_certificate(uuid,uuid,uuid,uuid,text),public.revoke_club_certificate(uuid,uuid,uuid,text),public.list_my_certificates(uuid,uuid,integer,integer),public.list_my_notifications(uuid,uuid,integer,integer),public.mark_my_notification_read(uuid,uuid,uuid) from public,anon,authenticated;
grant execute on function public.issue_club_certificate(uuid,uuid,uuid,uuid,text),public.revoke_club_certificate(uuid,uuid,uuid,text),public.list_my_certificates(uuid,uuid,integer,integer),public.list_my_notifications(uuid,uuid,integer,integer),public.mark_my_notification_read(uuid,uuid,uuid) to service_role;