-- Club-only announcements; plain text content, no public feed.
create table public.announcements (
 id uuid primary key default gen_random_uuid(),
 title text not null check(length(trim(title)) between 1 and 150),
 body text not null check(length(trim(body)) between 1 and 4000),
 audience text not null check(audience in ('members','admins')),
 status text not null default 'draft' check(status in ('draft','published','archived')),
 created_by uuid not null references public.members(id),
 created_at timestamptz not null default now(),
 published_at timestamptz,
 archived_at timestamptz,
 check((status='draft' and published_at is null and archived_at is null) or (status='published' and published_at is not null and archived_at is null) or (status='archived' and archived_at is not null))
);
alter table public.announcements enable row level security;
revoke all on public.announcements from public,anon,authenticated,service_role;
grant select,insert,update on public.announcements to service_role;
create index announcements_feed_idx on public.announcements(status,published_at desc,id);
create function public.create_announcement_draft(p_user uuid,p_session uuid,p_title text,p_body text,p_audience text)
returns uuid language plpgsql security invoker set search_path='' as $$
declare v_actor uuid; v_id uuid;
begin
 v_actor:=public.require_activity_actor(p_user,p_session,'announcements.manage');
 if p_title is null or length(trim(p_title)) not between 1 and 150 or p_title ~ '[[:cntrl:]]' or p_body is null or length(trim(p_body)) not between 1 and 4000 or p_audience is null or p_audience not in ('members','admins') then raise exception 'Invalid announcement' using errcode='22023'; end if;
 insert into public.announcements(title,body,audience,created_by) values(trim(p_title),trim(p_body),p_audience,v_actor) returning id into v_id;
 insert into public.audit_events(actor_id,action,target_type,target_id) values(v_actor,'announcement.created','announcement',v_id::text);
 return v_id;
end $$;
create function public.transition_announcement(p_user uuid,p_session uuid,p_id uuid,p_next text)
returns boolean language plpgsql security invoker set search_path='' as $$
declare v_actor uuid; v_role text; a public.announcements%rowtype;
begin
 v_actor:=public.require_activity_actor(p_user,p_session,'announcements.manage');
 select role into v_role from public.members where id=v_actor;
 select * into a from public.announcements where id=p_id for update;
 if not found or (v_role<>'super_admin' and a.created_by<>v_actor) then raise exception 'Announcement unavailable' using errcode='42501'; end if;
 if p_next='published' and a.status='draft' then
 update public.announcements set status='published',published_at=clock_timestamp() where id=p_id;
 elsif p_next='archived' and a.status in ('draft','published') then
 update public.announcements set status='archived',archived_at=clock_timestamp() where id=p_id;
 else raise exception 'Invalid transition' using errcode='22023'; end if;
 insert into public.audit_events(actor_id,action,target_type,target_id,reason) values(v_actor,'announcement.'||p_next,'announcement',p_id::text);
 return true;
end $$;
create function public.list_my_announcements(p_user uuid,p_session uuid,p_limit integer default 50,p_offset integer default 0)
returns jsonb language plpgsql security invoker set search_path='' as $$
declare v_actor uuid; v_role text;
begin
 v_actor:=public.require_activity_actor(p_user,p_session);
 select role into v_role from public.members where id=v_actor;
 if p_limit is null or p_limit not between 1 and 100 or p_offset is null or p_offset not between 0 and 100000 then raise exception 'Invalid pagination' using errcode='22023'; end if;
 return (select coalesce(jsonb_agg(to_jsonb(a) order by published_at desc,id desc),'[]'::jsonb) from
 (select id,title,body,audience,published_at from public.announcements where status='published' and (audience='members' or v_role in ('admin','super_admin')) order by published_at desc,id desc limit p_limit offset p_offset) a);
end $$;
revoke all on function public.create_announcement_draft(uuid,uuid,text,text,text),public.transition_announcement(uuid,uuid,uuid,text),public.list_my_announcements(uuid,uuid,integer,integer) from public,anon,authenticated;
grant execute on function public.create_announcement_draft(uuid,uuid,text,text,text),public.transition_announcement(uuid,uuid,uuid,text),public.list_my_announcements(uuid,uuid,integer,integer) to service_role;