-- Multi-department membership is independent of application role/grants.
create table public.club_departments(
 id uuid primary key default gen_random_uuid(),name text not null check(length(trim(name)) between 1 and 100),
 created_at timestamptz not null default now(),archived_at timestamptz
);
create unique index club_departments_name_unique on public.club_departments(lower(trim(name)));
create table public.club_department_members(
 department_id uuid not null references public.club_departments(id),
 member_id uuid not null references public.members(id),
 designation text check(designation is null or length(trim(designation)) between 1 and 100),
 is_head boolean not null default false,assigned_at timestamptz not null default now(),
 primary key(department_id,member_id)
);
create index club_department_members_member_idx on public.club_department_members(member_id);
alter table public.club_departments enable row level security;
alter table public.club_department_members enable row level security;
revoke all on public.club_departments,public.club_department_members from public,anon,authenticated;
grant select,insert,update,delete on public.club_departments,public.club_department_members to service_role;
create function public.get_owner_departments(p_user uuid,p_session uuid,p_limit integer default 50,p_offset integer default 0)
returns jsonb language plpgsql security invoker set search_path='' as $$
declare a uuid;
begin
 a:=public.require_activity_actor(p_user,p_session);perform public.require_provisioning_owner(a,p_session);
 if p_limit is null or p_limit not between 1 and 100 or p_offset is null or p_offset not between 0 and 100000 then raise exception 'Invalid page' using errcode='22023';end if;
 return jsonb_build_object('departments',(select coalesce(jsonb_agg(to_jsonb(q) order by name,id),'[]'::jsonb) from (
 select d.id,d.name,d.archived_at,(select count(*) from public.club_department_members dm where dm.department_id=d.id) member_count from public.club_departments d order by name,id limit p_limit offset p_offset) q));
end $$;
create function public.owner_save_department(p_user uuid,p_session uuid,p_department uuid,p_name text,p_archive boolean)
returns uuid language plpgsql security invoker set search_path='' as $$
declare a uuid; target uuid;
begin
 a:=public.require_activity_actor(p_user,p_session);perform public.require_provisioning_owner(a,p_session);
 if p_name is null or length(trim(p_name)) not between 1 and 100 or p_name~'[[:cntrl:]]' or p_archive is null then raise exception 'Invalid department' using errcode='22023';end if;
 if p_department is null then
  if p_archive then raise exception 'Invalid archive' using errcode='22023';end if;
  insert into public.club_departments(name) values(trim(p_name)) returning id into target;
 else
  update public.club_departments set name=trim(p_name),archived_at=case when p_archive then coalesce(archived_at,now()) else null end where id=p_department returning id into target;
  if not found then raise exception 'Department unavailable' using errcode='22023';end if;
 end if;
 insert into public.audit_events(actor_id,action,target_type,target_id) values(a,case when p_department is null then 'department.create' when p_archive then 'department.archive' else 'department.update' end,'department',target::text);
 return target;
end $$;
create function public.get_owner_department_members(p_user uuid,p_session uuid,p_department uuid,p_limit integer default 50,p_offset integer default 0)
returns jsonb language plpgsql security invoker set search_path='' as $$
declare a uuid;
begin
 a:=public.require_activity_actor(p_user,p_session);perform public.require_provisioning_owner(a,p_session);
 if p_limit is null or p_limit not between 1 and 100 or p_offset is null or p_offset not between 0 and 100000 or not exists(select 1 from public.club_departments where id=p_department) then raise exception 'Invalid department page' using errcode='22023';end if;
 return jsonb_build_object('members',(select coalesce(jsonb_agg(to_jsonb(q) order by full_name,id),'[]'::jsonb) from (
 select m.id,m.full_name,m.username,m.status,dm.member_id is not null as assigned,dm.designation,coalesce(dm.is_head,false) is_head
 from public.members m left join public.club_department_members dm on dm.member_id=m.id and dm.department_id=p_department order by m.full_name,m.id limit p_limit offset p_offset)q));
end $$;
create function public.owner_set_department_member(p_user uuid,p_session uuid,p_department uuid,p_member uuid,p_assigned boolean,p_designation text,p_head boolean)
returns boolean language plpgsql security invoker set search_path='' as $$
declare a uuid;
begin
 a:=public.require_activity_actor(p_user,p_session);perform public.require_provisioning_owner(a,p_session);
 if p_assigned is null or p_head is null or (p_designation is not null and (length(trim(p_designation))>100 or p_designation~'[[:cntrl:]]')) or (not p_assigned and p_head) then raise exception 'Invalid assignment' using errcode='22023';end if;
 perform 1 from public.club_departments where id=p_department and archived_at is null for update;
 if not found then raise exception 'Department unavailable' using errcode='22023';end if;
 perform 1 from public.members where id=p_member for update;
 if not found then raise exception 'Member unavailable' using errcode='22023';end if;
 if p_assigned then
  insert into public.club_department_members(department_id,member_id,designation,is_head) values(p_department,p_member,nullif(trim(p_designation),''),p_head)
  on conflict(department_id,member_id) do update set designation=excluded.designation,is_head=excluded.is_head;
 else delete from public.club_department_members where department_id=p_department and member_id=p_member;
 end if;
 insert into public.audit_events(actor_id,action,target_type,target_id,reason) values(a,case when p_assigned then 'department.assign' else 'department.remove' end,'department_member',p_department::text||':'||p_member::text,jsonb_build_object('designation',p_designation,'head',p_head)::text);
 return true;
end $$;
-- For unrestricted activity managers only. Scoped admin grants are not yet enabled.
create function public.preview_activity_participants(p_user uuid,p_session uuid,p_mode text,p_departments uuid[],p_members uuid[],p_exclude uuid[])
returns jsonb language plpgsql security invoker set search_path='' as $$
declare a uuid; result jsonb;
begin
 a:=public.require_activity_actor(p_user,p_session,'activities.manage');
 if p_mode is null or p_mode not in ('all','departments','individual','combined') or p_departments is null or p_members is null or p_exclude is null or cardinality(p_departments)>100 or cardinality(p_members)>1000 or cardinality(p_exclude)>1000 or array_position(p_departments,null) is not null or array_position(p_members,null) is not null or array_position(p_exclude,null) is not null then raise exception 'Invalid selection' using errcode='22023';end if;
 if (p_mode in ('departments','combined') and cardinality(p_departments)=0) or (p_mode='individual' and cardinality(p_members)=0) or (p_mode not in ('departments','combined') and cardinality(p_departments)>0) or (p_mode not in ('individual','combined') and cardinality(p_members)>0) then raise exception 'Invalid selection mode' using errcode='22023';end if;
 if exists(select 1 from unnest(p_departments) x where not exists(select 1 from public.club_departments d where d.id=x and d.archived_at is null)) then raise exception 'Department unavailable' using errcode='22023';end if;
 select jsonb_build_object('count',count(*),'members',coalesce(jsonb_agg(jsonb_build_object('id',m.id,'full_name',m.full_name,'username',m.username) order by m.full_name,m.id),'[]'::jsonb)) into result from public.members m
 where m.status='active' and not m.password_change_required and m.auth_user_id is not null and not(m.id=any(p_exclude))
 and (p_mode='all' or m.id=any(p_members) or exists(select 1 from public.club_department_members dm where dm.member_id=m.id and dm.department_id=any(p_departments)));
 if (result->>'count')::int>1000 then raise exception 'Participant selection exceeds limit' using errcode='22023';end if;
 return result;
end $$;
-- Atomic finalisation; only expected participants with no attendance evidence become absent.
create function public.bulk_finalise_attendance(p_user uuid,p_session uuid,p_activity uuid,p_reason text)
returns jsonb language plpgsql security invoker set search_path='' as $$
declare a uuid; v public.activities%rowtype; n integer;
begin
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
end $$;
revoke all on function public.get_owner_departments(uuid,uuid,integer,integer),public.owner_save_department(uuid,uuid,uuid,text,boolean),public.get_owner_department_members(uuid,uuid,uuid,integer,integer),public.owner_set_department_member(uuid,uuid,uuid,uuid,boolean,text,boolean),public.preview_activity_participants(uuid,uuid,text,uuid[],uuid[],uuid[]),public.bulk_finalise_attendance(uuid,uuid,uuid,text) from public,anon,authenticated;
grant execute on function public.get_owner_departments(uuid,uuid,integer,integer),public.owner_save_department(uuid,uuid,uuid,text,boolean),public.get_owner_department_members(uuid,uuid,uuid,integer,integer),public.owner_set_department_member(uuid,uuid,uuid,uuid,boolean,text,boolean),public.preview_activity_participants(uuid,uuid,text,uuid[],uuid[],uuid[]),public.bulk_finalise_attendance(uuid,uuid,uuid,text) to service_role;