-- Task assignment; one member per task, manager-controlled cancellation.
create table public.club_tasks(
 id uuid primary key default gen_random_uuid(),
 title text not null check(length(trim(title)) between 1 and 150),
 description text not null default '' check(length(description)<=4000),
 assignee_id uuid not null references public.members(id),
 created_by uuid not null references public.members(id),
 activity_id uuid references public.activities(id),
 due_at timestamptz,
 status text not null default 'open' check(status in ('open','in_progress','completed','cancelled')),
 created_at timestamptz not null default now(),
 updated_at timestamptz not null default now(),
 completed_at timestamptz,
 check((status='completed')=(completed_at is not null))
);
alter table public.club_tasks enable row level security;
revoke all on public.club_tasks from public,anon,authenticated,service_role;
grant select,insert,update on public.club_tasks to service_role;
create index club_tasks_assignee_idx on public.club_tasks(assignee_id,created_at desc,id);
create function public.create_club_task(p_user uuid,p_session uuid,p_title text,p_description text,p_assignee uuid,p_activity uuid default null,p_due timestamptz default null)
returns uuid language plpgsql security invoker set search_path='' as $$
declare v_actor uuid; v_id uuid;
begin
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
end $$;
create function public.transition_club_task(p_user uuid,p_session uuid,p_task uuid,p_next text)
returns boolean language plpgsql security invoker set search_path='' as $$
declare v_actor uuid; t public.club_tasks%rowtype; v_now timestamptz;
begin
 v_actor:=public.require_activity_actor(p_user,p_session);
 if p_next='cancelled' then v_actor:=public.require_activity_actor(p_user,p_session,'tasks.manage'); end if;
 select * into t from public.club_tasks where id=p_task for update;
 if not found or (p_next is distinct from 'cancelled' and t.assignee_id<>v_actor) then raise exception 'Task unavailable' using errcode='42501'; end if;
 if not coalesce((t.status='open' and p_next in ('in_progress','completed','cancelled')) or (t.status='in_progress' and p_next in ('completed','cancelled')),false) then raise exception 'Invalid transition' using errcode='22023'; end if;
 v_now:=clock_timestamp();
 update public.club_tasks set status=p_next,updated_at=v_now,completed_at=case when p_next='completed' then v_now else null end where id=p_task;
 insert into public.audit_events(actor_id,action,target_type,target_id,reason) values(v_actor,'task.status_changed','task',p_task::text,jsonb_build_object('before',t.status,'after',p_next)::text);
 return true;
end $$;
create function public.list_my_club_tasks(p_user uuid,p_session uuid,p_limit integer default 50,p_offset integer default 0)
returns jsonb language plpgsql security invoker set search_path='' as $$
declare v_actor uuid;
begin
 v_actor:=public.require_activity_actor(p_user,p_session);
 if p_limit is null or p_limit not between 1 and 100 or p_offset is null or p_offset not between 0 and 100000 then raise exception 'Invalid page' using errcode='22023'; end if;
 return (select coalesce(jsonb_agg(to_jsonb(t) order by created_at desc,id desc),'[]'::jsonb) from (select id,title,description,activity_id,due_at,status,created_at,updated_at,completed_at from public.club_tasks where assignee_id=v_actor order by created_at desc,id desc limit p_limit offset p_offset)t);
end $$;
revoke all on function public.create_club_task(uuid,uuid,text,text,uuid,uuid,timestamptz),public.transition_club_task(uuid,uuid,uuid,text),public.list_my_club_tasks(uuid,uuid,integer,integer) from public,anon,authenticated;
grant execute on function public.create_club_task(uuid,uuid,text,text,uuid,uuid,timestamptz),public.transition_club_task(uuid,uuid,uuid,text),public.list_my_club_tasks(uuid,uuid,integer,integer) to service_role;