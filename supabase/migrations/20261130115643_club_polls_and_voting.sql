-- Single-choice club polls, explicit voter eligibility snapshot and no voter identity in member results.
create table public.club_polls(
 id uuid primary key default gen_random_uuid(),
 question text not null check(length(trim(question)) between 1 and 300),
 created_by uuid not null references public.members(id),
 status text not null default 'draft' check(status in ('draft','open','closed','cancelled')),
 created_at timestamptz not null default now(),
 opened_at timestamptz,
 closes_at timestamptz not null,
 closed_at timestamptz,
 check(isfinite(closes_at)),
 check(opened_at is null or opened_at<closes_at)
);
create table public.club_poll_options(
 id uuid primary key default gen_random_uuid(),
 poll_id uuid not null references public.club_polls(id),
 label text not null check(length(trim(label)) between 1 and 150),
 position integer not null check(position between 1 and 10),
 unique(poll_id,id),unique(poll_id,position),unique(poll_id,label)
);
create table public.club_poll_roster(
 poll_id uuid not null references public.club_polls(id),
 member_id uuid not null references public.members(id),
 primary key(poll_id,member_id)
);
create table public.club_poll_votes(
 poll_id uuid not null,
 member_id uuid not null,
 option_id uuid not null,
 voted_at timestamptz not null default now(),
 primary key(poll_id,member_id),
 foreign key(poll_id,member_id) references public.club_poll_roster(poll_id,member_id),
 foreign key(poll_id,option_id) references public.club_poll_options(poll_id,id)
);
alter table public.club_polls enable row level security;
alter table public.club_poll_options enable row level security;
alter table public.club_poll_roster enable row level security;
alter table public.club_poll_votes enable row level security;
revoke all on public.club_polls,public.club_poll_options,public.club_poll_roster,public.club_poll_votes from public,anon,authenticated,service_role;
grant select,insert,update on public.club_polls to service_role;
grant select,insert on public.club_poll_options,public.club_poll_roster,public.club_poll_votes to service_role;
create index club_poll_votes_option_idx on public.club_poll_votes(poll_id,option_id);
create index club_poll_roster_member_idx on public.club_poll_roster(member_id,poll_id);
create function public.create_club_poll(p_user uuid,p_session uuid,p_question text,p_options text[],p_closes timestamptz)
returns uuid language plpgsql security invoker set search_path='' as $$
declare v_actor uuid; v_id uuid;
begin
 v_actor:=public.require_activity_actor(p_user,p_session,'polls.manage');
 if p_question is null or length(trim(p_question)) not between 1 and 300 or p_options is null or cardinality(p_options) not between 2 and 10 or exists(select 1 from unnest(p_options) o where o is null or length(trim(o)) not between 1 and 150) or (select count(distinct lower(trim(o))) from unnest(p_options)o)<>cardinality(p_options) or p_closes is null or not isfinite(p_closes) or p_closes<=now() or p_closes>now()+interval '90 days' then raise exception 'Invalid poll' using errcode='22023'; end if;
 insert into public.club_polls(question,created_by,closes_at) values(trim(p_question),v_actor,p_closes) returning id into v_id;
 insert into public.club_poll_options(poll_id,label,position) select v_id,trim(o),n::integer from unnest(p_options) with ordinality x(o,n);
 insert into public.audit_events(actor_id,action,target_type,target_id) values(v_actor,'poll.created','poll',v_id::text);
 return v_id;
end $$;
create function public.transition_club_poll(p_user uuid,p_session uuid,p_poll uuid,p_next text,p_roster uuid[] default null)
returns boolean language plpgsql security invoker set search_path='' as $$
declare v_actor uuid; p public.club_polls%rowtype; v_role text; v_now timestamptz;
begin
 v_actor:=public.require_activity_actor(p_user,p_session,'polls.manage');
 select role into v_role from public.members where id=v_actor;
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
end $$;
create function public.cast_club_poll_vote(p_user uuid,p_session uuid,p_poll uuid,p_option uuid)
returns boolean language plpgsql security invoker set search_path='' as $$
declare v_actor uuid; p public.club_polls%rowtype;
begin
 v_actor:=public.require_activity_actor(p_user,p_session);
 select * into p from public.club_polls where id=p_poll for share;
 if not found or p.status<>'open' or p.closes_at<=clock_timestamp() or not exists(select 1 from public.club_poll_roster where poll_id=p_poll and member_id=v_actor) then raise exception 'Vote unavailable' using errcode='42501'; end if;
 if not exists(select 1 from public.club_poll_options where poll_id=p_poll and id=p_option) then raise exception 'Invalid option' using errcode='22023'; end if;
 insert into public.club_poll_votes(poll_id,member_id,option_id) values(p_poll,v_actor,p_option) on conflict(poll_id,member_id) do nothing;
 return found;
end $$;
create function public.list_my_club_polls(p_user uuid,p_session uuid,p_limit integer default 50,p_offset integer default 0)
returns jsonb language plpgsql security invoker set search_path='' as $$
declare v_actor uuid;
begin
 v_actor:=public.require_activity_actor(p_user,p_session);
 if p_limit is null or p_limit not between 1 and 100 or p_offset is null or p_offset not between 0 and 100000 then raise exception 'Invalid page' using errcode='22023'; end if;
 return (select coalesce(jsonb_agg(jsonb_build_object('id',p.id,'question',p.question,'status',case when p.status='open' and p.closes_at<=now() then 'closed' else p.status end,'closes_at',p.closes_at,'voted',exists(select 1 from public.club_poll_votes v where v.poll_id=p.id and v.member_id=v_actor),'options',(select jsonb_agg(jsonb_build_object('id',o.id,'label',o.label,'votes',case when p.status='closed' or p.closes_at<=now() then (select count(*) from public.club_poll_votes v where v.poll_id=p.id and v.option_id=o.id) else null end) order by o.position) from public.club_poll_options o where o.poll_id=p.id)) order by p.created_at desc,p.id desc),'[]'::jsonb) from (select cp.* from public.club_polls cp join public.club_poll_roster r on r.poll_id=cp.id where r.member_id=v_actor and cp.status in ('open','closed') order by cp.created_at desc,cp.id desc limit p_limit offset p_offset)p);
end $$;
revoke all on function public.create_club_poll(uuid,uuid,text,text[],timestamptz),public.transition_club_poll(uuid,uuid,uuid,text,uuid[]),public.cast_club_poll_vote(uuid,uuid,uuid,uuid),public.list_my_club_polls(uuid,uuid,integer,integer) from public,anon,authenticated;
grant execute on function public.create_club_poll(uuid,uuid,text,text[],timestamptz),public.transition_club_poll(uuid,uuid,uuid,text,uuid[]),public.cast_club_poll_vote(uuid,uuid,uuid,uuid),public.list_my_club_polls(uuid,uuid,integer,integer) to service_role;