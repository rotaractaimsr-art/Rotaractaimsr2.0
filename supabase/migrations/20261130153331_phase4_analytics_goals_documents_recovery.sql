create table public.club_goals(id uuid primary key default gen_random_uuid(),title text not null check(length(trim(title)) between 1 and 150),metric text not null check(metric in ('activities','service_hours','attendance_rate','participation_rate')),target numeric(12,2) not null check(target>0),period_from date not null,period_until date not null,created_by uuid not null references public.members(id),created_at timestamptz not null default now(),archived_at timestamptz,check(period_until>period_from and period_until-period_from<=3660),check(metric not in ('attendance_rate','participation_rate') or target<=100));
create table public.club_documents(id uuid primary key default gen_random_uuid(),title text not null check(length(trim(title)) between 1 and 150),body text not null check(length(trim(body)) between 1 and 12000),audience text not null check(audience in ('members','admins')),status text not null default 'draft' check(status in ('draft','published','archived')),created_by uuid not null references public.members(id),created_at timestamptz not null default now(),archived_at timestamptz,check((status='archived')=(archived_at is not null)));
alter table public.club_goals enable row level security;
alter table public.club_documents enable row level security;
revoke all on public.club_goals,public.club_documents from public,anon,authenticated;
grant select,insert,update on public.club_goals,public.club_documents to service_role;
create function public.get_advanced_club_analytics(p_user uuid,p_session uuid,p_from date,p_until date) returns jsonb language plpgsql security invoker set search_path='' as $$
declare a uuid; result jsonb;
begin
 a:=public.require_activity_actor(p_user,p_session,'reports.view');
 if p_from is null or p_until is null or not isfinite(p_from) or not isfinite(p_until) or p_until<=p_from or p_until-p_from>366 then raise exception 'Invalid range' using errcode='22023';end if;
 with ev as (select id,starts_at from public.activities where archived_at is null and status in ('published','completed') and attendance_finalised_at is not null and starts_at>=(p_from::timestamp at time zone 'Asia/Kolkata') and starts_at<(p_until::timestamp at time zone 'Asia/Kolkata')),
 rec as (select e.id,e.starts_at,r.member_id,coalesce(t.status,'unmarked') status,coalesce(t.credited_minutes,0) minutes from ev e join public.activity_roster r on r.activity_id=e.id left join public.attendance_records t on t.activity_id=e.id and t.member_id=r.member_id),
 depts as (select d.id,d.name,(select count(*) from public.club_department_members dm join public.members m on m.id=dm.member_id where dm.department_id=d.id and m.status='active') members,count(r.id) expected,count(r.id) filter(where r.status='present') present,count(r.id) filter(where r.status='late') late,count(r.id) filter(where r.status='absent') absent,count(r.id) filter(where r.status='excused') excused,coalesce(sum(r.minutes) filter(where r.status in ('present','late')),0) approved_minutes from public.club_departments d left join public.club_department_members dm on dm.department_id=d.id left join rec r on r.member_id=dm.member_id where d.archived_at is null group by d.id,d.name),
 periods as (select to_char(g,'YYYY-MM') as period_key from generate_series(date_trunc('month',p_from::timestamp),date_trunc('month',(p_until-1)::timestamp),interval '1 month') g),
 monthly as (select m.period_key,count(r.id) filter(where r.status='present') present,count(r.id) filter(where r.status='late') late,count(r.id) filter(where r.status='absent') absent,count(r.id) filter(where r.status='excused') excused,coalesce(sum(r.minutes) filter(where r.status in ('present','late')),0) approved_minutes from periods m left join rec r on to_char(r.starts_at at time zone 'Asia/Kolkata','YYYY-MM')=m.period_key group by m.period_key)
 select jsonb_build_object('summary',public.get_club_report(p_user,p_session,p_from,p_until),'departments',(select coalesce(jsonb_agg(to_jsonb(d)||jsonb_build_object('rate',public.report_attendance_rate(d.present,d.late,d.absent)) order by d.name,d.id),'[]'::jsonb) from depts d),'monthly',(select coalesce(jsonb_agg(to_jsonb(m)||jsonb_build_object('rate',public.report_attendance_rate(m.present,m.late,m.absent)) order by m.period_key),'[]'::jsonb) from monthly m),'department_basis','current_membership') into result;
 return result;
end $$;
create function public.list_club_goals(p_user uuid,p_session uuid,p_limit integer default 50,p_offset integer default 0) returns jsonb language plpgsql security invoker set search_path='' as $$
declare a uuid;
begin
 a:=public.require_activity_actor(p_user,p_session,'reports.view');
 if p_limit is null or p_limit not between 1 and 100 or p_offset is null or p_offset not between 0 and 100000 then raise exception 'Invalid page' using errcode='22023';end if;
 return jsonb_build_object('items',(select coalesce(jsonb_agg(to_jsonb(q) order by period_until,id),'[]'::jsonb) from (select g.id,g.title,g.metric,g.target,g.period_from,g.period_until,case g.metric when 'activities' then (m.metrics->>'finalised_activity_count')::numeric when 'service_hours' then (m.metrics->>'approved_minutes')::numeric/60 when 'attendance_rate' then (m.metrics->>'attendance_rate_pct')::numeric else (m.metrics->>'participation_pct')::numeric end current_value from (select * from public.club_goals where archived_at is null order by period_until,id limit p_limit offset p_offset)g cross join lateral (select public.attendance_report_metrics(g.period_from,g.period_until,null) metrics)m)q));
end $$;
create function public.owner_save_club_goal(p_user uuid,p_session uuid,p_goal uuid,p_title text,p_metric text,p_target numeric,p_from date,p_until date) returns uuid language plpgsql security invoker set search_path='' as $$
declare a uuid; i uuid;
begin
 a:=public.require_activity_actor(p_user,p_session);perform public.require_provisioning_owner(a,p_session);
 if p_title is null or length(trim(p_title)) not between 1 and 150 or p_metric is null or p_metric not in ('activities','service_hours','attendance_rate','participation_rate') or p_target is null or p_target::text in ('NaN','Infinity','-Infinity') or p_target<=0 or p_target>10000000 or round(p_target,2)<>p_target or (p_metric in ('attendance_rate','participation_rate') and p_target>100) or p_from is null or p_until is null or not isfinite(p_from) or not isfinite(p_until) or p_until<=p_from or p_until-p_from>3660 then raise exception 'Invalid goal' using errcode='22023';end if;
 if p_goal is null then insert into public.club_goals(title,metric,target,period_from,period_until,created_by) values(trim(p_title),p_metric,p_target,p_from,p_until,a) returning id into i;
 else update public.club_goals set title=trim(p_title),metric=p_metric,target=p_target,period_from=p_from,period_until=p_until where id=p_goal and archived_at is null returning id into i;if not found then raise exception 'Goal unavailable' using errcode='22023';end if;end if;
 insert into public.audit_events(actor_id,action,target_type,target_id) values(a,'goal.save','goal',i::text);return i;
end $$;
create function public.list_club_documents(p_user uuid,p_session uuid,p_limit integer default 50,p_offset integer default 0) returns jsonb language plpgsql security invoker set search_path='' as $$
declare a uuid; r text; manage boolean;
begin
 a:=public.require_activity_actor(p_user,p_session);select role into r from public.members where id=a;
 manage:=r='super_admin' or (r='admin' and exists(select 1 from public.admin_permissions where member_id=a and permission_key='documents.manage'));
 if p_limit is null or p_limit not between 1 and 100 or p_offset is null or p_offset not between 0 and 100000 then raise exception 'Invalid page' using errcode='22023';end if;
 return jsonb_build_object('can_manage',manage,'items',(select coalesce(jsonb_agg(to_jsonb(q) order by created_at desc,id),'[]'::jsonb) from (select id,title,body,audience,status,created_at,(r='super_admin' or (manage and created_by=a)) can_edit from public.club_documents where archived_at is null and ((status='published' and (audience='members' or r in ('admin','super_admin'))) or r='super_admin' or (manage and created_by=a)) order by created_at desc,id limit p_limit offset p_offset)q));
end $$;
create function public.save_club_document(p_user uuid,p_session uuid,p_document uuid,p_title text,p_body text,p_audience text) returns uuid language plpgsql security invoker set search_path='' as $$
declare a uuid; r text; i uuid;
begin
 a:=public.require_activity_actor(p_user,p_session,'documents.manage');select role into r from public.members where id=a;
 if p_title is null or length(trim(p_title)) not between 1 and 150 or p_body is null or length(trim(p_body)) not between 1 and 12000 or p_audience is null or p_audience not in ('members','admins') then raise exception 'Invalid document' using errcode='22023';end if;
 if p_document is null then insert into public.club_documents(title,body,audience,created_by) values(trim(p_title),p_body,p_audience,a) returning id into i;
 else update public.club_documents set title=trim(p_title),body=p_body,audience=p_audience where id=p_document and status='draft' and (r='super_admin' or created_by=a) returning id into i;if not found then raise exception 'Draft unavailable' using errcode='42501';end if;end if;
 insert into public.audit_events(actor_id,action,target_type,target_id) values(a,'document.save','document',i::text);return i;
end $$;
create function public.transition_club_document(p_user uuid,p_session uuid,p_document uuid,p_next text) returns boolean language plpgsql security invoker set search_path='' as $$
declare a uuid; r text;
begin
 a:=public.require_activity_actor(p_user,p_session,'documents.manage');select role into r from public.members where id=a;
 if p_next='published' then update public.club_documents set status='published' where id=p_document and status='draft' and (r='super_admin' or created_by=a);
 elsif p_next='archived' then update public.club_documents set status='archived',archived_at=now() where id=p_document and status in ('draft','published') and (r='super_admin' or created_by=a);
 else raise exception 'Invalid transition' using errcode='22023';end if;
 if not found then raise exception 'Document unavailable' using errcode='42501';end if;
 insert into public.audit_events(actor_id,action,target_type,target_id) values(a,'document.'||p_next,'document',p_document::text);return true;
end $$;
create function public.owner_recycle_list(p_user uuid,p_session uuid,p_limit integer default 50,p_offset integer default 0) returns jsonb language plpgsql security invoker set search_path='' as $$
declare a uuid;
begin
 a:=public.require_activity_actor(p_user,p_session);perform public.require_provisioning_owner(a,p_session);
 if p_limit is null or p_limit not between 1 and 100 or p_offset is null or p_offset not between 0 and 100000 then raise exception 'Invalid page' using errcode='22023';end if;
 return jsonb_build_object('items',(select coalesce(jsonb_agg(to_jsonb(q) order by archived_at desc,kind,id),'[]'::jsonb) from (select * from (select id,'department' kind,name title,archived_at from public.club_departments where archived_at is not null union all select id,'announcement',title,archived_at from public.announcements where status='archived' union all select id,'document',title,archived_at from public.club_documents where status='archived' union all select id,'goal',title,archived_at from public.club_goals where archived_at is not null) all_items order by archived_at desc,kind,id limit p_limit offset p_offset)q));
end $$;
create function public.owner_recover_record(p_user uuid,p_session uuid,p_kind text,p_id uuid,p_reason text) returns boolean language plpgsql security invoker set search_path='' as $$
declare a uuid;
begin
 a:=public.require_activity_actor(p_user,p_session);perform public.require_provisioning_owner(a,p_session);
 if p_reason is null or length(trim(p_reason)) not between 1 and 500 then raise exception 'Invalid reason' using errcode='22023';end if;
 case p_kind when 'department' then update public.club_departments set archived_at=null where id=p_id and archived_at is not null;
 when 'announcement' then update public.announcements set status='draft',archived_at=null,published_at=null where id=p_id and status='archived';
 when 'document' then update public.club_documents set status='draft',archived_at=null where id=p_id and status='archived';
 when 'goal' then update public.club_goals set archived_at=null where id=p_id and archived_at is not null;
 else raise exception 'Invalid record' using errcode='22023';end case;
 if not found then raise exception 'Record unavailable' using errcode='22023';end if;
 insert into public.audit_events(actor_id,action,target_type,target_id,reason) values(a,'record.restore',p_kind,p_id::text,trim(p_reason));return true;
end $$;
create function public.owner_archive_goal(p_user uuid,p_session uuid,p_goal uuid,p_reason text) returns boolean language plpgsql security invoker set search_path='' as $$
declare a uuid;
begin
 a:=public.require_activity_actor(p_user,p_session);perform public.require_provisioning_owner(a,p_session);
 if p_reason is null or length(trim(p_reason)) not between 1 and 500 then raise exception 'Invalid reason' using errcode='22023';end if;
 update public.club_goals set archived_at=now() where id=p_goal and archived_at is null;if not found then raise exception 'Goal unavailable' using errcode='22023';end if;
 insert into public.audit_events(actor_id,action,target_type,target_id,reason) values(a,'goal.archive','goal',p_goal::text,trim(p_reason));return true;
end $$;
revoke all on function public.get_advanced_club_analytics(uuid,uuid,date,date),public.list_club_goals(uuid,uuid,integer,integer),public.owner_save_club_goal(uuid,uuid,uuid,text,text,numeric,date,date),public.list_club_documents(uuid,uuid,integer,integer),public.save_club_document(uuid,uuid,uuid,text,text,text),public.transition_club_document(uuid,uuid,uuid,text),public.owner_recycle_list(uuid,uuid,integer,integer),public.owner_recover_record(uuid,uuid,text,uuid,text),public.owner_archive_goal(uuid,uuid,uuid,text) from public,anon,authenticated;
grant execute on function public.get_advanced_club_analytics(uuid,uuid,date,date),public.list_club_goals(uuid,uuid,integer,integer),public.owner_save_club_goal(uuid,uuid,uuid,text,text,numeric,date,date),public.list_club_documents(uuid,uuid,integer,integer),public.save_club_document(uuid,uuid,uuid,text,text,text),public.transition_club_document(uuid,uuid,uuid,text),public.owner_recycle_list(uuid,uuid,integer,integer),public.owner_recover_record(uuid,uuid,text,uuid,text),public.owner_archive_goal(uuid,uuid,uuid,text) to service_role;