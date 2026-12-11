create function public.list_management_records(p_user uuid,p_session uuid,p_kind text,p_limit integer default 50,p_offset integer default 0) returns jsonb language plpgsql security invoker set search_path='' as $$
declare a uuid; r text; result jsonb;
begin
 if p_kind is null or p_kind not in ('tasks','polls','announcements','certificate_activities','audit') then raise exception 'Invalid management section' using errcode='22023';end if;
 a:=public.require_activity_actor(p_user,p_session,case p_kind when 'tasks' then 'tasks.manage' when 'polls' then 'polls.manage' when 'announcements' then 'announcements.manage' when 'certificate_activities' then 'certificates.manage' else null end);
 select role into r from public.members where id=a;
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
end $$;
create function public.list_management_members(p_user uuid,p_session uuid,p_kind text,p_limit integer default 100,p_offset integer default 0) returns jsonb language plpgsql security invoker set search_path='' as $$
declare a uuid;
begin
 if p_kind is null or p_kind not in ('tasks','polls') then raise exception 'Invalid management section' using errcode='22023';end if;
 a:=public.require_activity_actor(p_user,p_session,case when p_kind='tasks' then 'tasks.manage' else 'polls.manage' end);
 if p_limit is null or p_limit not between 1 and 100 or p_offset is null or p_offset not between 0 and 100000 then raise exception 'Invalid page' using errcode='22023';end if;
 return jsonb_build_object('items',(select coalesce(jsonb_agg(to_jsonb(q) order by full_name,id),'[]'::jsonb) from (select id,full_name,username from public.members where status='active' and not password_change_required and auth_user_id is not null order by full_name,id limit p_limit offset p_offset)q));
end $$;
revoke all on function public.list_management_records(uuid,uuid,text,integer,integer),public.list_management_members(uuid,uuid,text,integer,integer) from public,anon,authenticated;
grant execute on function public.list_management_records(uuid,uuid,text,integer,integer),public.list_management_members(uuid,uuid,text,integer,integer) to service_role;