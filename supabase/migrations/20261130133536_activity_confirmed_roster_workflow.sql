-- Scoped selection catalogue; unrestricted activity managers only until department-scope grants are implemented.
create function public.get_activity_selection_catalogue(p_user uuid,p_session uuid)
returns jsonb language plpgsql security invoker set search_path='' as $$
declare a uuid;
begin
 a:=public.require_activity_actor(p_user,p_session,'activities.manage');
 if (select count(*) from public.members where status='active' and not password_change_required and auth_user_id is not null)>1000 or (select count(*) from public.club_departments where archived_at is null)>100 then raise exception 'Catalogue exceeds limit' using errcode='22023';end if;
 return jsonb_build_object('departments',(select coalesce(jsonb_agg(jsonb_build_object('id',id,'name',name) order by name,id),'[]'::jsonb) from public.club_departments where archived_at is null),
 'members',(select coalesce(jsonb_agg(jsonb_build_object('id',id,'full_name',full_name,'username',username) order by full_name,id),'[]'::jsonb) from public.members where status='active' and not password_change_required and auth_user_id is not null));
end $$;
-- Snapshot a proposed roster separately from the published attendance roster.
create table public.activity_proposed_roster(
 activity_id uuid not null references public.activities(id),member_id uuid not null references public.members(id),primary key(activity_id,member_id)
);
alter table public.activity_proposed_roster enable row level security;
revoke all on public.activity_proposed_roster from public,anon,authenticated;
grant select,insert,update,delete on public.activity_proposed_roster to service_role;
create function public.submit_selected_activity(p_user uuid,p_session uuid,p_title text,p_description text,p_category text,p_venue text,p_start timestamptz,p_end timestamptz,p_budget bigint,p_mode text,p_departments uuid[],p_members uuid[],p_exclude uuid[],p_confirmed uuid[])
returns uuid language plpgsql security invoker set search_path='' as $$
declare a uuid; v_id uuid; v_result jsonb; v_roster uuid[];
begin
 a:=public.require_activity_actor(p_user,p_session,'activities.manage');
 v_result:=public.preview_activity_participants(p_user,p_session,p_mode,p_departments,p_members,p_exclude);
 select coalesce(array_agg((x->>'id')::uuid order by (x->>'id')::uuid),'{}'::uuid[]) into v_roster from jsonb_array_elements(v_result->'members') x;
 if cardinality(v_roster)=0 or p_confirmed is null or cardinality(p_confirmed)>1000 or array_position(p_confirmed,null) is not null or v_roster is distinct from (select array_agg(x order by x) from unnest(p_confirmed) x) then raise exception 'Participant list changed; preview again' using errcode='22023';end if;
 if p_start<=now() then raise exception 'Activity must be future' using errcode='22023';end if;
 v_id:=public.create_activity_draft(p_user,p_session,p_title,p_description,p_category,p_venue,p_start,p_end,p_budget);
 insert into public.activity_proposed_roster(activity_id,member_id) select v_id,x from unnest(v_roster) x;
 perform public.transition_activity(p_user,p_session,v_id,'pending_approval',null,'Submitted with confirmed participant snapshot');
 insert into public.audit_events(actor_id,action,target_type,target_id,reason) values(a,'activity.participants_proposed','activity',v_id::text,jsonb_build_object('mode',p_mode,'departments',p_departments,'count',cardinality(v_roster))::text);
 return v_id;
end $$;
create function public.list_live_activities(p_user uuid,p_session uuid,p_limit integer default 50,p_offset integer default 0)
returns jsonb language plpgsql security invoker set search_path='' as $$
declare a uuid; r text; manage boolean; attendance boolean;
begin
 a:=public.require_activity_actor(p_user,p_session);select role into r from public.members where id=a;
 manage:=r='super_admin' or (r='admin' and exists(select 1 from public.admin_permissions where member_id=a and permission_key='activities.manage'));
 attendance:=r='super_admin' or (r='admin' and exists(select 1 from public.admin_permissions where member_id=a and permission_key='attendance.manage'));
 if p_limit is null or p_limit not between 1 and 100 or p_offset is null or p_offset not between 0 and 100000 then raise exception 'Invalid page' using errcode='22023';end if;
 return jsonb_build_object('items',(select coalesce(jsonb_agg(to_jsonb(q) order by starts_at desc,id),'[]'::jsonb) from (
 select v.id,v.title,v.description,v.category,v.venue,v.starts_at,v.ends_at,v.status,v.attendance_finalised_at,
 case when manage or attendance then (select count(*) from public.activity_roster x where x.activity_id=v.id) else null end as participant_count,
 case when manage and (r='super_admin' or v.created_by=a) and v.status='pending_approval' then (select coalesce(jsonb_agg(jsonb_build_object('id',m.id,'full_name',m.full_name,'username',m.username) order by m.full_name,m.id),'[]'::jsonb) from public.activity_proposed_roster x join public.members m on m.id=x.member_id where x.activity_id=v.id) else null end as proposed_members,
 exists(select 1 from public.activity_roster x where x.activity_id=v.id and x.member_id=a) as my_participation,
 case when v.status='published' then (select x.response from public.rsvps x where x.activity_id=v.id and x.member_id=a) else null end as my_rsvp
 from public.activities v where v.archived_at is null and (r='super_admin' or (manage and v.created_by=a) or (attendance and v.status in ('published','completed')) or (v.status in ('published','completed') and exists(select 1 from public.activity_roster x where x.activity_id=v.id and x.member_id=a))) order by starts_at desc,id limit p_limit offset p_offset)q));
end $$;
create function public.owner_publish_selected_activity(p_user uuid,p_session uuid,p_activity uuid,p_reason text)
returns text language plpgsql security invoker set search_path='' as $$
declare a uuid; v_roster uuid[];
begin
 a:=public.require_activity_actor(p_user,p_session);perform public.require_provisioning_owner(a,p_session);
 perform 1 from public.activities where id=p_activity and status='pending_approval' and archived_at is null for update;
 if not found then raise exception 'Activity unavailable' using errcode='22023';end if;
 select array_agg(member_id order by member_id) into v_roster from public.activity_proposed_roster where activity_id=p_activity;
 return public.transition_activity(p_user,p_session,p_activity,'published',v_roster,p_reason);
end $$;
revoke all on function public.get_activity_selection_catalogue(uuid,uuid),public.submit_selected_activity(uuid,uuid,text,text,text,text,timestamptz,timestamptz,bigint,text,uuid[],uuid[],uuid[],uuid[]),public.list_live_activities(uuid,uuid,integer,integer),public.owner_publish_selected_activity(uuid,uuid,uuid,text) from public,anon,authenticated;
grant execute on function public.get_activity_selection_catalogue(uuid,uuid),public.submit_selected_activity(uuid,uuid,text,text,text,text,timestamptz,timestamptz,bigint,text,uuid[],uuid[],uuid[],uuid[]),public.list_live_activities(uuid,uuid,integer,integer),public.owner_publish_selected_activity(uuid,uuid,uuid,text) to service_role;