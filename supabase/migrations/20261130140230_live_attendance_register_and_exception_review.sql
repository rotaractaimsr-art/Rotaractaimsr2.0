create function public.get_activity_attendance_register(p_user uuid,p_session uuid,p_activity uuid,p_limit integer default 50,p_offset integer default 0)
returns jsonb language plpgsql security invoker set search_path='' as $$
declare actor uuid; role_name text; can_mark boolean; can_review boolean; can_alert boolean; a public.activities%rowtype;
begin
 actor:=public.require_activity_actor(p_user,p_session);
 select role into role_name from public.members where id=actor;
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
end $$;
create function public.review_activity_security_alert(p_user uuid,p_session uuid,p_activity uuid,p_alert bigint,p_reason text)
returns boolean language plpgsql security invoker set search_path='' as $$
declare actor uuid;
begin
 actor:=public.require_activity_actor(p_user,p_session,'alerts.review');
 if p_alert is null or p_alert<1 or p_reason is null or length(trim(p_reason)) not between 1 and 500 then raise exception 'Invalid review' using errcode='22023';end if;
 perform 1 from public.activities where id=p_activity and archived_at is null for update;
 if not found then raise exception 'Activity unavailable' using errcode='22023';end if;
 update public.security_events set reviewed_by=actor,reviewed_at=now() where id=p_alert and activity_id=p_activity and reviewed_at is null and member_id is distinct from actor;
 if not found then raise exception 'Alert unavailable or self review prohibited' using errcode='42501';end if;
 insert into public.audit_events(actor_id,action,target_type,target_id,reason) values(actor,'security.alert_review','security_event',p_alert::text,trim(p_reason));
 return true;
end $$;
create function public.get_my_activity_requests(p_user uuid,p_session uuid,p_limit integer default 50,p_offset integer default 0)
returns jsonb language plpgsql security invoker set search_path='' as $$
declare actor uuid;
begin
 actor:=public.require_activity_actor(p_user,p_session);
 if p_limit is null or p_limit not between 1 and 100 or p_offset is null or p_offset not between 0 and 100000 then raise exception 'Invalid page' using errcode='22023';end if;
 return jsonb_build_object('items',(select coalesce(jsonb_agg(to_jsonb(q) order by created_at desc,id),'[]'::jsonb) from (select r.id,a.title activity_title,r.kind,r.reason,r.status,r.created_at,r.reviewed_at from public.attendance_requests r join public.activities a on a.id=r.activity_id where r.member_id=actor order by r.created_at desc,r.id limit p_limit offset p_offset)q));
end $$;
revoke all on function public.get_activity_attendance_register(uuid,uuid,uuid,integer,integer),public.review_activity_security_alert(uuid,uuid,uuid,bigint,text),public.get_my_activity_requests(uuid,uuid,integer,integer) from public,anon,authenticated;
grant execute on function public.get_activity_attendance_register(uuid,uuid,uuid,integer,integer),public.review_activity_security_alert(uuid,uuid,uuid,bigint,text),public.get_my_activity_requests(uuid,uuid,integer,integer) to service_role;