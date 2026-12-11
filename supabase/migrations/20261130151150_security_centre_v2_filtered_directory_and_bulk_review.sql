-- Owner-only directory. Search/filter before pagination; never return credential material or binding hashes.
create function public.owner_security_directory(p_user uuid,p_session uuid,p_tab text,p_search text,p_department uuid,p_filter text,p_limit integer default 50,p_offset integer default 0)
returns jsonb language plpgsql security invoker set search_path='' as $$
declare a uuid; result jsonb;
begin
 a:=public.require_activity_actor(p_user,p_session);perform public.require_provisioning_owner(a,p_session);
 if p_tab is null or p_tab not in ('requests','devices','sessions','alerts') or p_search is null or length(p_search)>100 or p_filter is null or p_filter not in ('all','ready','incomplete','review','unreviewed','reviewed') or p_limit is null or p_limit not between 1 and 100 or p_offset is null or p_offset not between 0 and 100000 then raise exception 'Invalid directory filter' using errcode='22023';end if;
 if (p_tab='requests' and p_filter not in ('all','ready','incomplete','review')) or (p_tab='alerts' and p_filter not in ('all','unreviewed','reviewed')) or (p_tab in ('devices','sessions') and p_filter<>'all') then raise exception 'Invalid tab filter' using errcode='22023';end if;
 with req as (
 select 'requests'::text tab,r.id::text id,m.id member_id,m.full_name,m.username,r.requested_at sort_time,
 jsonb_build_object('reason',r.reason,'requested_at',r.requested_at,'passkey_enrolled',exists(select 1 from public.passkey_credentials c where c.binding_id=b.id and c.member_id=m.id and c.revoked_at is null),'replacement',exists(select 1 from public.device_bindings d where d.member_id=m.id and d.approved_at is not null),'flagged',exists(select 1 from public.security_events e where e.member_id=m.id and e.reviewed_at is null),'self',m.id=a,'member_active',m.status='active' and not m.password_change_required) data
 from public.device_change_requests r join public.members m on m.id=r.member_id join public.device_bindings b on b.id=r.requested_binding_id and b.member_id=m.id where r.status='pending' and b.status='pending'
 ), records as (
 select * from req
 union all
 select 'devices',b.id::text,m.id,m.full_name,m.username,b.approved_at,jsonb_build_object('approved_at',b.approved_at,'passkey_enrolled',exists(select 1 from public.passkey_credentials c where c.binding_id=b.id and c.revoked_at is null),'self',m.id=a) from public.device_bindings b join public.members m on m.id=b.member_id where b.status='active'
 union all
 select 'sessions',s.session_id::text,m.id,m.full_name,m.username,s.last_seen_at,jsonb_build_object('device_label',s.device_label,'last_seen_at',s.last_seen_at,'expires_at',s.expires_at,'current_session',s.session_id=p_session) from public.app_sessions s join public.members m on m.id=s.member_id join auth.sessions au on au.id=s.session_id and au.user_id=m.auth_user_id where s.revoked_at is null and s.expires_at>now() and s.last_seen_at>now()-interval '30 minutes' and s.last_seen_at<=now() and (au.not_after is null or au.not_after>now())
 union all
 select 'alerts',e.id::text,m.id,m.full_name,m.username,e.created_at,jsonb_build_object('event_type',e.event_type,'reason_code',e.reason_code,'created_at',e.created_at,'reviewed_at',e.reviewed_at) from public.security_events e left join public.members m on m.id=e.member_id
 ), enriched as (
 select r.*,coalesce((select jsonb_agg(d.name order by d.name) from public.club_department_members dm join public.club_departments d on d.id=dm.department_id where dm.member_id=r.member_id and d.archived_at is null),'[]'::jsonb) departments,
 case when r.tab<>'requests' then null when (r.data->>'replacement')::boolean or (r.data->>'flagged')::boolean or (r.data->>'self')::boolean or not (r.data->>'member_active')::boolean then 'review' when (r.data->>'passkey_enrolled')::boolean then 'ready' else 'incomplete' end category
 from records r
 ), filtered as (
 select * from enriched e where e.tab=p_tab and (p_department is null or exists(select 1 from public.club_department_members dm join public.club_departments d on d.id=dm.department_id where dm.member_id=e.member_id and d.id=p_department and d.archived_at is null))
 and (trim(p_search)='' or strpos(lower(coalesce(e.full_name,'')),lower(trim(p_search)))>0 or strpos(lower(coalesce(e.username,'')),lower(trim(p_search)))>0 or strpos(lower(e.departments::text),lower(trim(p_search)))>0)
 and (p_filter='all' or e.category=p_filter or (p_tab='alerts' and ((p_filter='reviewed' and e.data->>'reviewed_at' is not null) or (p_filter='unreviewed' and e.data->>'reviewed_at' is null))))
 ), paged as (
 select * from filtered order by case when category='review' then 0 when category='incomplete' then 1 else 2 end,sort_time desc nulls last,id desc limit p_limit offset p_offset
 )
 select jsonb_build_object('counts',(select jsonb_build_object('requests',count(*) filter(where tab='requests'),'devices',count(*) filter(where tab='devices'),'sessions',count(*) filter(where tab='sessions'),'alerts',count(*) filter(where tab='alerts' and data->>'reviewed_at' is null)) from records),
 'total',(select count(*) from filtered),'departments',(select coalesce(jsonb_agg(jsonb_build_object('id',id,'name',name) order by name,id),'[]'::jsonb) from public.club_departments where archived_at is null),
 'items',(select coalesce(jsonb_agg(data||jsonb_build_object('id',id,'full_name',full_name,'username',username,'departments',departments,'category',category) order by case when category='review' then 0 when category='incomplete' then 1 else 2 end,sort_time desc nulls last,id desc),'[]'::jsonb) from paged)) into result;
 return result;
end $$;
-- All-or-nothing; no self-approval in batch, no replacement, no unreviewed alert.
create function public.owner_bulk_device_review(p_user uuid,p_session uuid,p_requests uuid[],p_approve boolean,p_reason text)
returns jsonb language plpgsql security invoker set search_path='' as $$
declare a uuid; x uuid; m uuid; b uuid; n integer:=0;
begin
 a:=public.require_activity_actor(p_user,p_session);perform public.require_provisioning_owner(a,p_session);
 if p_requests is null or cardinality(p_requests) not between 1 and 100 or array_position(p_requests,null) is not null or cardinality(p_requests)<>(select count(distinct v) from unnest(p_requests)v) or p_approve is null or p_reason is null or length(trim(p_reason)) not between 1 and 500 then raise exception 'Invalid batch' using errcode='22023';end if;
 for x in select v from unnest(p_requests)v order by v loop
  select r.member_id,r.requested_binding_id into m,b from public.device_change_requests r where r.id=x and r.status='pending';
  if not found or m=a then raise exception 'Individual review required' using errcode='22023';end if;
  perform 1 from public.members where id=m and status='active' and not password_change_required for update;
  if not found then raise exception 'Member unavailable' using errcode='22023';end if;
  perform 1 from public.device_change_requests where id=x and member_id=m and requested_binding_id=b and status='pending' for update;
  if not found then raise exception 'Request changed' using errcode='22023';end if;
  perform 1 from public.device_bindings where id=b and member_id=m and status='pending' for update;
  if not found or exists(select 1 from public.device_bindings where member_id=m and approved_at is not null) or exists(select 1 from public.security_events where member_id=m and reviewed_at is null) then raise exception 'Individual review required' using errcode='22023';end if;
  if p_approve and not exists(select 1 from public.passkey_credentials where binding_id=b and member_id=m and revoked_at is null) then raise exception 'Passkey enrollment required' using errcode='22023';end if;
  perform public.review_device_binding(a,p_session,x,p_approve,p_reason);n:=n+1;
 end loop;
 insert into public.audit_events(actor_id,action,target_type,reason) values(a,case when p_approve then 'device.bulk_approve' else 'device.bulk_reject' end,'device_change_request',jsonb_build_object('count',n,'reason',trim(p_reason))::text);
 return jsonb_build_object('count',n,'approved',p_approve);
end $$;
revoke all on function public.owner_security_directory(uuid,uuid,text,text,uuid,text,integer,integer),public.owner_bulk_device_review(uuid,uuid,uuid[],boolean,text) from public,anon,authenticated;
grant execute on function public.owner_security_directory(uuid,uuid,text,text,uuid,text,integer,integer),public.owner_bulk_device_review(uuid,uuid,uuid[],boolean,text) to service_role;