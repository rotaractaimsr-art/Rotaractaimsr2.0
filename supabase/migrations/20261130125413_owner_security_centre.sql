-- Owner-only security centre: never return binding hashes, credential IDs, keys or provider tokens.
create function public.get_owner_security_centre(p_user uuid,p_session uuid,p_limit integer default 50,p_offset integer default 0)
returns jsonb language plpgsql security invoker set search_path='' as $$
declare v_actor uuid;
begin
 v_actor:=public.require_activity_actor(p_user,p_session);
 perform public.require_provisioning_owner(v_actor,p_session);
 if p_limit is null or p_limit not between 1 and 100 or p_offset is null or p_offset not between 0 and 100000 then raise exception 'Invalid page' using errcode='22023';end if;
 return jsonb_build_object(
 'requests',(select coalesce(jsonb_agg(to_jsonb(q) order by requested_at desc,id desc),'[]'::jsonb) from
 (select r.id,m.full_name,m.username,d.name as designation,r.reason,r.requested_at,
 exists(select 1 from public.passkey_credentials c where c.binding_id=b.id and c.member_id=m.id and c.revoked_at is null) as passkey_enrolled,
 exists(select 1 from public.device_bindings old where old.member_id=m.id and old.status='active') as replacement
 from public.device_change_requests r join public.members m on m.id=r.member_id join public.device_bindings b on b.id=r.requested_binding_id and b.member_id=m.id left join public.designations d on d.id=m.designation_id
 where r.status='pending' and b.status='pending' order by r.requested_at desc,r.id desc limit p_limit offset p_offset)q),
 'devices',(select coalesce(jsonb_agg(to_jsonb(q) order by approved_at desc,id desc),'[]'::jsonb) from
 (select b.id,m.full_name,m.username,b.approved_at,b.created_at,
 exists(select 1 from public.passkey_credentials c where c.binding_id=b.id and c.revoked_at is null) as passkey_enrolled
 from public.device_bindings b join public.members m on m.id=b.member_id where b.status='active' order by b.approved_at desc,b.id desc limit p_limit offset p_offset)q),
 'sessions',(select coalesce(jsonb_agg(to_jsonb(q) order by last_seen_at desc,id desc),'[]'::jsonb) from
 (select s.session_id as id,m.full_name,m.username,s.device_label,s.issued_at,s.last_seen_at,s.expires_at,s.session_id=p_session as current_session
 from public.app_sessions s join public.members m on m.id=s.member_id join auth.sessions a on a.id=s.session_id and a.user_id=m.auth_user_id
 where s.revoked_at is null and s.expires_at>now() and s.last_seen_at>now()-interval '30 minutes' and s.last_seen_at<=now() and (a.not_after is null or a.not_after>now()) order by s.last_seen_at desc,s.session_id desc limit p_limit offset p_offset)q),
 'alerts',(select coalesce(jsonb_agg(to_jsonb(q) order by created_at desc,id desc),'[]'::jsonb) from
 (select e.id::text as id,m.full_name,e.event_type,e.reason_code,e.created_at,e.reviewed_at from public.security_events e left join public.members m on m.id=e.member_id order by e.created_at desc,e.id desc limit p_limit offset p_offset)q));
end $$;
create function public.owner_review_device_request(p_user uuid,p_session uuid,p_request uuid,p_approve boolean,p_reason text)
returns jsonb language plpgsql security invoker set search_path='' as $$
declare v_actor uuid;
begin
 v_actor:=public.require_activity_actor(p_user,p_session);
 return public.review_device_binding(v_actor,p_session,p_request,p_approve,p_reason);
end $$;
create function public.owner_revoke_registered_device(p_user uuid,p_session uuid,p_binding uuid,p_reason text)
returns boolean language plpgsql security invoker set search_path='' as $$
declare v_actor uuid; v_target uuid; v_now timestamptz;
begin
 v_actor:=public.require_activity_actor(p_user,p_session);
 perform public.require_provisioning_owner(v_actor,p_session);
 if p_reason is null or length(trim(p_reason)) not between 1 and 500 then raise exception 'Invalid reason' using errcode='22023';end if;
 select member_id into v_target from public.device_bindings where id=p_binding and status='active';
 if not found then return false;end if;
 perform 1 from public.members where id=v_target for update;
 v_now:=clock_timestamp();
 update public.device_bindings set status='revoked',revoked_at=v_now where id=p_binding and member_id=v_target and status='active';
 if not found then return false;end if;
 update public.passkey_credentials set revoked_at=v_now where binding_id=p_binding and member_id=v_target and revoked_at is null;
 update public.passkey_challenges set consumed_at=v_now where binding_id=p_binding and consumed_at is null;
 update public.app_sessions set revoked_at=v_now where member_id=v_target and revoked_at is null;
 insert into public.audit_events(actor_id,action,target_type,target_id,reason) values(v_actor,'device.revoke','device_binding',p_binding::text,trim(p_reason));
 return true;
end $$;
create function public.owner_revoke_app_session(p_user uuid,p_session uuid,p_target_session uuid)
returns boolean language plpgsql security invoker set search_path='' as $$
declare v_actor uuid;
begin
 v_actor:=public.require_activity_actor(p_user,p_session);
 if p_target_session=p_session then raise exception 'Use sign out for current session' using errcode='22023';end if;
 return public.revoke_member_session(v_actor,p_session,p_target_session);
end $$;
revoke all on function public.get_owner_security_centre(uuid,uuid,integer,integer),public.owner_review_device_request(uuid,uuid,uuid,boolean,text),public.owner_revoke_registered_device(uuid,uuid,uuid,text),public.owner_revoke_app_session(uuid,uuid,uuid) from public,anon,authenticated;
grant execute on function public.get_owner_security_centre(uuid,uuid,integer,integer),public.owner_review_device_request(uuid,uuid,uuid,boolean,text),public.owner_revoke_registered_device(uuid,uuid,uuid,text),public.owner_revoke_app_session(uuid,uuid,uuid) to service_role;