-- Browser binding is a pseudonymous browser token, not a physical device identifier.
create function public.get_my_device_status(p_user uuid,p_session uuid,p_hash text)
returns jsonb language plpgsql security invoker set search_path='' as $$
declare v_member uuid; b public.device_bindings%rowtype; r public.device_change_requests%rowtype; v_active boolean;
begin
 v_member:=public.require_activity_actor(p_user,p_session);
 if p_hash is null or p_hash !~ '^[a-f0-9]{64}$' then raise exception 'Invalid browser binding' using errcode='22023';end if;
 if exists(select 1 from public.device_bindings where binding_hash=p_hash and member_id<>v_member and status in ('active','pending')) then return jsonb_build_object('status','unavailable');end if;
 select exists(select 1 from public.device_bindings where member_id=v_member and status='active') into v_active;
 select * into b from public.device_bindings where member_id=v_member and binding_hash=p_hash and status in ('active','pending') order by created_at desc limit 1;
 if found then
  select * into r from public.device_change_requests where member_id=v_member and requested_binding_id=b.id order by requested_at desc limit 1;
  return jsonb_build_object('status',b.status,'request_id',r.id,'requested_at',r.requested_at,'approved_at',b.approved_at,'replacement',b.status='pending' and v_active,'passkey_enrolled',exists(select 1 from public.passkey_credentials where member_id=v_member and binding_id=b.id and revoked_at is null));
 end if;
 if exists(select 1 from public.device_change_requests where member_id=v_member and status='pending') then return jsonb_build_object('status','pending_elsewhere','replacement',v_active);end if;
 return jsonb_build_object('status','unregistered','replacement',v_active);
end $$;
create function public.submit_my_device_request(p_user uuid,p_session uuid,p_hash text,p_reason text)
returns jsonb language plpgsql security invoker set search_path='' as $$
declare v_member uuid; v_status jsonb; v_request uuid;
begin
 v_member:=public.require_activity_actor(p_user,p_session);
 if p_hash is null or p_hash !~ '^[a-f0-9]{64}$' or p_reason is null or length(trim(p_reason)) not between 1 and 500 then raise exception 'Invalid registration' using errcode='22023';end if;
 -- Serialize claims for the same browser token across accounts.
 perform pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(p_hash,0));
 v_status:=public.get_my_device_status(p_user,p_session,p_hash);
 if v_status->>'status' in ('active','pending') then return v_status;end if;
 if v_status->>'status'<>'unregistered' then raise exception 'Browser or pending request unavailable' using errcode='42501';end if;
 v_request:=public.request_device_binding(p_user,p_session,p_hash,p_reason);
 return public.get_my_device_status(p_user,p_session,p_hash);
end $$;
revoke all on function public.get_my_device_status(uuid,uuid,text),public.submit_my_device_request(uuid,uuid,text,text) from public,anon,authenticated;
grant execute on function public.get_my_device_status(uuid,uuid,text),public.submit_my_device_request(uuid,uuid,text,text) to service_role;