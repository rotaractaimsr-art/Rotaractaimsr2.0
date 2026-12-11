-- Service-only, session-scoped challenge read. Never expose this response directly to browsers.
create function public.get_verified_passkey_scope(p_user uuid,p_session uuid,p_binding_hash text,p_challenge uuid)
returns jsonb language plpgsql security invoker set search_path='' as $$
declare a uuid; b public.device_bindings%rowtype; c public.passkey_challenges%rowtype; k public.passkey_credentials%rowtype;
begin
 a:=public.require_activity_actor(p_user,p_session);
 if p_binding_hash is null or p_binding_hash !~ '^[a-f0-9]{64}$' then raise exception 'Invalid binding' using errcode='22023'; end if;
 select * into c from public.passkey_challenges where id=p_challenge and member_id=a and session_id=p_session and consumed_at is null and expires_at>clock_timestamp();
 if not found then raise exception 'Challenge unavailable' using errcode='42501'; end if;
 select * into b from public.device_bindings where id=c.binding_id and member_id=a and binding_hash=p_binding_hash and status=case when c.purpose='register' then 'pending' else 'active' end;
 if not found then raise exception 'Device unavailable' using errcode='42501'; end if;
 if c.purpose='register' then return jsonb_build_object('scope',to_jsonb(c),'credential',null); end if;
 select * into k from public.passkey_credentials where member_id=a and binding_id=b.id and rp_id=c.rp_id and revoked_at is null;
 if not found then raise exception 'Passkey unavailable' using errcode='42501'; end if;
 return jsonb_build_object('scope',to_jsonb(c),'credential',to_jsonb(k));
end $$;
create function public.get_owner_qr_settings(p_user uuid,p_session uuid)
returns jsonb language plpgsql security invoker set search_path='' as $$
declare a uuid; result jsonb;
begin
 a:=public.require_activity_actor(p_user,p_session);perform public.require_provisioning_owner(a,p_session);
 select jsonb_build_object('rotation',qr_rotation_seconds,'minutes',attendance_session_minutes,'radius',radius_meters,'version',version::text) into result from public.club_settings where singleton;
 return result;
end $$;
create function public.owner_update_qr_settings(p_user uuid,p_session uuid,p_rotation integer,p_minutes integer,p_radius integer,p_reason text)
returns text language plpgsql security invoker set search_path='' as $$
declare a uuid;
begin
 a:=public.require_activity_actor(p_user,p_session);
 return public.set_qr_settings(a,p_session,p_rotation,p_minutes,p_radius,p_reason)::text;
end $$;
revoke all on function public.get_verified_passkey_scope(uuid,uuid,text,uuid),public.get_owner_qr_settings(uuid,uuid),public.owner_update_qr_settings(uuid,uuid,integer,integer,integer,text) from public,anon,authenticated;
grant execute on function public.get_verified_passkey_scope(uuid,uuid,text,uuid),public.get_owner_qr_settings(uuid,uuid),public.owner_update_qr_settings(uuid,uuid,integer,integer,integer,text) to service_role;
