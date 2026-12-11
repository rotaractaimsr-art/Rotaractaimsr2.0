-- Register only a verified provider session, after onboarding. Caller derives user/session from validated bearer token.
grant select (created_at,aal) on auth.sessions to service_role;
create function public.register_app_session(p_user uuid,p_session uuid,p_remember boolean default false,p_label text default null)
returns uuid language plpgsql security invoker set search_path='' as $$
declare v_member uuid; v_role text; v_created timestamptz; v_expiry timestamptz; v_aal text;
begin
 select id,role into v_member,v_role from public.members where auth_user_id=p_user and status='active' and not password_change_required for update;
 if not found then raise exception 'Session authorization required' using errcode='42501'; end if;
 select created_at,aal::text into v_created,v_aal from auth.sessions where id=p_session and user_id=p_user and (not_after is null or not_after>now());
 if not found or v_created is null or (v_role='super_admin' and v_aal is distinct from 'aal2') then raise exception 'Session authorization required' using errcode='42501'; end if;
 v_expiry:=v_created+case when p_remember is true and v_role<>'super_admin' then interval '7 days' else interval '12 hours' end;
 if v_expiry<=now() then raise exception 'Session expired' using errcode='42501'; end if;
 insert into public.app_sessions(session_id,member_id,issued_at,last_seen_at,expires_at,remembered,device_label)
 values(p_session,v_member,v_created,now(),v_expiry,p_remember is true and v_role<>'super_admin',left(p_label,120))
 on conflict(session_id) do nothing;
 if not exists(select 1 from public.app_sessions where session_id=p_session and member_id=v_member and revoked_at is null and expires_at>now() and last_seen_at>now()-interval '30 minutes' and last_seen_at<=now()) then
 raise exception 'Session expired or revoked' using errcode='42501'; end if;
 return v_member;
end $$;
create function public.touch_app_session(p_user uuid,p_session uuid)
returns boolean language plpgsql security invoker set search_path='' as $$
declare v_member uuid;
begin
 select id into v_member from public.members where auth_user_id=p_user and status='active' and not password_change_required for update;
 if not found then return false; end if;
 update public.app_sessions s set last_seen_at=now()
 where s.session_id=p_session and s.member_id=v_member and s.revoked_at is null and s.expires_at>now() and s.last_seen_at>now()-interval '30 minutes' and s.last_seen_at<=now()
 and exists(select 1 from auth.sessions a join public.members m on m.id=v_member where a.id=p_session and a.user_id=p_user and (a.not_after is null or a.not_after>now()) and (m.role<>'super_admin' or a.aal::text='aal2'));
 return found;
end $$;
create function public.revoke_member_session(p_actor uuid,p_actor_session uuid,p_target_session uuid)
returns boolean language plpgsql security invoker set search_path='' as $$
declare v_target uuid;
begin
 perform public.require_provisioning_owner(p_actor,p_actor_session);
 update public.app_sessions set revoked_at=now() where session_id=p_target_session and revoked_at is null returning member_id into v_target;
 if not found then return false; end if;
 insert into public.audit_events(actor_id,action,target_type,target_id,reason) values(p_actor,'session.remote_logout','session',p_target_session::text,'Super Admin remote logout');
 return true;
end $$;
revoke all on function public.register_app_session(uuid,uuid,boolean,text), public.touch_app_session(uuid,uuid), public.revoke_member_session(uuid,uuid,uuid) from public,anon,authenticated;
grant execute on function public.register_app_session(uuid,uuid,boolean,text), public.touch_app_session(uuid,uuid), public.revoke_member_session(uuid,uuid,uuid) to service_role;
