-- First-login password change transaction boundary. Only a trusted server
-- may call completion AFTER a real provider password update succeeds.
alter table public.members add column initial_password_changed_at timestamptz,
 add column onboarding_attempt_id uuid,
 add column onboarding_attempt_session uuid,
 add column onboarding_attempt_expires_at timestamptz;
alter table public.members add constraint onboarding_attempt_shape check (
 (onboarding_attempt_id is null and onboarding_attempt_session is null and onboarding_attempt_expires_at is null)
 or (onboarding_attempt_id is not null and onboarding_attempt_session is not null and onboarding_attempt_expires_at is not null and password_change_required)
);
create function public.begin_initial_password_change(p_user uuid,p_session uuid,p_attempt uuid)
returns uuid language plpgsql security invoker set search_path='' as $$
declare m public.members%rowtype;
begin
 if p_attempt is null or not public.provider_session_active(p_session,p_user) then raise exception 'Onboarding unavailable' using errcode='42501'; end if;
 select * into m from public.members where auth_user_id=p_user and role='member' and status='active' and password_change_required and onboarding_expires_at>clock_timestamp() for update;
 if not found or m.onboarding_attempt_id is not null then raise exception 'Onboarding unavailable or requires reconciliation' using errcode='42501'; end if;
 update public.members set onboarding_attempt_id=p_attempt,onboarding_attempt_session=p_session,onboarding_attempt_expires_at=least(m.onboarding_expires_at,clock_timestamp()+interval '5 minutes') where id=m.id;
 insert into public.audit_events(actor_id,action,target_type,target_id,correlation_id) values(m.id,'account.password_change_started','member',m.id::text,p_attempt);
 return m.id;
end $$;
create function public.complete_initial_password_change(p_user uuid,p_session uuid,p_attempt uuid)
returns uuid language plpgsql security invoker set search_path='' as $$
declare m public.members%rowtype; v_now timestamptz;
begin
 -- This is not proof of password change; trusted backend must verify provider success first.
 if p_attempt is null then raise exception 'Onboarding unavailable' using errcode='42501'; end if;
 select * into m from public.members where auth_user_id=p_user and role='member' and status='active' and password_change_required
 and onboarding_attempt_id=p_attempt and onboarding_attempt_session=p_session for update;
 if not found then raise exception 'Onboarding unavailable' using errcode='42501'; end if;
 v_now:=clock_timestamp();
 if m.onboarding_expires_at<=v_now or m.onboarding_attempt_expires_at<=v_now then raise exception 'Onboarding expired; reconciliation required' using errcode='42501'; end if;
 update public.members set password_change_required=false,onboarding_expires_at=null,initial_password_changed_at=v_now,
 onboarding_attempt_id=null,onboarding_attempt_session=null,onboarding_attempt_expires_at=null where id=m.id;
 update public.app_sessions set revoked_at=v_now where member_id=m.id and revoked_at is null;
 insert into public.audit_events(actor_id,action,target_type,target_id,correlation_id) values(m.id,'account.password_change_completed','member',m.id::text,p_attempt);
 return m.id;
end $$;
create or replace function public.register_app_session(p_user uuid,p_session uuid,p_remember boolean default false,p_label text default null)
returns uuid language plpgsql security invoker set search_path='' as $$
declare v_member uuid; v_role text; v_created timestamptz; v_expiry timestamptz; v_aal text; v_changed timestamptz;
begin
 select id,role,initial_password_changed_at into v_member,v_role,v_changed from public.members where auth_user_id=p_user and status='active' and not password_change_required for update;
 if not found then raise exception 'Session authorization required' using errcode='42501'; end if;
 select created_at,aal::text into v_created,v_aal from auth.sessions where id=p_session and user_id=p_user and (not_after is null or not_after>now());
 if not found or v_created is null or (v_changed is not null and v_created<=v_changed) or (v_role='super_admin' and v_aal is distinct from 'aal2') then raise exception 'Session authorization required' using errcode='42501'; end if;
 v_expiry:=v_created+case when p_remember is true and v_role<>'super_admin' then interval '7 days' else interval '12 hours' end;
 if v_expiry<=now() then raise exception 'Session expired' using errcode='42501'; end if;
 insert into public.app_sessions(session_id,member_id,issued_at,last_seen_at,expires_at,remembered,device_label)
 values(p_session,v_member,v_created,now(),v_expiry,p_remember is true and v_role<>'super_admin',left(p_label,120))
 on conflict(session_id) do nothing;
 if not exists(select 1 from public.app_sessions where session_id=p_session and member_id=v_member and revoked_at is null and expires_at>now() and last_seen_at>now()-interval '30 minutes' and last_seen_at<=now()) then raise exception 'Session expired or revoked' using errcode='42501'; end if;
 return v_member;
end $$;
create function public.revoke_my_app_session(p_user uuid,p_session uuid)
returns boolean language plpgsql security invoker set search_path='' as $$
declare v_member uuid; v_created timestamptz; v_now timestamptz;
begin
 select id into v_member from public.members where auth_user_id=p_user for update;
 if not found then raise exception 'Session unavailable' using errcode='42501'; end if;
 select created_at into v_created from auth.sessions where id=p_session and user_id=p_user and (not_after is null or not_after>now());
 if not found or v_created is null then raise exception 'Session unavailable' using errcode='42501'; end if;
 v_now:=clock_timestamp();
 -- A tombstone also prevents re-registering a provider session that never bootstrapped.
 insert into public.app_sessions(session_id,member_id,issued_at,last_seen_at,expires_at,revoked_at,remembered)
 values(p_session,v_member,v_created,v_now,v_created+interval '12 hours',v_now,false)
 on conflict(session_id) do update set revoked_at=excluded.revoked_at where public.app_sessions.member_id=v_member and public.app_sessions.revoked_at is null;
 if not found then return false; end if;
 insert into public.audit_events(actor_id,action,target_type,target_id) values(v_member,'session.self_logout','session',p_session::text);
 return true;
end $$;
revoke all on function public.begin_initial_password_change(uuid,uuid,uuid),public.complete_initial_password_change(uuid,uuid,uuid),public.register_app_session(uuid,uuid,boolean,text),public.revoke_my_app_session(uuid,uuid) from public,anon,authenticated;
grant execute on function public.begin_initial_password_change(uuid,uuid,uuid),public.complete_initial_password_change(uuid,uuid,uuid),public.register_app_session(uuid,uuid,boolean,text),public.revoke_my_app_session(uuid,uuid) to service_role;