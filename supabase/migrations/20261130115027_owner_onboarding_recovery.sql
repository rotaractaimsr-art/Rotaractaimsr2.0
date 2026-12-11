-- Owner-supervised recovery only after verified provider password reset/revocation.
alter table public.members add column onboarding_recovered_at timestamptz;
create function public.reopen_member_onboarding(p_actor uuid,p_session uuid,p_target uuid,p_reason text)
returns boolean language plpgsql security invoker set search_path='' as $$
declare v_now timestamptz;
begin
 perform public.require_provisioning_owner(p_actor,p_session);
 if p_target is null or p_target=p_actor or p_reason is null or length(trim(p_reason)) not between 1 and 500 then raise exception 'Invalid recovery' using errcode='22023'; end if;
 -- Trusted backend MUST reset provider password and revoke provider sessions before calling.
 v_now:=clock_timestamp();
 update public.members set onboarding_attempt_id=null,onboarding_attempt_session=null,onboarding_attempt_expires_at=null,
 onboarding_expires_at=v_now+interval '24 hours',onboarding_recovered_at=v_now
 where id=p_target and role='member' and status='active' and auth_user_id is not null and password_change_required
 and (onboarding_expires_at<=v_now or onboarding_attempt_expires_at<=v_now);
 if not found then raise exception 'Recovery unavailable' using errcode='22023'; end if;
 update public.app_sessions set revoked_at=v_now where member_id=p_target and revoked_at is null;
 insert into public.audit_events(actor_id,action,target_type,target_id,reason) values(p_actor,'account.onboarding_reopened','member',p_target::text,trim(p_reason));
 return true;
end $$;
create or replace function public.begin_initial_password_change(p_user uuid,p_session uuid,p_attempt uuid)
returns uuid language plpgsql security invoker set search_path='' as $$
declare m public.members%rowtype; v_created timestamptz;
begin
 if p_attempt is null or not public.provider_session_active(p_session,p_user) then raise exception 'Onboarding unavailable' using errcode='42501'; end if;
 select * into m from public.members where auth_user_id=p_user and role='member' and status='active' and password_change_required and onboarding_expires_at>clock_timestamp() for update;
 if not found or m.onboarding_attempt_id is not null then raise exception 'Onboarding unavailable or requires reconciliation' using errcode='42501'; end if;
 select created_at into v_created from auth.sessions where id=p_session and user_id=p_user and (not_after is null or not_after>now());
 if not found or v_created is null or (m.onboarding_recovered_at is not null and v_created<=m.onboarding_recovered_at) or exists(select 1 from public.app_sessions where session_id=p_session and revoked_at is not null) then raise exception 'Fresh session required' using errcode='42501'; end if;
 update public.members set onboarding_attempt_id=p_attempt,onboarding_attempt_session=p_session,onboarding_attempt_expires_at=least(m.onboarding_expires_at,clock_timestamp()+interval '5 minutes') where id=m.id;
 insert into public.audit_events(actor_id,action,target_type,target_id,correlation_id) values(m.id,'account.password_change_started','member',m.id::text,p_attempt);
 return m.id;
end $$;
revoke all on function public.reopen_member_onboarding(uuid,uuid,uuid,text),public.begin_initial_password_change(uuid,uuid,uuid) from public,anon,authenticated;
grant execute on function public.reopen_member_onboarding(uuid,uuid,uuid,text),public.begin_initial_password_change(uuid,uuid,uuid) to service_role;