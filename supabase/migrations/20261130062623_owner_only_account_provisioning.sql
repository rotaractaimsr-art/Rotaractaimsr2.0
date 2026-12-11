
alter table public.members add column login_email text,
 add column provision_request_id uuid unique;
alter table public.members add constraint member_login_email_normalized check(login_email is null or (login_email=lower(trim(login_email)) and length(login_email)<=254 and position('@' in login_email)>1));
create unique index member_login_email_unique on public.members(login_email) where login_email is not null;
grant select (aal) on auth.sessions to service_role;

-- Service-only functions: the server must validate the caller's exact JWT first.
-- Recheck current owner, app session and live provider MFA at transaction time.
create function public.require_provisioning_owner(p_actor uuid,p_session uuid)
returns void language plpgsql security invoker set search_path='' as $$
begin
 perform 1 from public.members m join public.app_sessions s on s.member_id=m.id
 join auth.sessions a on a.id=s.session_id and a.user_id=m.auth_user_id
 where m.id=p_actor and m.role='super_admin' and m.status='active' and not m.password_change_required
 and s.session_id=p_session and s.revoked_at is null and s.expires_at>now()
 and s.last_seen_at<=now() and s.last_seen_at>now()-interval '30 minutes'
 and a.aal::text='aal2' and (a.not_after is null or a.not_after>now())
 for update of m,s;
 if not found then raise exception 'Owner authorization required' using errcode='42501'; end if;
end $$;

create function public.reserve_member_account(p_actor uuid,p_session uuid,p_request uuid,p_username text,p_full_name text,p_email text)
returns uuid language plpgsql security invoker set search_path='' as $$
declare v_member uuid;
begin
 perform public.require_provisioning_owner(p_actor,p_session);
 if p_request is null or p_email is null then raise exception 'Missing account details' using errcode='22023'; end if;
 insert into public.members(username,full_name,login_email,provision_request_id,role,status,password_change_required)
 values(p_username,trim(p_full_name),lower(trim(p_email)),p_request,'member','pending',true)
 returning id into v_member;
 insert into public.audit_events(actor_id,action,target_type,target_id,correlation_id)
 values(p_actor,'account.reserve','member',v_member::text,p_request);
 return v_member;
end $$;

create function public.link_member_account(p_actor uuid,p_session uuid,p_request uuid,p_auth_user uuid)
returns uuid language plpgsql security invoker set search_path='' as $$
declare v_member uuid;
begin
 perform public.require_provisioning_owner(p_actor,p_session);
 if p_auth_user is null then raise exception 'Missing provider identity' using errcode='22023'; end if;
 update public.members set auth_user_id=p_auth_user,status='active',password_change_required=true,
 onboarding_expires_at=now()+interval '24 hours'
 where provision_request_id=p_request and role='member' and status='pending' and auth_user_id is null
 returning id into v_member;
 if not found then raise exception 'Reservation unavailable' using errcode='22023'; end if;
 insert into public.audit_events(actor_id,action,target_type,target_id,correlation_id)
 values(p_actor,'account.link','member',v_member::text,p_request);
 return v_member;
end $$;

revoke all on function public.require_provisioning_owner(uuid,uuid), public.reserve_member_account(uuid,uuid,uuid,text,text,text),public.link_member_account(uuid,uuid,uuid,uuid) from public,anon,authenticated;
grant execute on function public.require_provisioning_owner(uuid,uuid),public.reserve_member_account(uuid,uuid,uuid,text,text,text),public.link_member_account(uuid,uuid,uuid,uuid) to service_role;
