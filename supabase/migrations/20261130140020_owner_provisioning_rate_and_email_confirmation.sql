create or replace function public.auth_rate_policy(p_bucket text) returns jsonb
language sql immutable set search_path to '' as $$
select case p_bucket
 when 'login_account' then jsonb_build_object('seconds',900,'limit',8)
 when 'login_network' then jsonb_build_object('seconds',900,'limit',40)
 when 'login_global' then jsonb_build_object('seconds',900,'limit',300)
 when 'reset_account' then jsonb_build_object('seconds',3600,'limit',3)
 when 'reset_network' then jsonb_build_object('seconds',3600,'limit',20)
 when 'reset_global' then jsonb_build_object('seconds',3600,'limit',100)
 when 'password_change' then jsonb_build_object('seconds',900,'limit',5)
 when 'session_bootstrap' then jsonb_build_object('seconds',60,'limit',10)
 when 'qr_scan' then jsonb_build_object('seconds',60,'limit',12)
 when 'owner_provision' then jsonb_build_object('seconds',60,'limit',10)
 when 'owner_provision_hour' then jsonb_build_object('seconds',3600,'limit',150)
 when 'owner_confirmation' then jsonb_build_object('seconds',60,'limit',5)
 else null end
$$;
create function public.owner_confirmation_target(p_user uuid,p_session uuid,p_member uuid)
returns text language plpgsql security invoker set search_path='' as $$
declare actor uuid; result text;
begin
 actor:=public.require_activity_actor(p_user,p_session);perform public.require_provisioning_owner(actor,p_session);
 select m.login_email into result from public.members m join auth.users u on u.id=m.auth_user_id
 where m.id=p_member and m.role='member' and m.status='active' and m.password_change_required and m.onboarding_expires_at>now() and u.email_confirmed_at is null and lower(u.email)=lower(m.login_email);
 if not found or result is null then raise exception 'Member not awaiting confirmation' using errcode='22023';end if;
 return result;
end $$;
revoke all on function public.owner_confirmation_target(uuid,uuid,uuid) from public,anon,authenticated;
grant execute on function public.owner_confirmation_target(uuid,uuid,uuid) to service_role;