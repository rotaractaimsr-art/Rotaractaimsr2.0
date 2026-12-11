-- Service-only, read-only check against the provider's live session registry.
grant usage on schema auth to service_role;
grant select (id,user_id,not_after) on auth.sessions to service_role;
create function public.provider_session_active(p_session uuid,p_user uuid)
returns boolean language sql stable security invoker set search_path = ''
as $$ select exists(select 1 from auth.sessions s where s.id=p_session and s.user_id=p_user and (s.not_after is null or s.not_after>now())) $$;
revoke all on function public.provider_session_active(uuid,uuid) from public, anon, authenticated;
grant execute on function public.provider_session_active(uuid,uuid) to service_role;