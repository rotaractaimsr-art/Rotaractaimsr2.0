-- Fixed-window, shared database-backed rate limiting for trusted server requests.
-- Key is a server-generated HMAC of a normalized identity or trusted IP, never raw PII.
create table public.auth_rate_windows (
 bucket text not null check(bucket in ('login_account','login_network','login_global','reset_account','reset_network','reset_global','password_change','session_bootstrap','qr_scan')),
 key_hash text not null check(key_hash ~ '^[a-f0-9]{64}$'),
 window_start timestamptz not null,
 attempts integer not null check(attempts between 1 and 1000),
 primary key(bucket,key_hash,window_start)
);
alter table public.auth_rate_windows enable row level security;
revoke all on table public.auth_rate_windows from public,anon,authenticated,service_role;
grant select,insert,update,delete on table public.auth_rate_windows to service_role;
create index auth_rate_windows_expiry on public.auth_rate_windows(window_start);
create function public.auth_rate_policy(p_bucket text)
returns jsonb language sql immutable security invoker set search_path='' as $$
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
 else null end
$$;
create function public.consume_auth_rate_limit(p_bucket text,p_key_hash text)
returns jsonb language plpgsql security invoker set search_path='' as $$
declare v_policy jsonb; v_seconds integer; v_limit integer; v_now timestamptz; v_start timestamptz; v_count integer;
begin
 v_policy:=public.auth_rate_policy(p_bucket);
 if v_policy is null or p_key_hash is null or p_key_hash !~ '^[a-f0-9]{64}$' then raise exception 'Invalid rate limit' using errcode='22023'; end if;
 v_seconds:=(v_policy->>'seconds')::integer; v_limit:=(v_policy->>'limit')::integer; v_now:=clock_timestamp();
 v_start:=to_timestamp(floor(extract(epoch from v_now)/v_seconds)*v_seconds);
 insert into public.auth_rate_windows as w(bucket,key_hash,window_start,attempts) values(p_bucket,p_key_hash,v_start,1)
 on conflict(bucket,key_hash,window_start) do update set attempts=w.attempts+1 where w.attempts<v_limit returning attempts into v_count;
 return jsonb_build_object('allowed',v_count is not null,'remaining',case when v_count is null then 0 else v_limit-v_count end,'retry_after_seconds',greatest(1,ceil(extract(epoch from v_start+make_interval(secs=>v_seconds)-v_now))::integer));
end $$;
create function public.prune_auth_rate_windows()
returns integer language plpgsql security invoker set search_path='' as $$
declare v_deleted integer;
begin
 delete from public.auth_rate_windows where window_start<clock_timestamp()-interval '48 hours';
 get diagnostics v_deleted=row_count;
 return v_deleted;
end $$;
revoke all on function public.auth_rate_policy(text),public.consume_auth_rate_limit(text,text),public.prune_auth_rate_windows() from public,anon,authenticated;
grant execute on function public.auth_rate_policy(text),public.consume_auth_rate_limit(text,text),public.prune_auth_rate_windows() to service_role;