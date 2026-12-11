-- Browser binding is a server-generated secret hash, not a physical-device fingerprint.
-- Passkeys must be cryptographically verified by a trusted server before storing credentials.
create table public.passkey_challenges (
 id uuid primary key default gen_random_uuid(),
 member_id uuid not null references public.members(id),
 binding_id uuid not null,
 session_id uuid not null references public.app_sessions(session_id),
 challenge_hash text not null unique check(challenge_hash ~ '^[a-f0-9]{64}$'),
 purpose text not null check(purpose in ('register','attendance_checkin','attendance_checkout')),
 rp_id text not null check(length(rp_id) between 1 and 253),
 expected_origin text not null check(expected_origin like 'https://%'),
 created_at timestamptz not null default now(),
 expires_at timestamptz not null default now()+interval '3 minutes',
 consumed_at timestamptz,
 foreign key(binding_id,member_id) references public.device_bindings(id,member_id),
 check(expires_at>created_at and expires_at<=created_at+interval '5 minutes'),
 check(consumed_at is null or consumed_at>=created_at)
);
alter table public.passkey_challenges enable row level security;
revoke all on public.passkey_challenges from public,anon,authenticated;
grant select,insert,update on public.passkey_challenges to service_role;
create index passkey_challenge_expiry on public.passkey_challenges(expires_at);
create function public.request_device_binding(p_user uuid,p_session uuid,p_hash text,p_reason text)
returns uuid language plpgsql security invoker set search_path='' as $$
declare v_member uuid; v_binding uuid; v_request uuid;
begin
 if not public.touch_app_session(p_user,p_session) then raise exception 'Session authorization required' using errcode='42501'; end if;
 select id into v_member from public.members where auth_user_id=p_user and status='active' and not password_change_required for update;
 if not found then raise exception 'Member unavailable' using errcode='42501'; end if;
 if p_hash is null or p_hash !~ '^[a-f0-9]{64}$' or p_reason is null or length(trim(p_reason)) not between 1 and 500 then raise exception 'Invalid binding request' using errcode='22023'; end if;
 if exists(select 1 from public.device_bindings where binding_hash=p_hash and status='active') then raise exception 'Binding unavailable' using errcode='22023'; end if;
 insert into public.device_bindings(member_id,binding_hash,status) values(v_member,p_hash,'pending') returning id into v_binding;
 insert into public.device_change_requests(member_id,requested_binding_id,status,reason) values(v_member,v_binding,'pending',trim(p_reason)) returning id into v_request;
 insert into public.audit_events(actor_id,action,target_type,target_id) values(v_member,'device.request','device_change_request',v_request::text);
 return v_request;
end $$;
create function public.review_device_binding(p_actor uuid,p_session uuid,p_request uuid,p_approve boolean,p_reason text)
returns jsonb language plpgsql security invoker set search_path='' as $$
declare v_member uuid; v_binding uuid; v_hash text;
begin
 perform public.require_provisioning_owner(p_actor,p_session);
 if p_approve is null or p_reason is null or length(trim(p_reason)) not between 1 and 500 then raise exception 'Invalid review' using errcode='22023'; end if;
 select r.member_id,r.requested_binding_id into v_member,v_binding from public.device_change_requests r where r.id=p_request and r.status='pending';
 if not found then raise exception 'Request unavailable' using errcode='22023'; end if;
 perform 1 from public.members where id=v_member and status='active' and not password_change_required for update;
 if not found then raise exception 'Member unavailable' using errcode='22023'; end if;
 perform 1 from public.device_change_requests where id=p_request and status='pending' for update;
 if not found then raise exception 'Request unavailable' using errcode='22023'; end if;
 select binding_hash into v_hash from public.device_bindings where id=v_binding and member_id=v_member and status='pending' for update;
 if not found then raise exception 'Binding unavailable' using errcode='22023'; end if;
 if p_approve then
   if not exists(select 1 from public.passkey_credentials where binding_id=v_binding and member_id=v_member and revoked_at is null) then raise exception 'Passkey enrollment required' using errcode='22023'; end if;
   if exists(select 1 from public.device_bindings where binding_hash=v_hash and status='active' and member_id<>v_member) then raise exception 'Binding unavailable' using errcode='22023'; end if;
   update public.passkey_credentials set revoked_at=now() where member_id=v_member and binding_id<>v_binding and revoked_at is null;
   update public.device_bindings set status='revoked',revoked_at=now() where member_id=v_member and status='active';
   update public.device_bindings set status='active',approved_by=p_actor,approved_at=now() where id=v_binding;
   update public.app_sessions set revoked_at=now() where member_id=v_member and revoked_at is null;
 else
   update public.device_bindings set status='rejected' where id=v_binding;
   update public.passkey_credentials set revoked_at=now() where binding_id=v_binding and revoked_at is null;
 end if;
 update public.device_change_requests set status=case when p_approve then 'approved' else 'rejected' end,reviewed_by=p_actor,reviewed_at=now() where id=p_request;
 insert into public.audit_events(actor_id,action,target_type,target_id,reason) values(p_actor,case when p_approve then 'device.approve' else 'device.reject' end,'device_change_request',p_request::text,trim(p_reason));
 return jsonb_build_object('request_id',p_request,'approved',p_approve);
end $$;
revoke all on function public.request_device_binding(uuid,uuid,text,text),public.review_device_binding(uuid,uuid,uuid,boolean,text) from public,anon,authenticated;
grant execute on function public.request_device_binding(uuid,uuid,text,text),public.review_device_binding(uuid,uuid,uuid,boolean,text) to service_role;
