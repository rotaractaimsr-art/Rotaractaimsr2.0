-- Challenge state is tied to authenticated session, device and QR window.
-- Only a trusted backend may supply challenge hashes and verified WebAuthn results.
alter table public.passkey_challenges add column qr_session_id uuid references public.attendance_sessions(id), add column qr_version bigint, add column qr_slot bigint;
alter table public.passkey_challenges add constraint passkey_challenge_scope check (
 (purpose='register' and qr_session_id is null and qr_version is null and qr_slot is null)
 or (purpose in ('attendance_checkin','attendance_checkout') and qr_session_id is not null and qr_version is not null and qr_version>0 and qr_slot is not null and qr_slot>=0)
);
create index passkey_challenges_session_binding on public.passkey_challenges(session_id,binding_id,created_at desc);

create function public.issue_passkey_challenge(p_user uuid,p_session uuid,p_binding_hash text,p_challenge_hash text,p_purpose text,p_rp text,p_origin text,p_qr_session uuid default null,p_version bigint default null,p_slot bigint default null)
returns uuid language plpgsql security invoker set search_path='' as $$
declare v_member uuid; b public.device_bindings%rowtype; s public.attendance_sessions%rowtype; v_activity uuid; v_id uuid; w jsonb; v_expiry timestamptz;
begin
 v_member:=public.require_activity_actor(p_user,p_session);
 if p_binding_hash is null or p_binding_hash !~ '^[a-f0-9]{64}$' or p_challenge_hash is null or p_challenge_hash !~ '^[a-f0-9]{64}$' or p_purpose is null or p_purpose not in ('register','attendance_checkin','attendance_checkout') or p_rp is null or length(p_rp) not between 1 and 253 or p_origin is null or length(p_origin)>300 or p_origin not like 'https://%' then raise exception 'Invalid challenge parameters' using errcode='22023'; end if;
 select * into b from public.device_bindings where member_id=v_member and binding_hash=p_binding_hash and status=case when p_purpose='register' then 'pending' else 'active' end for update;
 if not found then raise exception 'Device binding unavailable' using errcode='42501'; end if;
 v_expiry:=now()+interval '3 minutes';
 if p_purpose='register' then
   if p_qr_session is not null or p_version is not null or p_slot is not null then raise exception 'Invalid registration scope' using errcode='22023'; end if;
   if exists(select 1 from public.passkey_credentials where binding_id=b.id and revoked_at is null) then raise exception 'Passkey already enrolled' using errcode='22023'; end if;
 else
   select activity_id into v_activity from public.attendance_sessions where id=p_qr_session;
   if not found then raise exception 'QR unavailable' using errcode='22023'; end if;
   perform public.lock_attendance_register(v_activity);
   select * into s from public.attendance_sessions where id=p_qr_session and activity_id=v_activity and status='open' and purpose=p_purpose for share;
   if not found then raise exception 'QR unavailable' using errcode='22023'; end if;
   w:=public.qr_window_at(s.opens_at,s.closes_at,s.rotation_seconds,clock_timestamp());
   if w is null or s.config_version is distinct from p_version or (w->>'slot')::bigint is distinct from p_slot then raise exception 'QR expired' using errcode='22023'; end if;
   if not exists(select 1 from public.activity_roster where activity_id=v_activity and member_id=v_member) or not exists(select 1 from public.passkey_credentials where binding_id=b.id and member_id=v_member and rp_id=p_rp and revoked_at is null) then raise exception 'Not eligible for QR attendance' using errcode='42501'; end if;
   v_expiry:=least(v_expiry,(w->>'expires_at')::timestamptz);
 end if;
 if v_expiry<=clock_timestamp() then raise exception 'Challenge window expired' using errcode='22023'; end if;
 -- One outstanding challenge per session/binding/purpose; retry invalidates older challenge.
 update public.passkey_challenges set consumed_at=now() where session_id=p_session and binding_id=b.id and purpose=p_purpose and consumed_at is null;
 insert into public.passkey_challenges(member_id,binding_id,session_id,challenge_hash,purpose,rp_id,expected_origin,expires_at,qr_session_id,qr_version,qr_slot)
 values(v_member,b.id,p_session,p_challenge_hash,p_purpose,p_rp,p_origin,v_expiry,p_qr_session,p_version,p_slot) returning id into v_id;
 return v_id;
end $$;

create function public.complete_verified_passkey_registration(p_user uuid,p_session uuid,p_binding_hash text,p_challenge uuid,p_challenge_hash text,p_rp text,p_origin text,p_credential text,p_public_key bytea,p_counter bigint,p_backup_eligible boolean,p_backup_state boolean)
returns text language plpgsql security invoker set search_path='' as $$
declare v_member uuid; b public.device_bindings%rowtype;
begin
 -- No public route may call this unless WebAuthn verification has succeeded with required UV.
 v_member:=public.require_activity_actor(p_user,p_session);
 if p_binding_hash is null or p_binding_hash !~ '^[a-f0-9]{64}$' or p_credential is null or p_credential !~ '^[A-Za-z0-9_-]{1,1024}$' or p_public_key is null or octet_length(p_public_key) not between 1 and 2048 or p_counter is null or p_counter not between 0 and 4294967295 or p_backup_eligible is null or p_backup_state is null or (p_backup_state and not p_backup_eligible) then raise exception 'Invalid credential' using errcode='22023'; end if;
 select * into b from public.device_bindings where member_id=v_member and binding_hash=p_binding_hash and status='pending' for update;
 if not found then raise exception 'Device binding unavailable' using errcode='42501'; end if;
 if exists(select 1 from public.passkey_credentials where binding_id=b.id and revoked_at is null) then raise exception 'Passkey already enrolled' using errcode='22023'; end if;
 update public.passkey_challenges set consumed_at=clock_timestamp() where id=p_challenge and challenge_hash=p_challenge_hash and member_id=v_member and binding_id=b.id and session_id=p_session and purpose='register' and rp_id=p_rp and expected_origin=p_origin and consumed_at is null and expires_at>clock_timestamp();
 if not found then raise exception 'Challenge unavailable' using errcode='42501'; end if;
 insert into public.passkey_credentials(credential_id,binding_id,member_id,public_key,sign_count,backup_eligible,backup_state,rp_id)
 values(p_credential,b.id,v_member,p_public_key,p_counter,p_backup_eligible,p_backup_state,p_rp);
 insert into public.audit_events(actor_id,action,target_type,target_id) values(v_member,'device.passkey_enrolled','device_binding',b.id::text);
 return p_credential;
end $$;
revoke all on function public.issue_passkey_challenge(uuid,uuid,text,text,text,text,text,uuid,bigint,bigint),public.complete_verified_passkey_registration(uuid,uuid,text,uuid,text,text,text,text,bytea,bigint,boolean,boolean) from public,anon,authenticated;
grant execute on function public.issue_passkey_challenge(uuid,uuid,text,text,text,text,text,uuid,bigint,bigint),public.complete_verified_passkey_registration(uuid,uuid,text,uuid,text,text,text,text,bytea,bigint,boolean,boolean) to service_role;