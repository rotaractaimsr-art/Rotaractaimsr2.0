CREATE OR REPLACE FUNCTION public.complete_verified_passkey_registration(p_user uuid, p_session uuid, p_binding_hash text, p_challenge uuid, p_challenge_hash text, p_rp text, p_origin text, p_credential text, p_public_key bytea, p_counter bigint, p_backup_eligible boolean, p_backup_state boolean)
 RETURNS text
 LANGUAGE plpgsql
 SET search_path TO ''
AS $function$
declare v_member uuid; b public.device_bindings%rowtype;
begin
 -- No public route may call this unless WebAuthn verification has succeeded with required UV.
 v_member:=public.require_activity_actor(p_user,p_session);
 if p_binding_hash is null or p_binding_hash !~ '^[a-f0-9]{64}$' or p_credential is null or length(p_credential) not between 1 and 1024 or p_credential !~ '^[A-Za-z0-9_-]+$' or p_public_key is null or octet_length(p_public_key) not between 1 and 2048 or p_counter is null or p_counter not between 0 and 4294967295 or p_backup_eligible is null or p_backup_state is null or (p_backup_state and not p_backup_eligible) then raise exception 'Invalid credential' using errcode='22023'; end if;
 select * into b from public.device_bindings where member_id=v_member and binding_hash=p_binding_hash and status='pending' for update;
 if not found then raise exception 'Device binding unavailable' using errcode='42501'; end if;
 if exists(select 1 from public.passkey_credentials where binding_id=b.id and revoked_at is null) then raise exception 'Passkey already enrolled' using errcode='22023'; end if;
 update public.passkey_challenges set consumed_at=clock_timestamp() where id=p_challenge and challenge_hash=p_challenge_hash and member_id=v_member and binding_id=b.id and session_id=p_session and purpose='register' and rp_id=p_rp and expected_origin=p_origin and consumed_at is null and expires_at>clock_timestamp();
 if not found then raise exception 'Challenge unavailable' using errcode='42501'; end if;
 insert into public.passkey_credentials(credential_id,binding_id,member_id,public_key,sign_count,backup_eligible,backup_state,rp_id)
 values(p_credential,b.id,v_member,p_public_key,p_counter,p_backup_eligible,p_backup_state,p_rp);
 insert into public.audit_events(actor_id,action,target_type,target_id) values(v_member,'device.passkey_enrolled','device_binding',b.id::text);
 return p_credential;
end $function$
;
