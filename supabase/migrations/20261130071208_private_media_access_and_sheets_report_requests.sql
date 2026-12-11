-- Private media metadata and authorised report export jobs.
-- Actual Google calls remain server-only. Provider file IDs are never client-supplied.
alter table public.integration_jobs add column activity_id uuid references public.activities(id);
alter table public.integration_jobs add constraint sheets_job_activity_required check (kind<>'sheets_export' or activity_id is not null) not valid;

create function public.register_private_activity_media(p_user uuid,p_session uuid,p_activity uuid,p_drive_file_id text,p_kind text,p_mime text,p_bytes bigint)
returns uuid language plpgsql security invoker set search_path='' as $$
declare v_actor uuid; v_id uuid;
begin
 v_actor:=public.require_activity_actor(p_user,p_session,'media.upload');
 if p_drive_file_id is null or p_drive_file_id !~ '^[A-Za-z0-9_-]{1,200}$' or p_kind is null or p_kind not in ('photo','video') or p_mime is null or p_bytes is null or p_bytes<1 or
 not ((p_kind='photo' and p_mime in ('image/jpeg','image/png','image/webp') and p_bytes<=10485760) or (p_kind='video' and p_mime in ('video/mp4','video/webm') and p_bytes<=104857600)) then raise exception 'Invalid media' using errcode='22023'; end if;
 perform 1 from public.activities where id=p_activity and archived_at is null and status in ('published','completed') for share;
 if not found then raise exception 'Activity unavailable' using errcode='22023'; end if;
 -- The trusted upload handler must verify the real private file and metadata before calling.
 insert into public.media_assets(activity_id,uploaded_by,drive_file_id,kind,mime_type,byte_size,visibility)
 values(p_activity,v_actor,p_drive_file_id,p_kind,p_mime,p_bytes,'admin_only') returning id into v_id;
 insert into public.audit_events(actor_id,action,target_type,target_id) values(v_actor,'media.register','media_asset',v_id::text);
 return v_id;
end $$;
create function public.set_activity_media_visibility(p_user uuid,p_session uuid,p_asset uuid,p_visibility text,p_reason text)
returns boolean language plpgsql security invoker set search_path='' as $$
declare v_actor uuid; m public.media_assets%rowtype;
begin
 v_actor:=public.require_activity_actor(p_user,p_session);
 if not exists(select 1 from public.members where id=v_actor and role='super_admin') then raise exception 'Owner required' using errcode='42501'; end if;
 if p_visibility is null or p_visibility not in ('published','admin_only','owner_only') or p_reason is null or length(trim(p_reason)) not between 1 and 500 then raise exception 'Invalid visibility' using errcode='22023'; end if;
 select * into m from public.media_assets where id=p_asset and activity_id is not null and archived_at is null and kind in ('photo','video') for update;
 if not found or (p_visibility='published' and m.kind<>'photo') then raise exception 'Media unavailable' using errcode='22023'; end if;
 if m.visibility=p_visibility then return false; end if;
 update public.media_assets set visibility=p_visibility where id=p_asset;
 insert into public.audit_events(actor_id,action,target_type,target_id,reason) values(v_actor,'media.visibility','media_asset',p_asset::text,jsonb_build_object('before',m.visibility,'after',p_visibility,'reason',trim(p_reason))::text);
 return true;
end $$;
create function public.get_authorised_activity_media(p_user uuid,p_session uuid,p_asset uuid)
returns jsonb language plpgsql security invoker set search_path='' as $$
declare v_actor uuid; v_role text; m public.media_assets%rowtype;
begin
 v_actor:=public.require_activity_actor(p_user,p_session);
 select role into v_role from public.members where id=v_actor;
 select ma.* into m from public.media_assets ma join public.activities a on a.id=ma.activity_id where ma.id=p_asset and ma.archived_at is null and ma.kind in ('photo','video') and a.archived_at is null and a.status in ('published','completed');
 if not found then raise exception 'Media unavailable' using errcode='42501'; end if;
 if not (v_role='super_admin' or (v_role='admin' and m.visibility<>'owner_only' and exists(select 1 from public.admin_permissions where member_id=v_actor and permission_key='media.upload')) or (m.kind='photo' and m.visibility='published')) then raise exception 'Media unavailable' using errcode='42501'; end if;
 -- This value is for the server proxy only; never return provider file IDs to members.
 return jsonb_build_object('drive_file_id',m.drive_file_id,'mime_type',m.mime_type,'byte_size',m.byte_size);
end $$;
create function public.archive_activity_media(p_user uuid,p_session uuid,p_asset uuid,p_reason text)
returns boolean language plpgsql security invoker set search_path='' as $$
declare v_actor uuid;
begin
 v_actor:=public.require_activity_actor(p_user,p_session);
 if not exists(select 1 from public.members where id=v_actor and role='super_admin') then raise exception 'Owner required' using errcode='42501'; end if;
 if p_reason is null or length(trim(p_reason)) not between 1 and 500 then raise exception 'Invalid reason' using errcode='22023'; end if;
 update public.media_assets set archived_at=now() where id=p_asset and activity_id is not null and kind in ('photo','video') and archived_at is null;
 if not found then return false; end if;
 insert into public.audit_events(actor_id,action,target_type,target_id,reason) values(v_actor,'media.archive','media_asset',p_asset::text,trim(p_reason));
 return true;
end $$;
create function public.request_sheets_report(p_user uuid,p_session uuid,p_activity uuid,p_request uuid)
returns uuid language plpgsql security invoker set search_path='' as $$
declare v_actor uuid; v_key text; v_id uuid;
begin
 v_actor:=public.require_activity_actor(p_user,p_session,'reports.export');
 if p_request is null then raise exception 'Request required' using errcode='22023'; end if;
 perform 1 from public.activities where id=p_activity and archived_at is null and status in ('published','completed') and attendance_finalised_at is not null for share;
 if not found then raise exception 'Finalised event unavailable' using errcode='22023'; end if;
 v_key:='sheets_export:'||v_actor::text||':'||p_activity::text||':'||p_request::text;
 insert into public.integration_jobs(kind,idempotency_key,requested_by,activity_id) values('sheets_export',v_key,v_actor,p_activity) on conflict(idempotency_key) do nothing returning id into v_id;
 if v_id is null then select id into v_id from public.integration_jobs where idempotency_key=v_key and requested_by=v_actor and activity_id=p_activity and kind='sheets_export';
 else insert into public.audit_events(actor_id,action,target_type,target_id) values(v_actor,'reports.sheets_request','integration_job',v_id::text); end if;
 return v_id;
end $$;
revoke all on function public.register_private_activity_media(uuid,uuid,uuid,text,text,text,bigint),public.set_activity_media_visibility(uuid,uuid,uuid,text,text),public.get_authorised_activity_media(uuid,uuid,uuid),public.archive_activity_media(uuid,uuid,uuid,text),public.request_sheets_report(uuid,uuid,uuid,uuid) from public,anon,authenticated;
grant execute on function public.register_private_activity_media(uuid,uuid,uuid,text,text,text,bigint),public.set_activity_media_visibility(uuid,uuid,uuid,text,text),public.get_authorised_activity_media(uuid,uuid,uuid),public.archive_activity_media(uuid,uuid,uuid,text),public.request_sheets_report(uuid,uuid,uuid,uuid) to service_role;