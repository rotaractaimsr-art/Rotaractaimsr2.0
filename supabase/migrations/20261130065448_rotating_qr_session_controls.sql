-- QR session management only: no attendance can be credited by these functions.
-- Actor and session IDs must come from a verified bearer token.
alter table public.attendance_sessions add column purpose text not null default 'attendance_checkin' check(purpose in ('attendance_checkin','attendance_checkout'));

create function public.qr_window_at(p_open timestamptz,p_close timestamptz,p_rotation integer,p_now timestamptz)
returns jsonb language plpgsql immutable security invoker set search_path='' as $$
declare v_slot bigint; v_expires timestamptz;
begin
 if p_open is null or p_close is null or p_now is null or p_rotation is null or p_rotation not in (10,15,20,30,45,60) or not isfinite(p_open) or not isfinite(p_close) or not isfinite(p_now) or p_close<=p_open or p_now<p_open or p_now>=p_close then return null; end if;
 v_slot:=floor(extract(epoch from (p_now-p_open))/p_rotation)::bigint;
 v_expires:=least(p_close,p_open+make_interval(secs=>(v_slot+1)*p_rotation));
 return jsonb_build_object('slot',v_slot::text,'expires_at',v_expires);
end $$;

create function public.set_qr_settings(p_actor uuid,p_session uuid,p_rotation integer,p_minutes integer,p_radius integer,p_reason text)
returns bigint language plpgsql security invoker set search_path='' as $$
declare v_old public.club_settings%rowtype; v_version bigint;
begin
 perform public.require_provisioning_owner(p_actor,p_session);
 if p_rotation is null or p_rotation not in (10,15,20,30,45,60) or p_minutes is null or p_minutes not between 1 and 180 or p_rotation>p_minutes*60 or p_radius is null or p_radius not between 10 and 5000 or p_reason is null or length(trim(p_reason)) not between 1 and 500 then raise exception 'Invalid QR settings' using errcode='22023'; end if;
 select * into v_old from public.club_settings where singleton for update;
 if not found then raise exception 'Settings unavailable' using errcode='22023'; end if;
 if (v_old.qr_rotation_seconds,v_old.attendance_session_minutes,v_old.radius_meters)=(p_rotation,p_minutes,p_radius) then return v_old.version; end if;
 update public.club_settings set qr_rotation_seconds=p_rotation,attendance_session_minutes=p_minutes,radius_meters=p_radius,version=version+1,updated_by=p_actor,updated_at=now() where singleton returning version into v_version;
 -- Rotation changes immediately invalidate previously signed windows; duration/radius are snapshotted on open.
 if v_old.qr_rotation_seconds<>p_rotation then
   update public.attendance_sessions set rotation_seconds=p_rotation,config_version=v_version where status='open' and closes_at>now();
 end if;
 insert into public.audit_events(actor_id,action,target_type,target_id,reason) values(p_actor,'attendance.config','club_settings','singleton',jsonb_build_object('before_rotation',v_old.qr_rotation_seconds,'after_rotation',p_rotation,'before_minutes',v_old.attendance_session_minutes,'after_minutes',p_minutes,'before_radius',v_old.radius_meters,'after_radius',p_radius,'version',v_version,'reason',trim(p_reason))::text);
 return v_version;
end $$;

create function public.open_qr_session(p_user uuid,p_session uuid,p_activity uuid,p_purpose text,p_lat numeric,p_lon numeric)
returns uuid language plpgsql security invoker set search_path='' as $$
declare v_actor uuid; a public.activities%rowtype; c public.club_settings%rowtype; v_id uuid; v_close timestamptz;
begin
 v_actor:=public.require_activity_actor(p_user,p_session,'attendance.manage');
 if p_purpose is null or p_purpose not in ('attendance_checkin','attendance_checkout') or p_lat is null or p_lat not between -90 and 90 or p_lon is null or p_lon not between -180 and 180 then raise exception 'Invalid session' using errcode='22023'; end if;
 select * into c from public.club_settings where singleton for share;
 if not found then raise exception 'Settings unavailable' using errcode='22023'; end if;
 a:=public.lock_attendance_register(p_activity);
 if a.status<>'published' or a.starts_at>now() or (p_purpose='attendance_checkin' and a.ends_at<=now()) then raise exception 'Activity unavailable for QR' using errcode='22023'; end if;
 update public.attendance_sessions set status='closed' where activity_id=p_activity and status='open' and closes_at<=now();
 if exists(select 1 from public.attendance_sessions where activity_id=p_activity and status='open') then raise exception 'Close existing session first' using errcode='22023'; end if;
 v_close:=now()+make_interval(mins=>c.attendance_session_minutes);
 if p_purpose='attendance_checkin' then v_close:=least(v_close,a.ends_at); end if;
 insert into public.attendance_sessions(activity_id,opened_by,opens_at,closes_at,rotation_seconds,config_version,latitude,longitude,radius_meters,purpose)
 values(p_activity,v_actor,now(),v_close,c.qr_rotation_seconds,c.version,p_lat,p_lon,c.radius_meters,p_purpose) returning id into v_id;
 insert into public.audit_events(actor_id,action,target_type,target_id,reason) values(v_actor,'attendance.qr_open','attendance_session',v_id::text,p_purpose);
 return v_id;
end $$;

create function public.close_qr_session(p_user uuid,p_session uuid,p_activity uuid,p_qr_session uuid,p_reason text)
returns boolean language plpgsql security invoker set search_path='' as $$
declare v_actor uuid;
begin
 v_actor:=public.require_activity_actor(p_user,p_session,'attendance.manage');
 if p_reason is null or length(trim(p_reason)) not between 1 and 500 then raise exception 'Invalid reason' using errcode='22023'; end if;
 perform public.lock_attendance_register(p_activity);
 update public.attendance_sessions set status='closed' where id=p_qr_session and activity_id=p_activity and status='open';
 if not found then return false; end if;
 insert into public.audit_events(actor_id,action,target_type,target_id,reason) values(v_actor,'attendance.qr_close','attendance_session',p_qr_session::text,trim(p_reason));
 return true;
end $$;

create function public.get_qr_window(p_user uuid,p_session uuid,p_activity uuid,p_qr_session uuid)
returns jsonb language plpgsql security invoker set search_path='' as $$
declare s public.attendance_sessions%rowtype; w jsonb;
begin
 perform public.require_activity_actor(p_user,p_session,'attendance.manage');
 perform public.lock_attendance_register(p_activity);
 select * into s from public.attendance_sessions where id=p_qr_session and activity_id=p_activity and status='open' for share;
 if not found then raise exception 'QR unavailable' using errcode='22023'; end if;
 w:=public.qr_window_at(s.opens_at,s.closes_at,s.rotation_seconds,clock_timestamp());
 if w is null then raise exception 'QR unavailable' using errcode='22023'; end if;
 return w||jsonb_build_object('session_id',s.id,'activity_id',s.activity_id,'version',s.config_version::text,'purpose',s.purpose);
end $$;

revoke all on function public.qr_window_at(timestamptz,timestamptz,integer,timestamptz),public.set_qr_settings(uuid,uuid,integer,integer,integer,text),public.open_qr_session(uuid,uuid,uuid,text,numeric,numeric),public.close_qr_session(uuid,uuid,uuid,uuid,text),public.get_qr_window(uuid,uuid,uuid,uuid) from public,anon,authenticated;
grant execute on function public.qr_window_at(timestamptz,timestamptz,integer,timestamptz),public.set_qr_settings(uuid,uuid,integer,integer,integer,text),public.open_qr_session(uuid,uuid,uuid,text,numeric,numeric),public.close_qr_session(uuid,uuid,uuid,uuid,text),public.get_qr_window(uuid,uuid,uuid,uuid) to service_role;