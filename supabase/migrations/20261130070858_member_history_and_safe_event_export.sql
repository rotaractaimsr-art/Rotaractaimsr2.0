-- Self-only history and permission-gated, formula-safe event CSV.
create function public.csv_text_cell(p_value text)
returns text language sql immutable security invoker set search_path='' as $$
 select '"'||replace(case when coalesce(p_value,'') ~ '^[[:space:][:cntrl:]]*[=+@-]' or coalesce(p_value,'') ~ '^[[:cntrl:]]' then chr(39)||coalesce(p_value,'') else coalesce(p_value,'') end,'"','""')||'"'
$$;
create function public.get_my_attendance_history(p_user uuid,p_session uuid,p_from date default null,p_until date default null,p_limit integer default 50,p_offset integer default 0)
returns jsonb language plpgsql security invoker set search_path='' as $$
declare v_member uuid; v_result jsonb;
begin
 v_member:=public.require_activity_actor(p_user,p_session);
 if p_limit is null or p_limit not between 1 and 100 or p_offset is null or p_offset not between 0 and 100000 or (p_from is null)<>(p_until is null) or (p_from is not null and (not isfinite(p_from) or not isfinite(p_until) or p_until<=p_from or p_until-p_from>3660)) then raise exception 'Invalid history range' using errcode='22023'; end if;
 with eligible as (
 select a.id activity_id,a.title,a.category,a.venue,a.starts_at,a.ends_at,a.status activity_status,(a.attendance_finalised_at is not null) finalised,coalesce(t.status,'unmarked') attendance_status,t.method,t.checked_in_at,t.checked_out_at,case when a.attendance_finalised_at is not null and t.status in ('present','late') then t.credited_minutes else 0 end approved_minutes,coalesce(t.provisional_minutes,0) provisional_minutes,r.response rsvp
 from public.activity_roster e join public.activities a on a.id=e.activity_id
 left join public.attendance_records t on t.activity_id=e.activity_id and t.member_id=e.member_id
 left join public.rsvps r on r.activity_id=e.activity_id and r.member_id=e.member_id
 where e.member_id=v_member and a.archived_at is null and a.status in ('published','completed')
 and (p_from is null or (a.starts_at >= (p_from::timestamp at time zone 'Asia/Kolkata') and a.starts_at < (p_until::timestamp at time zone 'Asia/Kolkata')))
 ), page as (select * from eligible order by starts_at desc,activity_id desc limit p_limit offset p_offset)
 select jsonb_build_object('total',(select count(*) from eligible),'limit',p_limit,'offset',p_offset,'items',coalesce((select jsonb_agg(to_jsonb(page) order by starts_at desc,activity_id desc) from page),'[]'::jsonb)) into v_result;
 return v_result;
end $$;
create function public.export_finalised_event_csv(p_user uuid,p_session uuid,p_activity uuid)
returns text language plpgsql security invoker set search_path='' as $$
declare v_actor uuid; a public.activities%rowtype; v_count bigint; v_csv text;
begin
 v_actor:=public.require_activity_actor(p_user,p_session,'reports.export');
 select * into a from public.activities where id=p_activity and status in ('published','completed') and archived_at is null and attendance_finalised_at is not null for share;
 if not found then raise exception 'Finalised activity unavailable' using errcode='22023'; end if;
 select count(*) into v_count from public.activity_roster where activity_id=p_activity;
 if v_count>10000 then raise exception 'Export exceeds row limit' using errcode='22023'; end if;
 select 'username,member_name,activity,activity_date_ist,attendance_status,method,approved_minutes,provisional_minutes'||chr(13)||chr(10)||
 coalesce(string_agg(public.csv_text_cell(m.username)||','||public.csv_text_cell(m.full_name)||','||public.csv_text_cell(a.title)||','||public.csv_text_cell(to_char(a.starts_at at time zone 'Asia/Kolkata','YYYY-MM-DD'))||','||public.csv_text_cell(coalesce(t.status,'unmarked'))||','||public.csv_text_cell(t.method)||','||(case when t.status in ('present','late') then coalesce(t.credited_minutes,0) else 0 end)::text||','||coalesce(t.provisional_minutes,0)::text,chr(13)||chr(10) order by m.username,m.id),'') into v_csv
 from public.activity_roster e join public.members m on m.id=e.member_id left join public.attendance_records t on t.activity_id=e.activity_id and t.member_id=e.member_id
 where e.activity_id=p_activity;
 if octet_length(v_csv)>2000000 then raise exception 'Export exceeds size limit' using errcode='22023'; end if;
 insert into public.audit_events(actor_id,action,target_type,target_id,reason) values(v_actor,'reports.csv_export','activity',p_activity::text,jsonb_build_object('rows',v_count,'finalised_only',true)::text);
 return v_csv;
end $$;
revoke all on function public.csv_text_cell(text),public.get_my_attendance_history(uuid,uuid,date,date,integer,integer),public.export_finalised_event_csv(uuid,uuid,uuid) from public,anon,authenticated;
grant execute on function public.csv_text_cell(text),public.get_my_attendance_history(uuid,uuid,date,date,integer,integer),public.export_finalised_event_csv(uuid,uuid,uuid) to service_role;