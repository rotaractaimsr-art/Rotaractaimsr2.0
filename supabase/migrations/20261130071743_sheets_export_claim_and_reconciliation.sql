-- Claim one explicitly requested Sheets report from a live authorised session.
-- Never retry an ambiguous provider write automatically. Persist a point-in-time aggregate snapshot.
alter table public.integration_jobs add column claim_token uuid,
 add column claimed_at timestamptz,
 add column lease_expires_at timestamptz,
 add column report_snapshot jsonb,
 add column result_sheet_id text;
alter table public.integration_jobs add constraint sheets_claim_shape check (
 kind<>'sheets_export' or (
 (claim_token is null and claimed_at is null and lease_expires_at is null and report_snapshot is null)
 or (claim_token is not null and claimed_at is not null and lease_expires_at>claimed_at and report_snapshot is not null)
 )
);
alter table public.integration_jobs add constraint sheets_result_id_shape check (
 result_sheet_id is null or (kind='sheets_export' and status='succeeded' and result_sheet_id ~ '^[A-Za-z0-9_-]{1,200}$')
);
create function public.claim_sheets_report(p_user uuid,p_session uuid,p_job uuid)
returns jsonb language plpgsql security invoker set search_path='' as $$
declare v_actor uuid; j public.integration_jobs%rowtype; a public.activities%rowtype; v_token uuid; v_snapshot jsonb; v_now timestamptz;
begin
 v_actor:=public.require_activity_actor(p_user,p_session,'reports.export');
 select * into j from public.integration_jobs where id=p_job and kind='sheets_export' and requested_by=v_actor;
 if not found then raise exception 'Report request unavailable' using errcode='42501'; end if;
 select * into a from public.activities where id=j.activity_id and archived_at is null and status in ('published','completed') and attendance_finalised_at is not null for share;
 if not found then raise exception 'Finalised activity unavailable' using errcode='22023'; end if;
 select * into j from public.integration_jobs where id=p_job and kind='sheets_export' and requested_by=v_actor and status='pending' and claim_token is null for update;
 if not found then raise exception 'Report already claimed or resolved' using errcode='22023'; end if;
 v_now:=clock_timestamp(); v_token:=gen_random_uuid();
 select jsonb_build_object('schema_version',1,'activity_id',a.id,'activity_title',a.title,
 'activity_date_ist',to_char(a.starts_at at time zone 'Asia/Kolkata','YYYY-MM-DD'),
 'finalised_at',a.attendance_finalised_at,'snapshot_at',v_now,
 'eligible',count(*),'present',count(*) filter(where t.status='present'),
 'late',count(*) filter(where t.status='late'),'absent',count(*) filter(where t.status='absent'),
 'excused',count(*) filter(where t.status='excused'),'unmarked',count(*) filter(where t.status is null or t.status='unmarked'),
 'approved_minutes',coalesce(sum(t.credited_minutes) filter(where t.status in ('present','late')),0),
 'provisional_minutes',coalesce(sum(t.provisional_minutes) filter(where t.status in ('present','late')),0))
 into v_snapshot from public.activity_roster e left join public.attendance_records t on t.activity_id=e.activity_id and t.member_id=e.member_id where e.activity_id=a.id;
 if (v_snapshot->>'eligible')::bigint=0 or (v_snapshot->>'unmarked')::bigint<>0 then raise exception 'Incomplete register' using errcode='22023'; end if;
 update public.integration_jobs set status='running',claim_token=v_token,claimed_at=v_now,lease_expires_at=v_now+interval '3 minutes',report_snapshot=v_snapshot where id=p_job;
 insert into public.audit_events(actor_id,action,target_type,target_id) values(v_actor,'reports.sheets_claim','integration_job',p_job::text);
 return jsonb_build_object('job_id',p_job,'claim_token',v_token,'lease_expires_at',v_now+interval '3 minutes','snapshot',v_snapshot);
end $$;
create function public.finish_sheets_report(p_user uuid,p_session uuid,p_job uuid,p_claim uuid,p_success boolean,p_sheet_id text,p_error text)
returns boolean language plpgsql security invoker set search_path='' as $$
declare v_actor uuid; j public.integration_jobs%rowtype;
begin
 v_actor:=public.require_activity_actor(p_user,p_session,'reports.export');
 if p_success is null or p_claim is null or
 (p_success and (p_sheet_id is null or p_sheet_id !~ '^[A-Za-z0-9_-]{1,200}$' or p_error is not null)) or
 (not p_success and (p_sheet_id is not null or p_error is null or p_error not in ('authorization_failed','destination_invalid','provider_rejected','reconcile_required'))) then raise exception 'Invalid job result' using errcode='22023'; end if;
 select * into j from public.integration_jobs where id=p_job and kind='sheets_export' and requested_by=v_actor and status='running' and claim_token=p_claim for update;
 if not found then raise exception 'Claim unavailable' using errcode='42501'; end if;
 if j.lease_expires_at<=clock_timestamp() and (p_success or p_error<>'reconcile_required') then raise exception 'Expired lease requires reconciliation' using errcode='22023'; end if;
 -- Caller must have verified provider success and private destination. No direct client route.
 update public.integration_jobs set status=case when p_success then 'succeeded' else 'failed' end,completed_at=clock_timestamp(),result_sheet_id=p_sheet_id,error_code=p_error where id=p_job;
 insert into public.audit_events(actor_id,action,target_type,target_id,reason) values(v_actor,case when p_success then 'reports.sheets_complete' else 'reports.sheets_failed' end,'integration_job',p_job::text,p_error);
 return true;
end $$;
create function public.resolve_expired_sheets_claim(p_user uuid,p_session uuid,p_job uuid,p_reason text)
returns boolean language plpgsql security invoker set search_path='' as $$
declare v_actor uuid;
begin
 v_actor:=public.require_activity_actor(p_user,p_session);
 if not exists(select 1 from public.members where id=v_actor and role='super_admin') then raise exception 'Owner required' using errcode='42501'; end if;
 if p_reason is null or length(trim(p_reason)) not between 1 and 500 then raise exception 'Invalid reason' using errcode='22023'; end if;
 update public.integration_jobs set status='failed',completed_at=clock_timestamp(),error_code='reconcile_required' where id=p_job and kind='sheets_export' and status='running' and lease_expires_at<=clock_timestamp();
 if not found then return false; end if;
 insert into public.audit_events(actor_id,action,target_type,target_id,reason) values(v_actor,'reports.sheets_expired','integration_job',p_job::text,trim(p_reason));
 return true;
end $$;
revoke all on function public.claim_sheets_report(uuid,uuid,uuid),public.finish_sheets_report(uuid,uuid,uuid,uuid,boolean,text,text),public.resolve_expired_sheets_claim(uuid,uuid,uuid,text) from public,anon,authenticated;
grant execute on function public.claim_sheets_report(uuid,uuid,uuid),public.finish_sheets_report(uuid,uuid,uuid,uuid,boolean,text,text),public.resolve_expired_sheets_claim(uuid,uuid,uuid,text) to service_role;