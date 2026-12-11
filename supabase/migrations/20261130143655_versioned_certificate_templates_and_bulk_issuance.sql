create table public.certificate_template_versions(
 id uuid primary key default gen_random_uuid(),kind text not null check(kind in ('participation','appreciation','achievement','volunteering','committee_recognition')),
 version integer not null check(version>0), design jsonb not null, created_by uuid not null references public.members(id), created_at timestamptz not null default now(), unique(kind,version)
);
alter table public.certificate_template_versions enable row level security;
revoke all on public.certificate_template_versions from public,anon,authenticated,service_role;
grant select,insert on public.certificate_template_versions to service_role;
alter table public.club_certificates add column template_version_id uuid references public.certificate_template_versions(id),add column activity_date date;
alter table public.club_certificates drop constraint club_certificates_kind_check;
alter table public.club_certificates add constraint club_certificates_kind_check check(kind in ('participation','appreciation','achievement','volunteering','committee_recognition'));
create function public.validate_certificate_design(p_design jsonb) returns boolean language plpgsql immutable security invoker set search_path='' as $$
declare k text; v text; n numeric;
begin
 if p_design is null or jsonb_typeof(p_design)<>'object' or octet_length(p_design::text)>240000 or not (p_design ?& array['schema','club','heading','subtitle','body','signature1','signature2','background','ink','accent','font','name_y','body_y','signature_y','background_image','logo_image','signature_image_1','signature_image_2']) or (select count(*) from jsonb_object_keys(p_design))<>18 then return false;end if;
 if p_design->>'schema' is distinct from '1' or jsonb_typeof(p_design->'schema')<>'number' or p_design->>'font' not in ('serif','sans-serif','monospace') then return false;end if;
 foreach k in array array['club','heading','subtitle','body','signature1','signature2','background','ink','accent','font','background_image','logo_image','signature_image_1','signature_image_2'] loop
  if jsonb_typeof(p_design->k) is distinct from 'string' then return false;end if; v:=p_design->>k;
  if k in ('background','ink','accent') then if v!~ '^#[0-9a-fA-F]{6}$' then return false;end if;
  elsif k like '%image%' then if v<>'' and (length(v)>150000 or v!~ '^data:image/jpeg;base64,[A-Za-z0-9+/]+={0,2}$') then return false;end if;
  elsif length(v)>200 or v~ '[[:cntrl:]]' then return false;
  end if;
 end loop;
 if length(trim(p_design->>'club'))=0 or length(trim(p_design->>'heading'))=0 then return false;end if;
 foreach k in array array['name_y','body_y','signature_y'] loop
  if jsonb_typeof(p_design->k) is distinct from 'number' then return false;end if;
  n:=(p_design->>k)::numeric;if n<>trunc(n) or n<25 or n>90 then return false;end if;
 end loop;
 return (p_design->>'name_y')::numeric+8<=(p_design->>'body_y')::numeric and (p_design->>'body_y')::numeric+12<=(p_design->>'signature_y')::numeric;
end $$;
create function public.owner_save_certificate_template(p_user uuid,p_session uuid,p_kind text,p_design jsonb,p_expected integer) returns jsonb language plpgsql security invoker set search_path='' as $$
declare a uuid; v integer; i uuid;
begin
 a:=public.require_activity_actor(p_user,p_session);perform public.require_provisioning_owner(a,p_session);
 if p_kind is null or p_kind not in ('participation','appreciation','achievement','volunteering','committee_recognition') or not public.validate_certificate_design(p_design) then raise exception 'Invalid certificate design' using errcode='22023';end if;
 perform pg_advisory_xact_lock(hashtextextended('certificate_template:'||p_kind,0));
 select coalesce(max(version),0) into v from public.certificate_template_versions where kind=p_kind;
 if p_expected is distinct from v or v>=40 then raise exception 'Version changed or limit reached' using errcode='22023';end if;
 insert into public.certificate_template_versions(kind,version,design,created_by) values(p_kind,v+1,p_design,a) returning id into i;
 insert into public.audit_events(actor_id,action,target_type,target_id,reason) values(a,'certificate.template_saved','certificate_template',i::text,p_kind||' v'||(v+1));
 return jsonb_build_object('id',i,'version',v+1);
end $$;
create function public.owner_list_certificate_templates(p_user uuid,p_session uuid,p_kind text) returns jsonb language plpgsql security invoker set search_path='' as $$
declare a uuid;
begin
 a:=public.require_activity_actor(p_user,p_session);perform public.require_provisioning_owner(a,p_session);
 return (select coalesce(jsonb_agg(jsonb_build_object('id',id,'version',version,'created_at',created_at) order by version desc),'[]'::jsonb) from public.certificate_template_versions where kind=p_kind);
end $$;
create function public.owner_read_certificate_template(p_user uuid,p_session uuid,p_template uuid) returns jsonb language plpgsql security invoker set search_path='' as $$
declare a uuid; r jsonb;
begin
 a:=public.require_activity_actor(p_user,p_session);perform public.require_provisioning_owner(a,p_session);
 select jsonb_build_object('id',id,'kind',kind,'version',version,'design',design) into r from public.certificate_template_versions where id=p_template;
 if not found then raise exception 'Template unavailable' using errcode='22023';end if;return r;
end $$;
CREATE OR REPLACE FUNCTION public.issue_club_certificate(p_user uuid, p_session uuid, p_activity uuid, p_member uuid, p_kind text)
 RETURNS uuid
 LANGUAGE plpgsql
 SET search_path TO ''
AS $function$
declare v_actor uuid; v_name text; v_title text; v_id uuid; v_template uuid; v_date date;
begin
 v_actor:=public.require_activity_actor(p_user,p_session,'certificates.manage');
 if p_kind is null or p_kind not in ('participation','appreciation','achievement','volunteering','committee_recognition') then raise exception 'Invalid certificate type' using errcode='22023'; end if;
 if p_kind<>'participation' and not exists(select 1 from public.members where id=v_actor and role='super_admin') then raise exception 'Owner approval required' using errcode='42501'; end if;
 select a.title,(a.starts_at at time zone 'Asia/Kolkata')::date into v_title,v_date from public.activities a where a.id=p_activity and a.status in ('published','completed') and a.archived_at is null and a.attendance_finalised_at is not null for share;
 if not found then raise exception 'Finalised activity unavailable' using errcode='22023'; end if;
 select m.full_name into v_name from public.attendance_records t join public.members m on m.id=t.member_id where t.activity_id=p_activity and t.member_id=p_member and t.status in ('present','late') and m.status='active' and not m.password_change_required;
 if not found then raise exception 'Eligible attendance unavailable' using errcode='22023'; end if;
 select id into v_template from public.certificate_template_versions where kind=p_kind order by version desc limit 1;
 insert into public.club_certificates(activity_id,member_id,kind,recipient_name,activity_title,issued_by,template_version_id,activity_date) values(p_activity,p_member,p_kind,v_name,v_title,v_actor,v_template,v_date) on conflict(activity_id,member_id,kind) where revoked_at is null do nothing returning id into v_id;
 if v_id is null then select id into v_id from public.club_certificates where activity_id=p_activity and member_id=p_member and kind=p_kind and revoked_at is null;return v_id;end if;
 insert into public.club_notifications(member_id,kind,title,body,source_id) values(p_member,'certificate','Certificate issued','A certificate is available in your account.',v_id);
 insert into public.audit_events(actor_id,action,target_type,target_id) values(v_actor,'certificate.issued','certificate',v_id::text);
 return v_id;
end $function$
;
create function public.get_certificate_detail(p_user uuid,p_session uuid,p_certificate uuid) returns jsonb language plpgsql security invoker set search_path='' as $$
declare a uuid; r jsonb;
begin
 a:=public.require_activity_actor(p_user,p_session);
 select jsonb_build_object('id',c.id,'kind',c.kind,'recipient_name',c.recipient_name,'activity_title',c.activity_title,'activity_date',c.activity_date,'issued_at',c.issued_at,'revoked_at',c.revoked_at,'version',coalesce(t.version,0),'design',t.design) into r
 from public.club_certificates c left join public.certificate_template_versions t on t.id=c.template_version_id
 where c.id=p_certificate and (c.member_id=a or exists(select 1 from public.members m where m.id=a and (m.role='super_admin' or (m.role='admin' and exists(select 1 from public.admin_permissions g where g.member_id=a and g.permission_key='certificates.manage')))));
 if not found then raise exception 'Certificate unavailable' using errcode='42501';end if;return r;
end $$;
create function public.list_certificate_candidates(p_user uuid,p_session uuid,p_activity uuid,p_limit integer default 50,p_offset integer default 0) returns jsonb language plpgsql security invoker set search_path='' as $$
declare a uuid;
begin
 a:=public.require_activity_actor(p_user,p_session,'certificates.manage');
 if p_limit is null or p_limit not between 1 and 100 or p_offset is null or p_offset not between 0 and 100000 then raise exception 'Invalid page' using errcode='22023';end if;
 return (select coalesce(jsonb_agg(to_jsonb(q) order by full_name,id),'[]'::jsonb) from (
 select m.id,m.full_name,t.status,(select coalesce(jsonb_agg(jsonb_build_object('id',c.id,'kind',c.kind,'issued_at',c.issued_at) order by c.kind),'[]'::jsonb) from public.club_certificates c where c.activity_id=p_activity and c.member_id=m.id and c.revoked_at is null) certificates
 from public.attendance_records t join public.members m on m.id=t.member_id join public.activities v on v.id=t.activity_id where t.activity_id=p_activity and v.attendance_finalised_at is not null and v.archived_at is null and v.status in ('published','completed') and t.status in ('present','late') and m.status='active' and not m.password_change_required order by m.full_name,m.id limit p_limit offset p_offset)q);
end $$;
create function public.bulk_issue_club_certificates(p_user uuid,p_session uuid,p_activity uuid,p_members uuid[],p_kind text) returns jsonb language plpgsql security invoker set search_path='' as $$
declare a uuid; m uuid; ids uuid[]:='{}';
begin
 a:=public.require_activity_actor(p_user,p_session,'certificates.manage');
 if p_members is null or cardinality(p_members) not between 1 and 100 or array_position(p_members,null) is not null or cardinality(p_members)<>(select count(distinct x) from unnest(p_members)x) then raise exception 'Invalid selection' using errcode='22023';end if;
 foreach m in array p_members loop ids:=array_append(ids,public.issue_club_certificate(p_user,p_session,p_activity,m,p_kind));end loop;
 return jsonb_build_object('count',cardinality(ids),'ids',ids);
end $$;
revoke all on function public.validate_certificate_design(jsonb),public.owner_save_certificate_template(uuid,uuid,text,jsonb,integer),public.owner_list_certificate_templates(uuid,uuid,text),public.owner_read_certificate_template(uuid,uuid,uuid),public.get_certificate_detail(uuid,uuid,uuid),public.list_certificate_candidates(uuid,uuid,uuid,integer,integer),public.bulk_issue_club_certificates(uuid,uuid,uuid,uuid[],text) from public,anon,authenticated;
grant execute on function public.validate_certificate_design(jsonb),public.owner_save_certificate_template(uuid,uuid,text,jsonb,integer),public.owner_list_certificate_templates(uuid,uuid,text),public.owner_read_certificate_template(uuid,uuid,uuid),public.get_certificate_detail(uuid,uuid,uuid),public.list_certificate_candidates(uuid,uuid,uuid,integer,integer),public.bulk_issue_club_certificates(uuid,uuid,uuid,uuid[],text) to service_role;