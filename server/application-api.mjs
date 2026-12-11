// Server-only HTTP boundary. Never accept actor/session identifiers from JSON.
const uuid = v => typeof v === 'string' && /^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/i.test(v);
const date = v => typeof v === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(v) && !Number.isNaN(Date.parse(v)) && new Date(v).toISOString().slice(0,10)===v;
const reject = (status=400) => { const e=new Error('Request rejected');e.status=status;throw e; };
const headers={'cache-control':'no-store','x-content-type-options':'nosniff','content-type':'application/json; charset=utf-8'};
function json(data,status=200){return new Response(JSON.stringify(data),{status,headers});}
function range(b){if((b.from==null)!==(b.until==null)|| (b.from!=null&&(!date(b.from)||!date(b.until)||b.from>=b.until)))reject();return {p_from:b.from??null,p_until:b.until??null};}
function allowed(b,keys){if(!b||typeof b!=='object'||Array.isArray(b)||Object.keys(b).some(k=>!keys.includes(k)))reject();}
function page(b){const limit=b.limit??50,offset=b.offset??0;if(!Number.isInteger(limit)||limit<1||limit>100||!Number.isInteger(offset)||offset<0||offset>100000)reject();return {p_limit:limit,p_offset:offset};}
function checkedId(v){if(!uuid(v))reject();return v;}
function checkedText(v,max,empty=false){if(typeof v!=='string'||v.length>max||(!empty&&!v.trim())||v.includes('\u0000'))reject();return v;}
function choice(v,values){if(!values.includes(v))reject();return v;}
function timestamp(v){if(typeof v!=='string'||!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?(?:Z|[+-]\d{2}:\d{2})$/.test(v)||!Number.isFinite(Date.parse(v)))reject();return v;}
function idList(v,max){if(!Array.isArray(v)||v.length>max||!v.every(uuid)||new Set(v.map(x=>x.toLowerCase())).size!==v.length)reject();return v;}
function selection(b){return {p_mode:choice(b.mode,['all','departments','individual','combined']),p_departments:idList(b.departments,100),p_members:idList(b.members,1000),p_exclude:idList(b.exclude,1000)};}
const certificateKind=v=>choice(v,['participation','appreciation','achievement','volunteering','committee_recognition']);
const templateVersion=v=>{if(!Number.isInteger(v)||v<0||v>40)reject();return v;};
const routes=Object.freeze({
 'activities-period':{keys:['limit','offset','months'],rpc:'list_live_activities_period',args:b=>({...page(b),p_months:choice(b.months,[1,6,12])})},
 'dashboard-preferences':{keys:[],rpc:'get_my_dashboard_preferences',args:()=>({})},
 'dashboard-preferences-save':{keys:['insights','goals','calendar'],rpc:'save_my_dashboard_preferences',args:b=>{
  if(!['insights','goals','calendar'].every(k=>typeof b[k]==='boolean'))reject();
  return {p_insights:b.insights,p_goals:b.goals,p_calendar:b.calendar};
 }},
 'advanced-analytics':{keys:['from','until'],permission:'reports.view',rpc:'get_advanced_club_analytics',args:b=>{if(b.from==null||b.until==null)reject();const r=range(b);if(Date.parse(b.until)-Date.parse(b.from)>366*86400000)reject();return r;}},
 'club-goals':{keys:['limit','offset'],permission:'reports.view',rpc:'list_club_goals',args:page},
 'goal-save':{keys:['goalId','title','metric','target','from','until'],owner:true,rpc:'owner_save_club_goal',args:b=>{const metric=choice(b.metric,['activities','service_hours','attendance_rate','participation_rate']);if(b.from==null||b.until==null||typeof b.target!=='number'||!Number.isFinite(b.target)||b.target<=0||b.target>10000000||Math.abs(b.target*100-Math.round(b.target*100))>1e-6||(metric.endsWith('_rate')&&b.target>100))reject();return {p_goal:b.goalId==null?null:checkedId(b.goalId),p_title:checkedText(b.title,150),p_metric:metric,p_target:b.target,...range(b)};}},
 'goal-archive':{keys:['goalId','reason'],owner:true,rpc:'owner_archive_goal',args:b=>({p_goal:checkedId(b.goalId),p_reason:checkedText(b.reason,500)})},
 'documents':{keys:['limit','offset'],rpc:'list_club_documents',args:page},
 'document-save':{keys:['documentId','title','body','audience'],permission:'documents.manage',rpc:'save_club_document',args:b=>({p_document:b.documentId==null?null:checkedId(b.documentId),p_title:checkedText(b.title,150),p_body:checkedText(b.body,12000),p_audience:choice(b.audience,['members','admins'])})},
 'document-status':{keys:['documentId','status'],permission:'documents.manage',rpc:'transition_club_document',args:b=>({p_document:checkedId(b.documentId),p_next:choice(b.status,['published','archived'])})},
 'recycle':{keys:['limit','offset'],owner:true,rpc:'owner_recycle_list',args:page},
 'record-restore':{keys:['kind','id','reason'],owner:true,rpc:'owner_recover_record',args:b=>({p_kind:choice(b.kind,['department','announcement','document','goal']),p_id:checkedId(b.id),p_reason:checkedText(b.reason,500)})},
 'security-directory':{keys:['tab','search','departmentId','filter','limit','offset'],owner:true,rpc:'owner_security_directory',args:b=>({p_tab:choice(b.tab,['requests','devices','sessions','alerts']),p_search:checkedText(b.search??'',100,true),p_department:b.departmentId==null?null:checkedId(b.departmentId),p_filter:choice(b.filter??'all',['all','ready','incomplete','review','unreviewed','reviewed']),...page(b)})},
 'device-bulk-review':{keys:['requestIds','approve','reason'],owner:true,rpc:'owner_bulk_device_review',args:b=>{if(typeof b.approve!=='boolean'||!Array.isArray(b.requestIds)||!b.requestIds.length)reject();return {p_requests:idList(b.requestIds,100),p_approve:b.approve,p_reason:checkedText(b.reason,500)};}},
 'management-list':{keys:['kind','limit','offset'],rpc:'list_management_records',args:b=>({p_kind:choice(b.kind,['tasks','polls','announcements','certificate_activities','audit']),...page(b)})},
 'management-members':{keys:['kind','limit','offset'],rpc:'list_management_members',args:b=>({p_kind:choice(b.kind,['tasks','polls']),...page(b)})},
 'certificate-template-list':{keys:['kind'],owner:true,rpc:'owner_list_certificate_templates',args:b=>({p_kind:certificateKind(b.kind)})},
 'certificate-template-read':{keys:['templateId'],owner:true,rpc:'owner_read_certificate_template',args:b=>({p_template:checkedId(b.templateId)})},
 'certificate-template-save':{keys:['kind','design','expectedVersion'],owner:true,rpc:'owner_save_certificate_template',args:b=>{if(!b.design||typeof b.design!=='object'||Array.isArray(b.design)||Buffer.byteLength(JSON.stringify(b.design))>240000)reject();return {p_kind:certificateKind(b.kind),p_design:b.design,p_expected:templateVersion(b.expectedVersion)};}},
 'certificate-detail':{keys:['certificateId'],rpc:'get_certificate_detail',args:b=>({p_certificate:checkedId(b.certificateId)})},
 'certificate-candidates':{keys:['activityId','limit','offset'],permission:'certificates.manage',rpc:'list_certificate_candidates',args:b=>({p_activity:checkedId(b.activityId),...page(b)})},
 'certificate-bulk-issue':{keys:['activityId','memberIds','kind'],permission:'certificates.manage',rpc:'bulk_issue_club_certificates',args:b=>({p_activity:checkedId(b.activityId),p_members:idList(b.memberIds,100),p_kind:certificateKind(b.kind)})},
 'activity-calendar':{keys:['from','until'],rpc:'list_activity_calendar',args:b=>{if(b.from==null||b.until==null)reject();return range(b);}},
 'attendance-service-credit':{keys:['activityId','reason'],permission:'attendance.review',rpc:'approve_recorded_service_minutes',args:b=>({p_activity:checkedId(b.activityId),p_reason:checkedText(b.reason,500)})},
 'attendance-register':{keys:['activityId','limit','offset'],rpc:'get_activity_attendance_register',args:b=>({p_activity:checkedId(b.activityId),...page(b)})},
 'attendance-manual':{keys:['activityId','memberId','status','reason'],permission:'attendance.manage',rpc:'mark_manual_attendance',args:b=>({p_activity:checkedId(b.activityId),p_member:checkedId(b.memberId),p_status:choice(b.status,['unmarked','present','late','absent','excused']),p_reason:checkedText(b.reason,500)})},
 'attendance-request':{keys:['activityId','kind','reason'],rpc:'submit_my_attendance_request',args:b=>({p_activity:checkedId(b.activityId),p_kind:choice(b.kind,['correction','excused_absence','manual_fallback']),p_reason:checkedText(b.reason,1000)})},
 'attendance-requests':{keys:['limit','offset'],rpc:'get_my_activity_requests',args:page},
 'attendance-review':{keys:['requestId','approve','status','reason'],permission:'attendance.review',rpc:'review_attendance_request',args:b=>{if(typeof b.approve!=='boolean'||(!b.approve&&b.status!=null))reject();return {p_request:checkedId(b.requestId),p_approve:b.approve,p_status:b.approve?choice(b.status,['unmarked','present','late','absent','excused']):null,p_reason:checkedText(b.reason,500)};}},
 'attendance-alert-review':{keys:['activityId','alertId','reason'],permission:'alerts.review',rpc:'review_activity_security_alert',args:b=>{if(typeof b.alertId!=='string'||!/^\\d{1,18}$/.test(b.alertId)||b.alertId==='0')reject();return {p_activity:checkedId(b.activityId),p_alert:b.alertId,p_reason:checkedText(b.reason,500)};}},
 'attendance-session-close':{keys:['activityId','sessionId','reason'],permission:'attendance.manage',rpc:'close_qr_session',args:b=>({p_activity:checkedId(b.activityId),p_qr_session:checkedId(b.sessionId),p_reason:checkedText(b.reason,500)})},
 'departments':{keys:['limit','offset'],owner:true,rpc:'get_owner_departments',args:page},
 'department-save':{keys:['departmentId','name','archive'],owner:true,rpc:'owner_save_department',args:b=>{if(typeof b.archive!=='boolean')reject();return {p_department:b.departmentId==null?null:checkedId(b.departmentId),p_name:checkedText(b.name,100),p_archive:b.archive};}},
 'department-members':{keys:['departmentId','limit','offset'],owner:true,rpc:'get_owner_department_members',args:b=>({p_department:checkedId(b.departmentId),...page(b)})},
 'department-assignment':{keys:['departmentId','memberId','assigned','designation','head'],owner:true,rpc:'owner_set_department_member',args:b=>{if(typeof b.assigned!=='boolean'||typeof b.head!=='boolean')reject();return {p_department:checkedId(b.departmentId),p_member:checkedId(b.memberId),p_assigned:b.assigned,p_designation:b.designation==null?null:checkedText(b.designation,100,true),p_head:b.head};}},
 'activity-catalogue':{keys:[],permission:'activities.manage',rpc:'get_activity_selection_catalogue',args:()=>({})},
 'activity-preview':{keys:['mode','departments','members','exclude'],permission:'activities.manage',rpc:'preview_activity_participants',args:selection},
 'activity-submit':{keys:['title','description','category','venue','startsAt','endsAt','budgetPaise','mode','departments','members','exclude','confirmed'],permission:'activities.manage',rpc:'submit_selected_activity',args:b=>{if(!Number.isSafeInteger(b.budgetPaise)||b.budgetPaise<0)reject();return {p_title:checkedText(b.title,150),p_description:checkedText(b.description??'',5000,true),p_category:checkedText(b.category??'',100,true),p_venue:checkedText(b.venue??'',300,true),p_start:timestamp(b.startsAt),p_end:timestamp(b.endsAt),p_budget:b.budgetPaise,...selection(b),p_confirmed:idList(b.confirmed,1000)};}},
 'activity-submit-voluntary':{keys:['title','description','category','venue','startsAt','endsAt','budgetPaise','mode','departments','members','exclude','confirmed'],permission:'activities.manage',rpc:'submit_voluntary_activity',args:b=>{if(!Number.isSafeInteger(b.budgetPaise)||b.budgetPaise<0)reject();return {p_title:checkedText(b.title,150),p_description:checkedText(b.description??'',5000,true),p_category:checkedText(b.category??'',100,true),p_venue:checkedText(b.venue??'',300,true),p_start:timestamp(b.startsAt),p_end:timestamp(b.endsAt),p_budget:b.budgetPaise,...selection(b),p_confirmed:idList(b.confirmed,1000)};}},
 'activity-registration-close':{keys:['activityId','reason'],rpc:'close_voluntary_registration',args:b=>({p_activity:checkedId(b.activityId),p_reason:checkedText(b.reason,500)})},
 'activity-expense':{keys:['activityId','expensePaise','reason'],owner:true,rpc:'owner_set_activity_expense',args:b=>{if(!Number.isSafeInteger(b.expensePaise)||b.expensePaise<0)reject();return {p_activity:checkedId(b.activityId),p_expense:b.expensePaise,p_reason:checkedText(b.reason,500)};}},
 'activities':{keys:['limit','offset'],rpc:'list_live_activities',args:page},
 'activity-publish':{keys:['activityId','reason'],owner:true,rpc:'owner_publish_selected_activity',args:b=>({p_activity:checkedId(b.activityId),p_reason:checkedText(b.reason,500)})},
 'attendance-finalise':{keys:['activityId','reason'],permission:'attendance.manage',rpc:'bulk_finalise_attendance',args:b=>({p_activity:checkedId(b.activityId),p_reason:checkedText(b.reason,500)})},
 'workspace':{keys:[],rpc:'get_my_workspace',args:()=>({})},
 'owner-directory':{keys:['limit','offset'],owner:true,rpc:'get_owner_directory',args:page},
 'admin-access':{keys:['memberId','makeAdmin','permissions','reason'],owner:true,rpc:'owner_set_admin_access',args:b=>{const keys=['activities.manage','attendance.manage','attendance.review','members.designation','reports.view','reports.export','media.upload','tasks.manage','polls.manage','documents.manage','announcements.manage','certificates.manage','alerts.review'];if(typeof b.makeAdmin!=='boolean'||!Array.isArray(b.permissions)||b.permissions.length>13||new Set(b.permissions).size!==b.permissions.length||!b.permissions.every(x=>keys.includes(x))||(!b.makeAdmin&&b.permissions.length))reject();return {p_target:checkedId(b.memberId),p_make_admin:b.makeAdmin,p_permissions:b.permissions,p_reason:checkedText(b.reason,500)};}},
 'member-status':{keys:['memberId','active','reason'],owner:true,rpc:'owner_set_member_status',args:b=>{if(typeof b.active!=='boolean')reject();return {p_target:checkedId(b.memberId),p_active:b.active,p_reason:checkedText(b.reason,500)};}},
 'designation-create':{keys:['name'],owner:true,rpc:'owner_create_designation',args:b=>({p_name:checkedText(b.name,100)})},
 'designation-assign':{keys:['memberId','designationId'],owner:true,rpc:'assign_member_designation',args:b=>({p_target:checkedId(b.memberId),p_designation:b.designationId==null?null:checkedId(b.designationId)})},
 'security-centre':{keys:['limit','offset'],owner:true,rpc:'get_owner_security_centre',args:page},
 'device-review':{keys:['requestId','approve','reason'],owner:true,rpc:'owner_review_device_request',args:b=>{if(typeof b.approve!=='boolean')reject();return {p_request:checkedId(b.requestId),p_approve:b.approve,p_reason:checkedText(b.reason,500)};}},
 'device-revoke':{keys:['deviceId','reason'],owner:true,rpc:'owner_revoke_registered_device',args:b=>({p_binding:checkedId(b.deviceId),p_reason:checkedText(b.reason,500)})},
 'session-revoke':{keys:['sessionId'],owner:true,rpc:'owner_revoke_app_session',args:b=>({p_target_session:checkedId(b.sessionId)})},
 'my-tasks':{keys:['limit','offset'],rpc:'list_my_club_tasks',args:page},
 'task-create':{keys:['title','description','assigneeId','activityId','dueAt'],permission:'tasks.manage',rpc:'create_club_task',args:b=>({p_title:checkedText(b.title,150),p_description:checkedText(b.description??'',4000,true),p_assignee:checkedId(b.assigneeId),p_activity:b.activityId==null?null:checkedId(b.activityId),p_due:b.dueAt==null?null:timestamp(b.dueAt)})},
 'task-status':{keys:['taskId','status'],rpc:'transition_club_task',args:b=>({p_task:checkedId(b.taskId),p_next:choice(b.status,['in_progress','completed','cancelled'])})},
 'my-polls':{keys:['limit','offset'],rpc:'list_my_club_polls',args:page},
 'poll-create':{keys:['question','options','closesAt'],permission:'polls.manage',rpc:'create_club_poll',args:b=>{if(!Array.isArray(b.options)||b.options.length<2||b.options.length>10)reject();return {p_question:checkedText(b.question,300),p_options:b.options.map(x=>checkedText(x,150)),p_closes:timestamp(b.closesAt)};}},
 'poll-status':{keys:['pollId','status','roster'],permission:'polls.manage',rpc:'transition_club_poll',args:b=>{const next=choice(b.status,['open','closed','cancelled']);if(next==='open'){if(!Array.isArray(b.roster)||!b.roster.length||b.roster.length>100||!b.roster.every(uuid)||new Set(b.roster.map(x=>x.toLowerCase())).size!==b.roster.length)reject();}else if(b.roster!=null)reject();return {p_poll:checkedId(b.pollId),p_next:next,p_roster:b.roster??null};}},
 'poll-vote':{keys:['pollId','optionId'],rpc:'cast_club_poll_vote',args:b=>({p_poll:checkedId(b.pollId),p_option:checkedId(b.optionId)})},
 'my-certificates':{keys:['limit','offset'],rpc:'list_my_certificates',args:page},
 'certificate-issue':{keys:['activityId','memberId','kind'],permission:'certificates.manage',rpc:'issue_club_certificate',args:b=>({p_activity:checkedId(b.activityId),p_member:checkedId(b.memberId),p_kind:certificateKind(b.kind)})},
 'certificate-revoke':{keys:['certificateId','reason'],owner:true,rpc:'revoke_club_certificate',args:b=>({p_certificate:checkedId(b.certificateId),p_reason:checkedText(b.reason,500)})},
 'my-notifications':{keys:['limit','offset'],rpc:'list_my_notifications',args:page},
 'notification-read':{keys:['notificationId'],rpc:'mark_my_notification_read',args:b=>({p_notification:checkedId(b.notificationId)})},
 'my-announcements':{keys:['limit','offset'],rpc:'list_my_announcements',args:page},
 'announcement-create':{keys:['title','body','audience'],permission:'announcements.manage',rpc:'create_announcement_draft',args:b=>({p_title:checkedText(b.title,150),p_body:checkedText(b.body,4000),p_audience:choice(b.audience,['members','admins'])})},
 'announcement-status':{keys:['announcementId','status'],permission:'announcements.manage',rpc:'transition_announcement',args:b=>({p_id:checkedId(b.announcementId),p_next:choice(b.status,['published','archived'])})},

 'my-report':{keys:['from','until'],rpc:'get_my_report',args:range},
 'club-report':{keys:['from','until'],permission:'reports.view',rpc:'get_club_report',args:range},
 'my-history':{keys:['from','until','limit','offset'],rpc:'get_my_attendance_history',args:b=>{const limit=b.limit??50,offset=b.offset??0;if(!Number.isInteger(limit)||limit<1||limit>100||!Number.isInteger(offset)||offset<0||offset>100000)reject();return {...range(b),p_limit:limit,p_offset:offset};}},
 'my-rsvp':{keys:['activityId','response'],rpc:'set_my_rsvp',args:b=>{if(!uuid(b.activityId)||!['going','not_going','maybe'].includes(b.response))reject();return {p_activity:b.activityId,p_response:b.response};}},
 'event-csv':{keys:['activityId'],permission:'reports.export',rpc:'export_finalised_event_csv',csv:true,args:b=>{if(!uuid(b.activityId))reject();return {p_activity:b.activityId};}},
 'sheets-request':{keys:['activityId','requestId'],permission:'reports.export',rpc:'request_sheets_report',args:b=>{if(!uuid(b.activityId)||!uuid(b.requestId))reject();return {p_activity:b.activityId,p_request:b.requestId};}}
});
async function parseBody(request,maxBytes=8192){
 if(request.headers.get('content-type')?.split(';')[0].trim().toLowerCase()!=='application/json')reject(415);
 const len=request.headers.get('content-length');if(len!==null&&(!/^\d+$/.test(len)||Number(len)>maxBytes))reject(413);
 if(!request.body)reject();const reader=request.body.getReader();const chunks=[];let bytes=0;
 try{while(true){const {done,value}=await reader.read();if(done)break;bytes+=value.byteLength;if(bytes>maxBytes){await reader.cancel();reject(413);}chunks.push(Buffer.from(value));}}
 finally{reader.releaseLock();}
 try{return JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(Buffer.concat(chunks)));}catch{reject();}
}
export function createApplicationApi({origin,requireAccess,rpc}){
 const u=new URL(origin);if(u.protocol!=='https:'||u.origin!==origin||typeof requireAccess!=='function'||typeof rpc!=='function')throw Error('Invalid server configuration');
 return async function handle(request){
 try{
   if(request.method!=='POST')return json({error:'method_not_allowed'},405);
   if(request.headers.get('origin')!==origin||new URL(request.url).origin!==origin)reject(403);
   const path=new URL(request.url).pathname;const key=path.startsWith('/api/club/')?path.slice(10):'';
   if(!Object.hasOwn(routes,key))return json({error:'not_found'},404);
   const route=routes[key];const b=await parseBody(request,key==='document-save'?80000:key==='certificate-template-save'?245000:['activity-submit','activity-submit-voluntary','activity-preview'].includes(key)?131072:8192);allowed(b,route.keys);const args=route.args(b);
   const actor=await requireAccess(request.headers.get('authorization'),route.permission);
   if(!uuid(actor?.authUserId)||!uuid(actor?.sessionId)||(route.owner&&actor.role!=='super_admin'))reject(403);
   const result=await rpc(route.rpc,{p_user:actor.authUserId,p_session:actor.sessionId,...args});
   if(route.csv){if(typeof result!=='string'||Buffer.byteLength(result)>2000000)reject(502);return new Response(result,{headers:{...headers,'content-type':'text/csv; charset=utf-8','content-disposition':'attachment; filename="attendance.csv"'}});}
   return json({data:result});
 }catch(e){const status=[400,401,403,413,415,429,502,503].includes(e?.status)?e.status:500;return json({error:status>=500?'service_unavailable':'request_rejected'},status);}
 };
}
export function createReportRpc({url,serviceRoleKey,fetcher=fetch}){
 const u=new URL(url);if(u.protocol!=='https:'||u.origin+'/'!==u.href||typeof serviceRoleKey!=='string'||!serviceRoleKey||/[\r\n]/.test(serviceRoleKey))throw Error('Invalid server configuration');
 const methods=new Set(Object.values(routes).map(r=>r.rpc));
 return async(name,args)=>{if(!methods.has(name))reject(403);const response=await fetcher(u.origin+'/rest/v1/rpc/'+name,{method:'POST',redirect:'error',cache:'no-store',signal:AbortSignal.timeout(10000),headers:{apikey:serviceRoleKey,authorization:'Bearer '+serviceRoleKey,'content-type':'application/json'},body:JSON.stringify(args)});if(!response.ok){const p=await response.json().catch(()=>({}));reject(p.code==='42501'?403:p.code==='22023'?400:503);}return response.json();};
}
