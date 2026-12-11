// Browser-side transport only. Authentication token comes from the live Auth client.
const operations=new Set(['activities-period','dashboard-preferences','dashboard-preferences-save','advanced-analytics','club-goals','goal-save','goal-archive','documents','document-save','document-status','recycle','record-restore','security-directory','device-bulk-review','management-list','management-members','certificate-template-list','certificate-template-read','certificate-template-save','certificate-detail','certificate-candidates','certificate-bulk-issue','activity-calendar','attendance-service-credit','activity-submit-voluntary','activity-registration-close','activity-expense','attendance-register','attendance-manual','attendance-request','attendance-requests','attendance-review','attendance-alert-review','attendance-session-close','departments','department-save','department-members','department-assignment','activity-catalogue','activity-preview','activity-submit','activities','activity-publish','attendance-finalise','workspace','owner-directory','admin-access','member-status','designation-create','designation-assign','security-centre','device-review','device-revoke','session-revoke','my-report','club-report','my-history','my-rsvp','event-csv','sheets-request','my-tasks','task-create','task-status','my-polls','poll-create','poll-status','poll-vote','my-certificates','certificate-issue','certificate-revoke','my-notifications','notification-read','my-announcements','announcement-create','announcement-status']);
export class ClubApiError extends Error {
  constructor(status){super('Club request failed');this.status=status;}
}
export function createClubClient({origin,getAccessToken,fetcher=fetch}){
 const base=new URL(origin);if(base.protocol!=='https:'||base.origin!==origin||typeof getAccessToken!=='function'||typeof fetcher!=='function')throw new Error('Invalid client configuration');
 return async function call(operation,input={}){
  if(!operations.has(operation)||!input||typeof input!=='object'||Array.isArray(input))throw new ClubApiError(400);
  const token=await getAccessToken();if(typeof token!=='string'||token.length>16000||!/^[-_A-Za-z0-9]+\.[-_A-Za-z0-9]+\.[-_A-Za-z0-9]+$/.test(token))throw new ClubApiError(401);
  const body=JSON.stringify(input);if(new TextEncoder().encode(body).length>(operation==='document-save'?80000:operation==='certificate-template-save'?245000:['activity-submit','activity-submit-voluntary','activity-preview'].includes(operation)?131072:8192))throw new ClubApiError(413);
  let response;try{response=await fetcher(base.origin+'/api/club/'+operation,{method:'POST',headers:{authorization:'Bearer '+token,'content-type':'application/json'},credentials:'omit',redirect:'error',cache:'no-store',body,signal:AbortSignal.timeout(20000)});}catch{throw new ClubApiError(503);}
  if(!response.ok)throw new ClubApiError(response.status);
  if(operation==='event-csv'){
   if(response.headers.get('content-type')?.split(';')[0].trim()!=='text/csv')throw new ClubApiError(502);
   return response.blob();
  }
  let result;try{result=await response.json();}catch{throw new ClubApiError(502);}
  if(!result||typeof result!=='object'||!Object.hasOwn(result,'data'))throw new ClubApiError(502);
  return result.data;
 };
}
