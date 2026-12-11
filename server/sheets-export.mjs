const uuid = v => typeof v === 'string' && /^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/i.test(v);
const id = v => typeof v === 'string' && /^[A-Za-z0-9_-]{1,200}$/.test(v);
const integer = v => Number.isSafeInteger(v) && v >= 0;
const reject = code => { throw new Error(code); };
export function buildReportBatch(jobId,s) {
  if (!uuid(jobId) || s?.schema_version!==1 || !uuid(s.activity_id) || typeof s.activity_title!=='string' || s.activity_title.length<1 || s.activity_title.length>150 || !/^\d{4}-\d{2}-\d{2}$/.test(s.activity_date_ist??'') || !Number.isFinite(Date.parse(s.finalised_at)) || !Number.isFinite(Date.parse(s.snapshot_at))) reject('INVALID_SNAPSHOT');
  const keys=['eligible','present','late','absent','excused','unmarked','approved_minutes','provisional_minutes'];
  if (!keys.every(k=>integer(s[k])) || s.eligible===0 || s.unmarked!==0 || s.present+s.late+s.absent+s.excused!==s.eligible) reject('INVALID_TOTALS');
  const title='Export_'+jobId.toLowerCase().replaceAll('-','');
  const sheetId=parseInt(jobId.replaceAll('-','').slice(0,8),16)&0x7fffffff;
  const rows=[['Metric','Value'],['Activity',s.activity_title],['Activity date (IST)',s.activity_date_ist],['Finalised at',s.finalised_at],['Snapshot at',s.snapshot_at],...keys.map(k=>[k,s[k]])];
  const values=rows.map(row=>({values:row.map(v=>({userEnteredValue:typeof v==='number'?{numberValue:v}:{stringValue:v}}))}));
  return {title,sheetId,rows,body:{requests:[{addSheet:{properties:{sheetId,title,gridProperties:{rowCount:rows.length,columnCount:2}}}},{updateCells:{start:{sheetId,rowIndex:0,columnIndex:0},rows:values,fields:'userEnteredValue'}}]}};
}
// All configuration, including the token supplier, is server-only.
export function createSheetWriter({spreadsheetId,folderId,ownerEmail,accessToken,fetcher=fetch}) {
  if (!id(spreadsheetId)||!id(folderId)||typeof ownerEmail!=='string'||!ownerEmail.includes('@')||typeof accessToken!=='function') reject('destination_invalid');
  const email=ownerEmail.toLowerCase(), base='https://sheets.googleapis.com/v4/spreadsheets/'+spreadsheetId;
  async function request(url,method='GET',body) {
    const token=await accessToken();
    if(typeof token!=='string'||!token||/[\r\n]/.test(token)) reject('authorization_failed');
    const res=await fetcher(url,{method,redirect:'error',cache:'no-store',signal:AbortSignal.timeout(15000),headers:{authorization:'Bearer '+token,'content-type':'application/json'},...(body?{body:JSON.stringify(body)}:{})});
    if(!res.ok) reject('provider_rejected');
    return res.json();
  }
  async function checkDestination(){
    const f=await request('https://www.googleapis.com/drive/v3/files/'+spreadsheetId+'?fields=id,mimeType,trashed,shared,parents,owners(emailAddress)');
    if(f.id!==spreadsheetId||f.mimeType!=='application/vnd.google-apps.spreadsheet'||f.trashed!==false||f.shared!==false||f.parents?.length!==1||f.parents[0]!==folderId||f.owners?.length!==1||f.owners[0].emailAddress?.toLowerCase()!==email) reject('destination_invalid');
  }
  return async function writeReport(jobId,snapshot){
    const batch=buildReportBatch(jobId,snapshot);
    await checkDestination();
    // Atomic add+write. A duplicate tab or sheet ID fails rather than overwriting.
    const result=await request(base+':batchUpdate','POST',batch.body);
    if(result.spreadsheetId!==spreadsheetId||result.replies?.[0]?.addSheet?.properties?.sheetId!==batch.sheetId) reject('reconcile_required');
    const values=await request(base+'/values/'+encodeURIComponent(batch.title+'!A1:B'+batch.rows.length)+'?valueRenderOption=UNFORMATTED_VALUE');
    if(JSON.stringify(values.values)!==JSON.stringify(batch.rows)) reject('reconcile_required');
    await checkDestination();
    return spreadsheetId;
  };
}
// Actor IDs must come from a verified server-side session, never a request body.
export async function runSheetsExport({rpc,writeReport,userId,sessionId,jobId,now=Date.now}){
  if(![userId,sessionId,jobId].every(uuid)) reject('INVALID_CONTEXT');
  const actor={p_user:userId,p_session:sessionId,p_job:jobId};
  const claim=await rpc('claim_sheets_report',actor);
  if(claim?.job_id!==jobId||!uuid(claim.claim_token)) reject('INVALID_CLAIM');
  const finish={...actor,p_claim:claim.claim_token};
  let sheetId;
  try {
    if(!Number.isFinite(Date.parse(claim.lease_expires_at))||Date.parse(claim.lease_expires_at)-now()<60000) reject('reconcile_required');
    sheetId=await writeReport(jobId,claim.snapshot);
    if(!id(sheetId)) reject('reconcile_required');
  } catch {
    // Even a network error may mean Google applied the write. Never auto-retry.
    await rpc('finish_sheets_report',{...finish,p_success:false,p_sheet_id:null,p_error:'reconcile_required'});
    reject('reconcile_required');
  }
  const done=await rpc('finish_sheets_report',{...finish,p_success:true,p_sheet_id:sheetId,p_error:null});
  if(done!==true) reject('reconcile_required');
  return {status:'succeeded',jobId};
}
