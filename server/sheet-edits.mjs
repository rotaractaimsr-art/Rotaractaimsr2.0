import {createPrivateGoogle} from './google-private.mjs';
export const columns=['activity_id','current_title','current_venue','new_title','new_venue'];
export function parseRows(rows){
 if(!Array.isArray(rows)||rows.length<2||rows.length>51||JSON.stringify(rows[0])!==JSON.stringify(columns))throw Object.assign(Error('Invalid change sheet'),{status:400});
 const ids=new Set();
 return rows.slice(1).map(row=>{
  if(!Array.isArray(row)||row.length<4||row.length>5)throw Object.assign(Error('Invalid row'),{status:400});
  const [id,title,venue,newTitle,newVenue='']=row;
  if(!/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i.test(id)||ids.has(id.toLowerCase())||![title,venue,newTitle,newVenue].every(x=>typeof x==='string')||!newTitle.trim()||newTitle.length>150||title.length>150||venue.length>300||newVenue.length>300)throw Object.assign(Error('Invalid row'),{status:400});
  ids.add(id.toLowerCase());return {id,title,venue,newTitle:newTitle.trim(),newVenue:newVenue.trim()};
 });
}
export async function sheetEdits({operation,b,actor,rpc,deny}){
 if(actor.role!=='super_admin')deny(403);
 let rows=b.rows;
 if(operation==='sheet-read'){
  const env=process.env,id=env.GOOGLE_REPORT_SPREADSHEET_ID;
  if(!id||!/^[-\w]+$/.test(id))deny(503);
  const google=createPrivateGoogle({clientId:env.GOOGLE_CLIENT_ID,clientSecret:env.GOOGLE_CLIENT_SECRET,refreshToken:env.GOOGLE_REFRESH_TOKEN,ownerEmail:env.GOOGLE_STORAGE_OWNER_EMAIL,folderId:env.GOOGLE_STORAGE_FOLDER_ID});
  await google.account();
  const response=await fetch('https://sheets.googleapis.com/v4/spreadsheets/'+id+'/values/ActivityChanges!A1:E52?valueRenderOption=UNFORMATTED_VALUE',{headers:{authorization:'Bearer '+await google.accessToken()},cache:'no-store',redirect:'error',signal:AbortSignal.timeout(10000)});
  if(!response.ok)deny(503);rows=(await response.json()).values;
 }
 const changes=parseRows(rows);
 const result=await rpc('review_activity_sheet_edits',{p_user:actor.authUserId,p_session:actor.sessionId,p_rows:changes,p_apply:operation==='sheet-apply'});
 return {rows,count:result};
}
