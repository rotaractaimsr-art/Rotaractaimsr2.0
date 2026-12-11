// Draft integration boundary; enable only after the database contract is installed and tested.
import {validateUpload} from './private-upload.mjs';
const uuid=v=>typeof v==='string'&&/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/i.test(v);
const fail=code=>{throw new Error(code);};
export async function runPrivateUpload({rpc,uploader,actor,body}){
 if(!actor||!uuid(actor.authUserId)||!uuid(actor.sessionId)||!body||typeof body!=='object'||Array.isArray(body)||Object.keys(body).sort().join(',')!=='base64,mime,requestId,targetId,targetKind'||!uuid(body.targetId)||!uuid(body.requestId)||!['activity','document'].includes(body.targetKind))fail('INVALID_CONTEXT');
 const upload=validateUpload(body);if(body.targetKind==='activity'&&upload.mime==='application/pdf')fail('INVALID_UPLOAD');
 const args={p_user:actor.authUserId,p_session:actor.sessionId,p_target:body.targetId,p_kind:body.targetKind,p_request:body.requestId,p_mime:upload.mime,p_bytes:upload.bytes.length,p_sha256:upload.sha256};
 // A live resource-level authorization check and persistent claim must precede provider access.
 const claim=await rpc('begin_private_upload',args);
 if(!claim||!uuid(claim.asset_id))fail('UPLOAD_CLAIM');
 if(claim.status==='succeeded')return {assetId:claim.asset_id,status:'succeeded'};
 if(claim.status!=='claimed'||!uuid(claim.claim_token))fail('UPLOAD_RECONCILE');
 const claimed={p_user:actor.authUserId,p_session:actor.sessionId,p_asset:claim.asset_id,p_claim:claim.claim_token};
 let fileId;
 try{
  fileId=await uploader.reserveId();
  // Persist the reserved ID before writing a single byte to Drive.
  if(await rpc('bind_private_upload_file',{...claimed,p_file:fileId})!==true)fail('UPLOAD_RECONCILE');
  if(await uploader.write({fileId,assetId:claim.asset_id,upload})!==fileId)fail('UPLOAD_RECONCILE');
  if(await rpc('finish_private_upload',claimed)!==true)fail('UPLOAD_RECONCILE');
  return {assetId:claim.asset_id,status:'succeeded'};
 }catch{
  // A lost response may hide a successful write. Never delete or auto-retry.
  try{await rpc('flag_private_upload_reconcile',claimed);}catch{}
  fail('UPLOAD_RECONCILE');
 }
}
