import {createPrivateGoogle} from './google-private.mjs';
import {createPrivateUploader} from './private-upload.mjs';
import {runPrivateUpload} from './upload-coordinator.mjs';
export async function activityMedia({operation,b,actor,rpc,limit,deny,json}){
 const args={p_user:actor.authUserId,p_session:actor.sessionId};
 if(operation==='media-limits'){
  const edit=b.photo!=null||b.video!=null;
  if(edit&&(actor.role!=='super_admin'||![b.photo,b.video].every(n=>Number.isInteger(n)&&n>0&&n<=3000000)))deny(400);
  return json({data:await rpc('club_upload_limits',{...args,p_photo:b.photo??null,p_video:b.video??null})});
 }
 if(operation==='activity-media-list')return json({data:await rpc('list_authorised_activity_media',{...args,p_activity:b.activityId})});
 if(operation==='activity-media-visibility'||operation==='activity-media-archive'){
  if(actor.role!=='super_admin')deny(403);
  const visibility=operation==='activity-media-visibility';
  return json({data:await rpc(visibility?'set_activity_media_visibility':'archive_activity_media',{...args,p_asset:b.assetId,p_reason:b.reason,...(visibility?{p_visibility:b.visibility}:{})})});
 }
 const env=process.env,config={clientId:env.GOOGLE_CLIENT_ID,clientSecret:env.GOOGLE_CLIENT_SECRET,refreshToken:env.GOOGLE_REFRESH_TOKEN,ownerEmail:env.GOOGLE_STORAGE_OWNER_EMAIL,folderId:env.GOOGLE_STORAGE_FOLDER_ID};
 const google=createPrivateGoogle(config);
 await limit('session_bootstrap',actor.authUserId);
 if(operation==='activity-media-upload'){
  if(b.targetKind!=='activity')deny(400);
  const uploader=createPrivateUploader({...config,accessToken:google.accessToken,verifyAccount:google.account});
  return json({data:await runPrivateUpload({rpc,uploader,actor,body:b})});
 }
 const asset=await rpc('get_authorised_activity_media',{...args,p_asset:b.assetId});
 const stream=await google.privateMedia(asset);
 return new Response(stream,{headers:{'cache-control':'private, no-store','content-type':asset.mime_type,'x-content-type-options':'nosniff','content-security-policy':"default-src 'none'; sandbox"}});
}
