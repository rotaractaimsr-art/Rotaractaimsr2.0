// Isolated upload primitive; caller must persist a claimed upload before using it.
import {createHash,randomBytes} from 'node:crypto';
const id=v=>typeof v==='string'&&/^[A-Za-z0-9_-]{1,200}$/.test(v);
const uuid=v=>typeof v==='string'&&/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/i.test(v);
const fail=code=>{throw new Error(code);};
export const SMALL_UPLOAD_MAX=3_000_000;
const types={'application/pdf':'pdf','image/jpeg':'jpg','image/png':'png','image/webp':'webp','video/mp4':'mp4','video/webm':'webm'};
export function validateUpload({mime,base64}){
 if(!Object.hasOwn(types,mime)||typeof base64!=='string'||base64.length>4*Math.ceil(SMALL_UPLOAD_MAX/3)||!base64.length||base64.length%4!==0||!/^[A-Za-z0-9+/]+={0,2}$/.test(base64))fail('INVALID_UPLOAD');
 const bytes=Buffer.from(base64,'base64');if(!bytes.length||bytes.length>SMALL_UPLOAD_MAX||bytes.toString('base64')!==base64)fail('INVALID_UPLOAD');
 const magic=mime==='video/mp4'?bytes.length>=16&&bytes.subarray(4,8).toString()==='ftyp':mime==='video/webm'?bytes.subarray(0,4).equals(Buffer.from([0x1a,0x45,0xdf,0xa3])):mime==='application/pdf'?bytes.subarray(0,5).equals(Buffer.from('%PDF-')):mime==='image/jpeg'?bytes.subarray(0,3).equals(Buffer.from([255,216,255])):mime==='image/png'?bytes.subarray(0,8).equals(Buffer.from([137,80,78,71,13,10,26,10])):bytes.subarray(0,4).toString()==='RIFF'&&bytes.subarray(8,12).toString()==='WEBP';
 if(!magic)fail('INVALID_UPLOAD');
 return {bytes,mime,extension:types[mime],sha256:createHash('sha256').update(bytes).digest('hex'),md5:createHash('md5').update(bytes).digest('hex')};
}
export function createPrivateUploader({folderId,ownerEmail,accessToken,verifyAccount,fetcher=fetch}){
 if(!id(folderId)||typeof ownerEmail!=='string'||!ownerEmail.includes('@')||typeof accessToken!=='function'||typeof verifyAccount!=='function')fail('UPLOAD_CONFIG');
 const owner=ownerEmail.toLowerCase(),root='https://www.googleapis.com/drive/v3/';
 async function call(url,method='GET',body,contentType){
  const token=await accessToken();if(typeof token!=='string'||!token||/[\r\n]/.test(token))fail('UPLOAD_AUTH');
  return fetcher(url,{method,body,redirect:'error',cache:'no-store',signal:AbortSignal.timeout(20000),headers:{authorization:'Bearer '+token,...(contentType?{'content-type':contentType}:{})}});
 }
 function ownedPrivate(j){return j?.trashed===false&&j.shared===false&&j.owners?.length===1&&j.owners[0].emailAddress?.toLowerCase()===owner;}
 async function reserveId(){
  await verifyAccount();
  const f=await call(root+'files/'+folderId+'?fields=id,mimeType,trashed,shared,owners(emailAddress)');
  if(!f.ok)fail('UPLOAD_FOLDER');const folder=await f.json();
  if(folder.id!==folderId||folder.mimeType!=='application/vnd.google-apps.folder'||!ownedPrivate(folder))fail('UPLOAD_FOLDER');
  const r=await call(root+'files/generateIds?count=1&space=drive');if(!r.ok)fail('UPLOAD_RESERVE');const j=await r.json();if(j.ids?.length!==1||!id(j.ids[0]))fail('UPLOAD_RESERVE');return j.ids[0];
 }
 async function verify(fileId,upload){
  const r=await call(root+'files/'+fileId+'?fields=id,mimeType,size,md5Checksum,sha256Checksum,trashed,shared,parents,owners(emailAddress)');
  if(!r.ok)fail('UPLOAD_RECONCILE');const j=await r.json();
  if(j.id!==fileId||!ownedPrivate(j)||j.parents?.length!==1||j.parents[0]!==folderId||j.mimeType!==upload.mime||j.size!==String(upload.bytes.length)||j.md5Checksum!==upload.md5||(j.sha256Checksum&&j.sha256Checksum!==upload.sha256))fail('UPLOAD_RECONCILE');return fileId;
 }
 async function write({fileId,assetId,upload}){
  if(!id(fileId)||!uuid(assetId))fail('INVALID_UPLOAD_CONTEXT');
  // Recheck folder/privacy just before writing; never trust a browser-provided folder or filename.
  await verifyAccount();const f=await call(root+'files/'+folderId+'?fields=id,mimeType,trashed,shared,owners(emailAddress)');if(!f.ok)fail('UPLOAD_FOLDER');const folder=await f.json();if(folder.id!==folderId||folder.mimeType!=='application/vnd.google-apps.folder'||!ownedPrivate(folder))fail('UPLOAD_FOLDER');
  const boundary='rotaract_'+randomBytes(24).toString('hex');
  const meta={id:fileId,name:assetId+'.'+upload.extension,parents:[folderId],mimeType:upload.mime};
  const body=Buffer.concat([Buffer.from('--'+boundary+'\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n'+JSON.stringify(meta)+'\r\n--'+boundary+'\r\nContent-Type: '+upload.mime+'\r\n\r\n'),upload.bytes,Buffer.from('\r\n--'+boundary+'--\r\n')]);
  const r=await call('https://www.googleapis.com/upload/drive/v3/files?uploadType=multipart&fields=id','POST',body,'multipart/related; boundary='+boundary);
  // A duplicate reserved ID can only be accepted if the existing object matches exactly.
  if(!r.ok&&r.status!==409)fail('UPLOAD_RECONCILE');if(r.ok&&(await r.json()).id!==fileId)fail('UPLOAD_RECONCILE');
  return verify(fileId,upload);
 }
 return Object.freeze({reserveId,write,verify});
}
