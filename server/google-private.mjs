// Server-only: credentials and approved folder must originate from trusted configuration.
const scope = 'https://www.googleapis.com/auth/drive.file';
const idOK = v => typeof v === 'string' && /^[A-Za-z0-9_-]{1,200}$/.test(v);
const secretOK = v => typeof v === 'string' && v.length > 0 && v.length <= 8192 && !/[\r\n]/.test(v);
const fail = code => { throw new Error(code); };
export function createPrivateGoogle({clientId,clientSecret,refreshToken,ownerEmail,folderId,fetcher=fetch}) {
  if (![clientId,clientSecret,refreshToken].every(secretOK) || !idOK(folderId) || typeof ownerEmail !== 'string' || !ownerEmail.includes('@')) fail('GOOGLE_CONFIG_REQUIRED');
  const email=ownerEmail.toLowerCase();
  let token='', expires=0;
  async function accessToken() {
    if(token && Date.now()<expires) return token;
    const r=await fetcher('https://oauth2.googleapis.com/token',{method:'POST',redirect:'error',signal:AbortSignal.timeout(10000),headers:{'content-type':'application/x-www-form-urlencoded'},body:new URLSearchParams({client_id:clientId,client_secret:clientSecret,refresh_token:refreshToken,grant_type:'refresh_token'})});
    if(!r.ok) fail('GOOGLE_AUTH_FAILED');
    const j=await r.json();
    if(!secretOK(j.access_token)||j.token_type?.toLowerCase()!=='bearer'||!Number.isFinite(j.expires_in)||j.expires_in<=60||j.expires_in>86400|| (j.scope!==undefined && j.scope!==scope)) fail('GOOGLE_TOKEN_INVALID');
    token=j.access_token;expires=Date.now()+(j.expires_in-60)*1000;return token;
  }
  async function request(path) {
    const r=await fetcher('https://www.googleapis.com/drive/v3/'+path,{redirect:'error',signal:AbortSignal.timeout(20000),headers:{authorization:'Bearer '+await accessToken()}});
    if(r.status===401){token='';expires=0;fail('GOOGLE_AUTH_FAILED');}
    if(!r.ok) fail('GOOGLE_REQUEST_FAILED');return r;
  }
  async function account() {
    const j=await (await request('about?fields=user(emailAddress),storageQuota(limit,usage,usageInDrive,usageInDriveTrash)')).json();
    if(j.user?.emailAddress?.toLowerCase()!==email) fail('GOOGLE_ACCOUNT_MISMATCH');
    return j.storageQuota??{};
  }
  async function privateMedia({drive_file_id,mime_type,byte_size}) {
    if(!idOK(drive_file_id)||!['application/pdf','image/jpeg','image/png','image/webp','video/mp4','video/webm'].includes(mime_type)||!Number.isSafeInteger(byte_size)||byte_size<1||byte_size>104857600) fail('MEDIA_INVALID');
    await account();
    const path='files/'+drive_file_id;
    const j=await (await request(path+'?fields=id,mimeType,size,trashed,parents,owners(emailAddress),shared')).json();
    if(j.id!==drive_file_id||j.trashed!==false||j.shared!==false||j.mimeType!==mime_type||j.size!==String(byte_size)||!Array.isArray(j.parents)||j.parents.length!==1||j.parents[0]!==folderId||!Array.isArray(j.owners)||j.owners.length!==1||j.owners[0].emailAddress?.toLowerCase()!==email) fail('MEDIA_NOT_PRIVATE');
    const r=await request(path+'?alt=media');
    if(r.headers.get('content-type')?.split(';')[0].trim()!==mime_type||r.headers.get('content-length')!==String(byte_size)||!r.body){await r.body?.cancel();fail('MEDIA_RESPONSE_INVALID');}
    // Caller must stream this only after live database authorization, with no-store headers.
    return r.body;
  }
  return Object.freeze({account,privateMedia,accessToken});
}
