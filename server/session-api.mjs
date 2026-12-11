// Server-only HTTP handlers. Never take the actor or session ID from the body.
const uuid=v=>typeof v==='string'&&/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/i.test(v);
const deny=(status=400)=>{throw Object.assign(new Error('Request rejected'),{status});};
const headers={'content-type':'application/json; charset=utf-8','cache-control':'no-store','x-content-type-options':'nosniff'};
const json=(data,status=200)=>new Response(JSON.stringify(data),{status,headers});
async function body(req){
 if(req.headers.get('content-type')?.split(';')[0].trim().toLowerCase()!=='application/json')deny(415);
 const len=req.headers.get('content-length');if(len!==null&&(!/^\d+$/.test(len)||Number(len)>2048))deny(413);
 if(!req.body)deny();const reader=req.body.getReader(),chunks=[];let total=0;
 try{while(true){const {done,value}=await reader.read();if(done)break;total+=value.byteLength;if(total>2048){await reader.cancel();deny(413);}chunks.push(Buffer.from(value));}}finally{reader.releaseLock();}
 let b;try{b=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(Buffer.concat(chunks)));}catch{deny();}
 if(!b||typeof b!=='object'||Array.isArray(b))deny();return b;
}
export function createSessionApi({origin,bootstrap,requireAccess,revoke}){
 const u=new URL(origin);if(u.protocol!=='https:'||u.origin!==origin||![bootstrap,requireAccess,revoke].every(v=>typeof v==='function'))throw Error('Invalid server configuration');
 return async function handle(req){try{
  if(req.method!=='POST')return json({error:'method_not_allowed'},405);
  const url=new URL(req.url);if(url.origin!==origin||req.headers.get('origin')!==origin)deny(403);
  if(!['/api/session/bootstrap','/api/session/remote-logout'].includes(url.pathname))return json({error:'not_found'},404);
  const authorization=req.headers.get('authorization');if(!authorization)deny(401);
  const b=await body(req);
  if(url.pathname==='/api/session/bootstrap'){
   if(Object.keys(b).some(k=>!['remember','label'].includes(k))||(b.remember!==undefined&&typeof b.remember!=='boolean')||(b.label!=null&&(typeof b.label!=='string'||b.label.length>120||/[\x00-\x1f\x7f]/.test(b.label))))deny();
   const result=await bootstrap({authorization,remember:b.remember??false,label:b.label??null});
   if(!uuid(result?.memberId)||!['member','admin','super_admin'].includes(result.role))deny(502);
   return json({data:{memberId:result.memberId,role:result.role}});
  }
  if(Object.keys(b).length!==1||!uuid(b.targetSessionId))deny();
  const actor=await requireAccess(authorization);if(actor?.role!=='super_admin'||!uuid(actor.memberId)||!uuid(actor.sessionId))deny(403);
  const result=await revoke({p_actor:actor.memberId,p_actor_session:actor.sessionId,p_target_session:b.targetSessionId});
  if(typeof result!=='boolean')deny(502);return json({data:{revoked:result}});
 }catch(e){const status=[400,401,403,413,415,429,502,503].includes(e?.status)?e.status:500;return json({error:status>=500?'service_unavailable':'request_rejected'},status);}};
}
export function createSessionRevoker({url,serviceRoleKey,fetcher=fetch}){
 const u=new URL(url);if(u.protocol!=='https:'||u.href!==u.origin+'/'||typeof serviceRoleKey!=='string'||!serviceRoleKey||/[\r\n]/.test(serviceRoleKey))throw Error('Invalid server configuration');
 return async args=>{if(!args||Object.keys(args).length!==3||![args.p_actor,args.p_actor_session,args.p_target_session].every(uuid))deny();
 const r=await fetcher(u.origin+'/rest/v1/rpc/revoke_member_session',{method:'POST',redirect:'error',cache:'no-store',signal:AbortSignal.timeout(10000),headers:{apikey:serviceRoleKey,authorization:'Bearer '+serviceRoleKey,'content-type':'application/json'},body:JSON.stringify(args)});
 if(!r.ok)deny(r.status===401||r.status===403?403:503);return r.json();};
}
