import {timingSafeEqual} from 'node:crypto';
import {drainPush} from '../server/push.mjs';
export async function GET(req){
 const secret=process.env.CRON_SECRET;
 const expected=Buffer.from('Bearer '+(secret??'')),given=Buffer.from(req.headers.get('authorization')??'');
 if(!secret||given.length!==expected.length||!timingSafeEqual(given,expected))return new Response(null,{status:401});
 const rpc=async(name,data)=>{
  const key=process.env.SUPABASE_SERVICE_ROLE_KEY;
  const r=await fetch(process.env.SUPABASE_URL+'/rest/v1/rpc/'+name,{method:'POST',headers:{apikey:key,authorization:'Bearer '+key,'content-type':'application/json'},body:JSON.stringify(data),redirect:'error',signal:AbortSignal.timeout(6000)});
  if(!r.ok)throw Error('Delivery queue unavailable');return r.json();
 };
 await drainPush(rpc,process.env.AUTH_RATE_HMAC_KEY,process.env.APP_ORIGIN);
 return new Response(null,{status:204,headers:{'cache-control':'no-store'}});
}
