import {createCipheriv,createDecipheriv,hkdfSync,randomBytes} from 'node:crypto';
const name='__Host-rotaract-mfa';
const uuid=v=>typeof v==='string'&&/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/i.test(v);
const attributes='; Path=/; Secure; HttpOnly; SameSite=Strict';
export const clearRememberedCookie=()=>name+'=; Max-Age=0'+attributes;
export function createRememberedSession({serviceRoleKey,origin,now=Date.now}){
 if(typeof serviceRoleKey!=='string'||serviceRoleKey.length<32||new URL(origin).origin!==origin||!origin.startsWith('https://'))throw Error('Invalid configuration');
 const key=Buffer.from(hkdfSync('sha256',serviceRoleKey,origin,'rotaract-remembered-mfa-v1',32));
 function valid(p){return p&&uuid(p.user)&&uuid(p.session)&&typeof p.refresh==='string'&&/^[A-Za-z0-9_-]{8,1024}$/.test(p.refresh)&&Number.isSafeInteger(p.expires)&&p.expires>now()&&p.expires<=now()+43200000;}
 function seal(p){if(!valid(p))throw Error('Invalid session');const iv=randomBytes(12),cipher=createCipheriv('aes-256-gcm',key,iv);cipher.setAAD(Buffer.from(origin));const data=Buffer.concat([cipher.update(JSON.stringify(p),'utf8'),cipher.final()]);const encoded=Buffer.concat([iv,cipher.getAuthTag(),data]).toString('base64url');return name+'='+encoded+'; Max-Age='+Math.floor((p.expires-now())/1000)+attributes;}
 function open(header){try{const parts=String(header??'').split(';').map(x=>x.trim()).filter(x=>x.startsWith(name+'='));if(parts.length!==1)return null;const raw=parts[0].slice(name.length+1);if(raw.length>3000||! /^[A-Za-z0-9_-]+$/.test(raw))return null;const buf=Buffer.from(raw,'base64url');if(buf.length<29)return null;const dec=createDecipheriv('aes-256-gcm',key,buf.subarray(0,12));dec.setAAD(Buffer.from(origin));dec.setAuthTag(buf.subarray(12,28));const p=JSON.parse(Buffer.concat([dec.update(buf.subarray(28)),dec.final()]).toString('utf8'));return valid(p)?p:null;}catch{return null;}}
 return {seal,open};
}
