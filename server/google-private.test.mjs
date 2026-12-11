import test from 'node:test';
import assert from 'node:assert/strict';
import {createPrivateGoogle} from './google-private.mjs';
const config={clientId:'dummy-client',clientSecret:'dummy-secret',refreshToken:'dummy-refresh',ownerEmail:'owner@example.test',folderId:'folder1'};
const asset={drive_file_id:'file1',mime_type:'image/png',byte_size:3};
const metadata={id:'file1',mimeType:'image/png',size:'3',trashed:false,shared:false,parents:['folder1'],owners:[{emailAddress:'owner@example.test'}]};
function fixture({meta=metadata,owner=config.ownerEmail,token={},bodyHeaders={'content-type':'image/png','content-length':'3'}}={}){
 const calls=[];const fetcher=async(url,o)=>{calls.push(url);assert.equal(o.redirect,'error');if(url==='https://oauth2.googleapis.com/token'){assert.equal(o.body.get('grant_type'),'refresh_token');return Response.json({access_token:'dummy-access',token_type:'Bearer',expires_in:3600,...token});}assert.equal(o.headers.authorization,'Bearer dummy-access');if(url.includes('/about?'))return Response.json({user:{emailAddress:owner},storageQuota:{usage:'100',limit:'1000'}});if(url.endsWith('?alt=media'))return new Response(new Uint8Array([1,2,3]),{headers:bodyHeaders});return Response.json(meta);};return {client:createPrivateGoogle({...config,fetcher}),calls};
}
test('missing configuration denied',()=>assert.throws(()=>createPrivateGoogle({...config,refreshToken:''}),/CONFIG/));
test('quota and token reuse',async()=>{const {client,calls}=fixture();assert.equal((await client.account()).usage,'100');await client.account();assert.equal(calls.filter(x=>x.includes('/token')).length,1);});
test('wrong owner denied',async()=>{const {client}=fixture({owner:'other@example.test'});await assert.rejects(client.account(),/ACCOUNT_MISMATCH/);});
test('invalid token scope denied',async()=>{const {client}=fixture({token:{scope:'https://www.googleapis.com/auth/drive'}});await assert.rejects(client.account(),/TOKEN_INVALID/);});
test('private matched media returned',async()=>{const {client}=fixture();assert.deepEqual([...new Uint8Array(await new Response(await client.privateMedia(asset)).arrayBuffer())],[1,2,3]);});
test('public, wrong folder, wrong owner, trash and size denied',async()=>{for(const change of [{shared:true},{parents:['other']},{owners:[{emailAddress:'other@example.test'}]},{trashed:true},{size:'4'}]){const {client,calls}=fixture({meta:{...metadata,...change}});await assert.rejects(client.privateMedia(asset),/NOT_PRIVATE/);assert(!calls.some(x=>x.endsWith('?alt=media')));}});
test('invalid provider ID blocked before request',async()=>{const {client,calls}=fixture();await assert.rejects(client.privateMedia({...asset,drive_file_id:'../evil'}),/MEDIA_INVALID/);assert.equal(calls.length,0);});
test('mismatched response content denied',async()=>{const {client}=fixture({bodyHeaders:{'content-type':'text/html','content-length':'3'}});await assert.rejects(client.privateMedia(asset),/RESPONSE_INVALID/);});
