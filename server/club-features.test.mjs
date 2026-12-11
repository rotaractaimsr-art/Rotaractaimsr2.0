import test from 'node:test';
import assert from 'node:assert/strict';
import {parseRows,columns} from './sheet-edits.mjs';
import {pushEndpoint,pushKeys} from './push.mjs';
import {validateUpload} from './private-upload.mjs';
import {recover} from './recovery.mjs';
const id='aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee';
test('sheet preview requires stable IDs, five named columns and unique rows',()=>{
 const row=[id,'Old','',' New ','West'];
 assert.equal(parseRows([columns,row])[0].newTitle,'New');
 assert.throws(()=>parseRows([columns,row,row]));assert.throws(()=>parseRows([['title'],row]));
});
test('push accepts only browser delivery providers and uses a stable public key',()=>{
 assert(pushEndpoint('https://fcm.googleapis.com/fcm/send/example'));
 assert(!pushEndpoint('https://other.example/notify'));assert(!pushEndpoint('https://fcm.googleapis.com:8080/send'));
 assert.equal(pushKeys('test').publicKey.length,87);assert.equal(pushKeys('test').publicKey,pushKeys('test').publicKey);
});
test('MP4 and WebM uploads validate their file signatures',()=>{
 const bytes=Buffer.alloc(24);bytes.write('ftyp',4);
 assert.equal(validateUpload({mime:'video/mp4',base64:bytes.toString('base64')}).mime,'video/mp4');
 assert.throws(()=>validateUpload({mime:'video/webm',base64:bytes.toString('base64')}));
});
test('recovery requires the original browser before contacting the provider',async()=>{
 await assert.rejects(recover({operation:'recovery-finish',b:{code:'test',password:'new password example'},c:{},req:new Request('https://example.org'),deny:()=>{throw Error('invalid flow');}}),/invalid flow/);
});
