import test from 'node:test';
import assert from 'node:assert/strict';
import {createProvisioner,ProvisionError} from './provision-account.mjs';
const input={authorization:'Bearer test',fullName:'Aravind Singh',email:'member@example.com'};
const setup=(overrides={})=>{
 const calls=[];
 const deps={
 requireAccess:async()=>({role:'super_admin',memberId:'owner',sessionId:'session'}),
 rpc:async(name,args)=>{calls.push({name,args});return 'member-id'},
 createUser:async(args)=>{calls.push({name:'provider',args});return {id:'provider-id',email:args.email}},
 ...overrides};
 return {calls,run:createProvisioner(deps)};
};
test('owner creates member with random secret and unconfirmed email',async()=>{
 const {calls,run}=setup();const r=await run(input);
 assert.equal(r.username,'aravind.singh');assert.match(r.temporaryPassword,/^Aa1![A-Za-z0-9_-]{32}$/);
 assert.equal(r.emailVerificationRequired,true);
 assert.deepEqual(calls.map(x=>x.name),['reserve_member_account','provider','link_member_account']);
 assert.equal(calls[1].args.email_confirm,false);assert.equal(calls[2].args.p_auth_user,'provider-id');
 assert.equal(calls[0].args.p_actor,'owner');
});
test('admin denied before writes',async()=>{
 const {calls,run}=setup({requireAccess:async()=>({role:'admin'})});
 await assert.rejects(()=>run(input),{status:403});assert.equal(calls.length,0);
});
test('invalid email denied before writes',async()=>{
 const {calls,run}=setup();await assert.rejects(()=>run({...input,email:'bad'}),TypeError);assert.equal(calls.length,0);
});
test('username collision retries only the reservation',async()=>{
 let count=0;const {run}=setup({rpc:async(name)=>{if(name==='reserve_member_account'&&++count===1)throw Object.assign(new Error(),{code:'23505',constraint:'members_username_key'});return 'member-id'}});
 const r=await run(input);assert.match(r.username,/^aravind\.singh\.[a-f0-9]{12}$/);assert.equal(count,2);
});
test('ambiguous reserve error does not retry',async()=>{
 let count=0;const {run}=setup({rpc:async()=>{count++;throw new Error('timeout')}});
 await assert.rejects(()=>run(input),ProvisionError);assert.equal(count,1);
});
test('provider failure leaves reservation and does not link',async()=>{
 const {calls,run}=setup({createUser:async()=>{throw new Error('provider failure')}});
 await assert.rejects(()=>run(input),ProvisionError);assert.deepEqual(calls.map(x=>x.name),['reserve_member_account']);
});
test('link failure does not retry provider',async()=>{
 let creates=0;const {run}=setup({rpc:async(name)=>{if(name==='link_member_account')throw new Error();return 'member-id'},createUser:async(args)=>{creates++;return {id:'p',email:args.email}}});
 await assert.rejects(()=>run(input),ProvisionError);assert.equal(creates,1);
});
