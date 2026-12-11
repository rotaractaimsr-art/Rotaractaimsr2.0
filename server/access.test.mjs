import test from 'node:test';
import assert from 'node:assert/strict';
import {authorize} from './access.mjs';
const now=Date.parse('2026-11-30T00:00:00Z');
const fixture=()=>({now,member:{id:'m',auth_user_id:'u',role:'super_admin',status:'active',password_change_required:false},claims:{sub:'u',session_id:'s',aal:'aal2'},session:{session_id:'s',member_id:'m',expires_at:'2026-12-01T00:00:00Z',last_seen_at:'2026-11-30T00:00:00Z'},permissions:[],permission:'attendance.manage'});
test('owner with verified MFA',()=>assert.equal(authorize(fixture()).allowed,true));
for(const [name,change] of [
 ['no MFA',f=>f.claims.aal='aal1'],['suspended',f=>f.member.status='suspended'],['first login',f=>f.member.password_change_required=true],['revoked',f=>f.session.revoked_at='2026-11-30'],['foreign member',f=>f.claims.sub='other'],['foreign session',f=>f.session.member_id='other'],['expired',f=>f.session.expires_at='2026-11-29'],['idle',f=>f.session.last_seen_at='2026-11-29T23:00:00Z'],['ungranted admin',f=>f.member.role='admin'],['member escalation',f=>{f.member.role='member';f.permissions=['attendance.manage']}],['unknown role',f=>f.member.role='other']]){
 test(name,()=>{const f=fixture();change(f);assert.equal(authorize(f).allowed,false)});
}
test('explicit admin permission',()=>{const f=fixture();f.member.role='admin';f.permissions=['attendance.manage'];assert.equal(authorize(f).allowed,true)});
