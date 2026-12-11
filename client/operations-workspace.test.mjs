import test from 'node:test';
import assert from 'node:assert/strict';
import {routes,allowedRoute,searchableTools} from '../public/live-workspace.mjs';
const profile=(role,permissions=[])=>({role,permissions});
test('management home is accessible to administrators, never members',()=>{
 assert.equal(allowedRoute(profile('super_admin'),'operations-home'),true);
 assert.equal(allowedRoute(profile('admin'),'operations-home'),true);
 assert.equal(allowedRoute(profile('member'),'operations-home'),false);
});
test('owner controls remain owner-only for delegated administrators',()=>{
 const admin=profile('admin',['members.designation','activities.manage','attendance.manage','reports.view','certificates.manage']);
 for(const key of ['admin-management','member-onboarding','owner-directory','security-centre','qr-settings','audit','recycle'])assert.equal(allowedRoute(admin,key),false,key);
 for(const key of ['live-qr','certificate-admin','club-report','activities'])assert.equal(allowedRoute(admin,key),true,key);
});
test('ungranted operational tools stay inaccessible and route keys are unique',()=>{
 for(const p of [profile('super_admin'),profile('admin'),profile('member')]){
 const keys=routes(p).map(x=>x[0]);assert.equal(keys.length,new Set(keys).size);
 if(p.role!=='super_admin')assert.equal(allowedRoute(p,'admin-management'),false);
 }
 const p=profile('admin');
 for(const key of ['live-qr','certificate-admin','club-report','tasks-admin','polls-admin','announcements-admin'])assert.equal(allowedRoute(p,key),false,key);
 assert.ok(searchableTools(p,'all','activities').some(x=>x[0]==='activities'));
});
