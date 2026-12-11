import test from 'node:test';
import assert from 'node:assert/strict';
import {authorize} from './access.mjs';
const now=Date.now();
function decide(accountRole,workspaceRole,permission,aal='aal2'){
 return authorize({member:{id:'m',auth_user_id:'u',status:'active',password_change_required:false,role:accountRole},
  session:{member_id:'m',session_id:'s',workspace_role:workspaceRole,expires_at:new Date(now+60000),last_seen_at:new Date(now)},
  claims:{sub:'u',session_id:'s',aal},permission,now});
}
test('switching preserves owner MFA and restricts permissions to the session role',()=>{
 assert.equal(decide('super_admin','admin','reports.view').role,'admin');
 assert.equal(decide('super_admin','admin','activities.manage').role,'admin');
 assert.equal(decide('super_admin','member','activities.manage').allowed,false);
 assert.equal(decide('admin',null,'activities.manage').allowed,false);
 assert.equal(decide('super_admin','admin','attendance.manage').allowed,false);
 assert.equal(decide('super_admin','member','reports.view').allowed,false);
 assert.equal(decide('super_admin','member',null,'aal1').allowed,false);
 assert.equal(decide('super_admin',null,'attendance.manage').role,'super_admin');
});
test('ordinary accounts cannot gain a role from a workspace selection',()=>{
 assert.equal(decide('member','admin','reports.view').allowed,false);
 assert.equal(decide('admin','super_admin','reports.view').allowed,false);
});
