import test from 'node:test';
import assert from 'node:assert/strict';
import {dashboardTrendRange,trendRows} from '../public/v11-dashboard.mjs';
import {routes,allowedRoute} from '../public/live-workspace.mjs';
test('dashboard trend uses selected period and bounds all-record trend to Rotaract year',()=>{
 assert.deepEqual(dashboardTrendRange('30','2026-12-02'),{from:'2026-11-03',until:'2026-12-03'});
 assert.deepEqual(dashboardTrendRange('all','2026-12-02'),{from:'2026-07-01',until:'2026-12-03'});
 assert.deepEqual(dashboardTrendRange('year','2026-06-30'),{from:'2025-07-01',until:'2026-07-01'});
});
test('monthly table distinguishes no data from zero',()=>{
 assert.deepEqual(trendRows([{period_key:'2026-11',rate:null,present:0,late:0,absent:0,excused:0}]),[['2026-11','—','0','0','0','0']]);
 assert.deepEqual(trendRows([{period_key:'2026-12',rate:0,present:0,late:0,absent:1,excused:0}]),[['2026-12','0%','0','0','1','0']]);
});
test('club analytics are not granted by management dashboard access',()=>{
 for(const p of [{role:'member',permissions:[]},{role:'admin',permissions:['attendance.manage']}]){
 assert.equal(allowedRoute(p,'club-report'),false);assert.equal(allowedRoute(p,'advanced-analytics'),false);assert.equal(routes(p).find(r=>r[0]==='my-report')[1],'Dashboard');
 }
 assert.equal(routes({role:'admin',permissions:['reports.view']}).find(r=>r[0]==='club-report')[1],'Dashboard');
 assert.equal(routes({role:'super_admin',permissions:[]}).find(r=>r[0]==='operations-home')[1],'Management');
});
