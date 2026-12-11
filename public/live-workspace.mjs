import * as v11 from './v11-dashboard.mjs?v=analytics1';
// Live adaptation of V11.1: original sidebar, workspace heading, hero, KPI cards and tool grid.
// No prototype script, seeded records or role switching.
const el=(t,s,c)=>{const e=document.createElement(t);if(s!=null)e.textContent=String(s);if(c)e.className=c;return e;};
const glyphs={chart:'M3 3v18h18M7 15l4-5 4 3 5-7',calendar:'M3 5h18v16H3zM7 3v4M17 3v4M3 10h18',members:'M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2M16 3a4 4 0 0 1 0 8M22 21v-2a4 4 0 0 0-4-4M9 3a4 4 0 1 0 0 8 4 4 0 0 0 0-8',shield:'M12 3 20 6v6c0 5-4 8-8 9-4-1-8-4-8-9V6zM9 12l2 2 4-4',check:'M21 12a9 9 0 1 1-18 0 9 9 0 1 1 18 0M8 12l3 3 5-6',clock:'M21 12a9 9 0 1 1-18 0 9 9 0 1 1 18 0M12 7v5l3 2',qr:'M3 3h6v6H3zM15 3h6v6h-6zM3 15h6v6H3zM15 15h3v3h3v3h-6',bell:'M18 8a6 6 0 0 0-12 0c0 7-3 7-3 9h18c0-2-3-2-3-9M10 21h4',award:'M17 8a5 5 0 1 1-10 0 5 5 0 1 1 10 0M8 12l-2 9 6-3 6 3-2-9',file:'M6 3h8l4 4v14H6zM14 3v5h4M9 12h6m-6 4h6',flag:'M4 21V4m0 1c5-5 9 5 14 0v11c-5 5-9-5-14 0',wallet:'M3 5h18v15H3zM21 10h-6a2 2 0 0 0 0 4h6',trash:'M4 7h16M9 7V4h6v3M6 7l1 14h10l1-14'};
export function icon(k){const s=document.createElementNS('http://www.w3.org/2000/svg','svg');s.setAttribute('viewBox','0 0 24 24');s.setAttribute('fill','none');s.setAttribute('stroke','currentColor');s.setAttribute('stroke-width','1.7');s.setAttribute('stroke-linecap','round');s.setAttribute('stroke-linejoin','round');s.setAttribute('aria-hidden','true');const p=document.createElementNS(s.namespaceURI,'path');p.setAttribute('d',glyphs[k]||glyphs.chart);s.append(p);return s;}
const common=[['activities','Activities','calendar'],['calendar','Calendar','calendar'],['my-notifications','Notifications','bell'],['idcard','Membership ID','members'],['my-certificates','Certificates','award'],['my-tasks','Tasks','check'],['documents','Documents','file'],['my-polls','Polls','chart'],['my-announcements','Announcements','bell'],['my-history','Attendance history','clock'],['attendance-requests','My attendance requests','file'],['my-device','My device','shield'],['qr-scan','Scan attendance QR','qr']];
const owner=[['owner-panel','Control panel','shield'],['tasks-admin','Manage tasks','check'],['polls-admin','Manage polls','chart'],['announcements-admin','Manage announcements','bell'],['certificate-templates','Certificate templates','award'],['certificate-admin','Manage certificates','award'],['sample-data','Sample data','file'],['owner-directory','Members','members'],['member-onboarding','Member onboarding','members'],['departments','Departments','members'],['admin-management','Admin management','shield'],['security-centre','Security Centre','shield'],['live-qr','Live QR','qr'],['qr-settings','Attendance settings','flag'],['settings','Settings','flag'],['audit','Audit history','clock'],['recycle','Recycle bin','trash']];
const pending=new Set();
export function routes(profile){const r=profile.role,canReport=r==='super_admin'||(r==='admin'&&profile.permissions?.includes('reports.view'));return [...(r==='super_admin'||r==='admin'?[['operations-home','Management','shield']]:[]),...(canReport?[['club-report','Dashboard','chart'],['advanced-analytics','Advanced analytics','chart'],['club-goals','Club goals','flag']]:[]),...(r==='super_admin'?owner:r==='admin'&&profile.permissions?.includes('attendance.manage')?[['live-qr','Live QR','qr']]:[]),...(r==='admin'&&profile.permissions?.includes('certificates.manage')?[['certificate-admin','Manage certificates','award']]:[]),...(r==='admin'?[['tasks','check'],['polls','chart'],['announcements','bell']].filter(([k])=>profile.permissions?.includes(k+'.manage')).map(([k,i])=>[k+'-admin','Manage '+k,i]):[]),...(r==='admin'?[['settings','Settings','flag']]:[]),['my-report',canReport?'My portal':'Dashboard','check'],...common,['all-tools','All tools','chart']];}
export function routeLabel(profile,key){return routes(profile).find(x=>x[0]===key)?.[1]||'Workspace';}
export function allowedRoute(profile,key){return routes(profile).some(x=>x[0]===key);}
function link(key,label,kind,go){const a=el('a');a.href='#'+key;a.append(icon(kind),el('span',label));a.onclick=e=>{e.preventDefault();if(a.getAttribute('aria-current')!=='page')go(key);};return a;}
export function navigation(nav,profile,go){
 nav.replaceChildren();const list=routes(profile),member=profile.role==='member';
 const home=list.some(x=>x[0]==='club-report')?'club-report':'my-report';
 const primary=[home,'activities',list.some(x=>x[0]==='live-qr')?'live-qr':'qr-scan','my-notifications','all-tools'];
 const desktop=member?['my-report','activities','qr-scan','my-history','my-certificates','my-notifications','all-tools']:[home,'activities',primary[2],'operations-home','owner-directory','my-notifications','settings','all-tools'];
 for(const key of desktop){const item=list.find(x=>x[0]===key);if(!item)continue;const [,label,kind]=item;const a=link(key,key==='all-tools'?'All tools':label,kind,go);a.dataset.route=key;a.className='workspace-nav';if(primary.includes(key))a.classList.add('mobile-primary');nav.append(a);}
}
export function heading(root,profile,title,subtitle){const top=el('div',null,'workspace-top');const line=el('div',null,'quicklinks');const toggle=el('button','☰','navtoggle');toggle.type='button';toggle.setAttribute('aria-label','Toggle sidebar');toggle.onclick=()=>document.body.classList.toggle('compact');line.append(toggle,el('span',profile.role==='super_admin'?'SUPER ADMIN WORKSPACE':profile.role==='admin'?'ADMIN WORKSPACE':'MEMBER WORKSPACE','eyebrow'));top.append(line,el('span',profile.full_name,'workspace-identity'));root.append(top);const h=el('div',null,'dhead'),body=el('div');body.append(el('div','Rotaract Club / '+title,'eyebrow'),el('h2',title),el('p',subtitle));h.append(body);root.append(h);return h;}
function panel(root,title,sub){const s=el('section',null,'c panel');const h=el('div',null,'panel-head'),v=el('div');v.append(el('h3',title),el('small',sub));h.append(v);s.append(h);root.append(s);return s;}
const num=v=>typeof v==='number'&&Number.isFinite(v)?v:null;
const fmt=v=>num(v)===null?'—':v.toLocaleString('en-IN',{maximumFractionDigits:2});
const pct=v=>num(v)===null?'—':fmt(v)+'%';
const money=v=>typeof v==='string'&&/^-?\d+$/.test(v)?'₹'+(Number(v)/100).toLocaleString('en-IN',{maximumFractionDigits:2}):'—';
function kpi(root,label,value,note,kind){const c=el('div',null,'c kpi'),top=el('div',null,'kpi-top'),i=el('span',null,'kpi-icon');i.append(icon(kind));top.append(el('span',label,'klabel'),i);c.append(top,el('b',value,'value'),el('small',note));root.append(c);}
function empty(root,msg){root.append(el('div',msg,'empty-chart'));}
const periodPrefs=new WeakMap();
export async function dashboard(root,profile,key,client,go,isCurrent){const club=key==='club-report',h=heading(root,profile,club?'Club overview':profile.role==='admin'?'Admin dashboard':'My portal',club?'Understand participation, service and activity performance.':'Your participation, service and club updates.');const period=el('select');period.setAttribute('aria-label','Dashboard report period');for(const [v,l] of [['all','All records'],['30','Last 30 days'],['90','Last 90 days'],['year','Rotaract year']]){const o=el('option',l);o.value=v;period.append(o);}const choices=periodPrefs.get(profile)??{};period.value=choices[key]??'all';period.onchange=()=>{choices[key]=period.value;periodPrefs.set(profile,choices);go(key);};h.append(period);
 const widgets=el('div');let report=null;const redraw=()=>{if(!report||!isCurrent())return;widgets.replaceChildren();const inner=el('div');widgets.append(inner);v11.intelligence(inner,profile,client,go,isCurrent,report,club,period.value);};v11.dashboardTools(root,profile,client,go,isCurrent,routes(profile),q=>searchableTools(profile,'all',q),redraw);const hero=el('section',null,'c hero-glass'),body=el('div');body.append(el('span','Club records','hero-status'),el('h3',club?'Small actions. Collective impact.':'Your Rotaract journey.'),el('p','Finalised and provisional attendance remain separate. Summary metrics follow the selected period; calendar and annual goals have their own labelled time ranges.'));const quick=el('div',null,'quicklinks');if(profile.role==='super_admin'||profile.role==='admin'&&profile.permissions.includes('activities.manage')){
  const create=el('button','Create activity','p');create.type='button';
  create.onclick=()=>go('activities',0,'create');quick.append(create);
 }
 if(profile.role!=='member')quick.append(link('operations-home','Management','shield',go));if(allowedRoute(profile,'live-qr'))quick.append(link('live-qr','Live attendance','qr',go));quick.append(link('my-history','My attendance','clock',go));body.append(quick);hero.append(body);const rings=el('div',null,'hero-rings');hero.append(rings);root.append(hero);const loading=el('p','Loading live metrics…');root.append(loading);
 try{const [r]=await Promise.all([client(key,v11.periodRange(period.value)),v11.loadPreferences(profile,client,isCurrent)]);if(!isCurrent())return;if(!r||typeof r!=='object'||Array.isArray(r))throw Error('Invalid report');loading.remove();report=r;rings.append(v11.ring(r.attendance_rate_pct,'Attendance rate','Finalised slots','var(--a1)'),v11.ring(r.participation_pct,'Participation','Eligible roster','var(--a3)'));const grid=el('div',null,'kpis');root.append(grid);if(club)kpi(grid,'Active members',fmt(r.active_members),'Current club directory','members');kpi(grid,'Activities',fmt(r.activity_count),fmt(r.finalised_activity_count)+' finalised','calendar');kpi(grid,'Attendance rate',pct(r.attendance_rate_pct),'Finalised present / late / absent','check');kpi(grid,'Approved service hours',fmt(num(r.approved_minutes)===null?null:r.approved_minutes/60)+' h','Finalised credited minutes','clock');kpi(grid,'Upcoming activities',fmt(r.upcoming_activity_count),'Published activities in report','flag');kpi(grid,'Member participation',pct(r.participation_pct),'Eligible finalised roster','chart');if(club)kpi(grid,'Activity expenses',money(r.actual_budget_paise),money(r.planned_budget_paise)+' planned','wallet');kpi(grid,'QR attendance',fmt(r.qr_attended),fmt(r.manual_attended)+' manual · '+fmt(r.fallback_attended)+' fallback','qr');root.append(widgets);redraw();if(!r.activity_count)empty(root,'No activity records in this period.');}
 catch{if(isCurrent())loading.textContent='Live metrics could not be loaded. Check your permissions or sign in again.';}
}
const searchAliases=Object.freeze({
 'owner-panel':'administration control manage settings',
 'owner-directory':'members accounts suspend reactivate designation profile',
 'member-onboarding':'create account import csv onboarding temporary password',
 'admin-management':'permissions administrator access roles promote revoke',
 'departments':'department head designations membership assignment',
 'security-centre':'security device passkey registration approval requests sessions remote logout alerts fingerprint two factor authentication',
 'my-device':'device passkey enrolment registration fingerprint screen lock',
 'qr-settings':'attendance settings qr expiry rotation duration location radius geofence',
 'live-qr':'attendance qr session check in check out scanner',
 'qr-scan':'scan attendance check in check out passkey location',
 'certificate-templates':'certificate design template branding logo background signatures font colours',
 'certificate-admin':'certificate issue verify revoke bulk recognition',
 'tasks-admin':'task assignment cancellation management',
 'polls-admin':'poll vote voter roster results',
 'announcements-admin':'announcement publishing communication archive',
 'activities':'activity event participant roster attendance finalisation expenses rsvp',
 'calendar':'schedule dates activities',
 'my-history':'attendance history service hours',
 'attendance-requests':'correction absence manual fallback request',
 'club-report':'analytics statistics reports budget metrics',
 'advanced-analytics':'department analytics monthly attendance service hours budget reports trend statistics',
 'club-goals':'targets goals performance milestones service hours attendance',
 'audit':'audit logs history security actions',
 'recycle':'deleted archived restore recovery',
 'documents':'documents files storage',
 'settings':'settings preferences configuration',
 'storage-management':'google drive sheets quota storage integration usage',
 'sample-data':'demo practice training sample clear',
 'my-report':'personal dashboard profile',
 'my-notifications':'notifications alerts updates'
});
const searchWords=v=>String(v??'').toLowerCase().normalize('NFKD').replace(/[\u0300-\u036f]/g,'').replace(/[^a-z0-9]+/g,' ').trim().split(/\s+/).filter(Boolean);
export function searchableTools(profile,scope='all',query=''){
 const admin=profile.role==='super_admin'||profile.role==='admin';
 const permitted=routes(profile);
 const candidates=scope==='owner'&&profile.role==='super_admin'?permitted.filter(x=>(owner.some(o=>o[0]===x[0])||['advanced-analytics','club-goals','documents'].includes(x[0]))&&x[0]!=='owner-panel'):permitted.filter(x=>!['all-tools','operations-home','my-report','club-report'].includes(x[0]));
 const base=scope==='settings'?candidates.filter(x=>!['settings','owner-panel'].includes(x[0])):candidates;
 if(!admin&&scope!=='all')return [];
 const words=searchWords(query).slice(0,20);
 return base.filter(([key,label])=>{const hay=searchWords(key+' '+label+' '+(searchAliases[key]||'')).join(' ');return words.every(w=>hay.includes(w));});
}
export function tools(root,profile,go,scope='all'){
 const isOwner=scope==='owner',isSettings=scope==='settings',admin=profile.role==='super_admin'||profile.role==='admin';
 heading(root,profile,isOwner?'Super Admin control panel':isSettings?'Settings':'Club tools',isOwner?'Manage accounts, permissions, security and club operations.':isSettings?'Find the tools and settings available to your account.':'Open your available club modules.');
 const grid=el('div',null,'activity-grid'),status=el('p','','tool-search-status');
 let query='';
 const groups=[
  ['Activities & attendance',['activities','calendar','qr-scan','live-qr','qr-settings','attendance-requests','my-history','my-device']],
  ['People & accounts',['idcard','departments','owner-directory','admin-management','member-onboarding','security-centre']],
  ['Club communications',['my-announcements','my-notifications','my-tasks','my-polls','tasks-admin','polls-admin','announcements-admin']],
  ['Certificates & documents',['documents','my-certificates','certificate-admin','certificate-templates']]
 ];
 function draw(){
  grid.replaceChildren();
  const list=searchableTools(profile,scope,query);
  status.textContent=query.trim()?list.length+' matching tools':list.length+' available tools';
  const grouped=new Map();
  for(const [key,label,kind] of list){
   const name=groups.find(([,keys])=>keys.includes(key))?.[0]??'Reports & administration';
   if(!grouped.has(name))grouped.set(name,[]);
   grouped.get(name).push(link(key,label,kind,go));
  }
  for(const [name,items] of grouped){
   const group=el('details',null,'tool-group');
   group.open=!isSettings||Boolean(query.trim());
   const summary=el('summary',name);
   const links=el('div',null,'workspace-actions');
   links.append(...items);group.append(summary,links);grid.append(group);
  }
  if(!list.length)grid.append(el('p','No matching tools. Try another search.'));
 }
 {const box=el('section',null,'c tool-search-panel'),form=el('form',null,'tool-search-form');form.setAttribute('role','search');const field=el('label',isSettings?'Search settings & tools':'Search tools','tool-search-label'),input=el('input');input.type='search';input.placeholder='Search security, QR, certificates…';input.maxLength=100;input.autocomplete='off';input.setAttribute('aria-label','Search settings and tools');const clear=el('button','Clear');clear.type='button';clear.hidden=true;field.append(input);form.append(field,clear);form.onsubmit=e=>e.preventDefault();input.oninput=()=>{query=input.value;clear.hidden=!query;draw();};clear.onclick=()=>{input.value='';query='';clear.hidden=true;draw();input.focus();};box.append(form);if(isSettings){const theme=el('button','Switch light / dark theme');theme.type='button';theme.onclick=()=>document.documentElement.dataset.theme=document.documentElement.dataset.theme==='dark'?'light':'dark';box.append(theme);}status.setAttribute('role','status');box.append(status);root.append(box);}
 root.append(grid);draw();
}
// The management landing page is intentionally local UI only. Every destination
// remains filtered by the existing route policy and every write by the server.
export function operationsHome(root,profile,go){
 if(!['super_admin','admin'].includes(profile.role))return;
 const isOwner=profile.role==='super_admin', permitted=routes(profile);
 const can=key=>isOwner||profile.permissions?.includes(key);
 heading(root,profile,isOwner?'Super Admin management':'Admin management',isOwner?'Manage the club from one workspace.':'Manage the club operations assigned to you.');
 const quick=el('section',null,'c correction-quick');quick.append(el('h3','Quick actions'));
 const actions=el('div',null,'correction-actions');
 const addAction=(label,key,kind,focus=null)=>{if(!allowedRoute(profile,key))return;const b=el('button',null,'p');b.type='button';b.append(icon(kind),el('span',label));b.onclick=()=>go(key,0,focus);actions.append(b);};
 if(can('activities.manage'))addAction('Create activity','activities','calendar','create');
 if(isOwner)addAction('Add member','member-onboarding','members');
 if(can('attendance.manage'))addAction('Start QR attendance','live-qr','qr');
 if(can('attendance.review')||can('alerts.review'))addAction('Review attendance','activities','check');
 if(isOwner)addAction('Manage admin access','admin-management','shield');
 if(can('reports.view'))addAction('View club analytics','club-report','chart');
 if(can('certificates.manage'))addAction('Issue certificates','certificate-admin','award');
 if(!actions.children.length)quick.append(el('p','No operational permissions have been assigned yet. Your personal tools are available below.'));
 else quick.append(actions);
 root.append(quick);
 const groups=[
 ['Activities & attendance',[['activities','Activities and registers','calendar'],['live-qr','Live QR sessions','qr'],['calendar','Activity calendar','calendar'],['qr-settings','Attendance settings','flag']]],
 ['Members & administration',[['owner-directory','Member directory','members'],['member-onboarding','Add or import members','members'],['departments','Departments','members'],['admin-management','Admin permissions','shield']]],
 ['Club communications',[['tasks-admin','Manage tasks','check'],['polls-admin','Manage polls','chart'],['announcements-admin','Manage announcements','bell']]],
 ['Certificates & records',[['certificate-admin','Manage certificates','award'],['certificate-templates','Certificate templates','award'],['documents','Documents','file']]],
 ['Reports & goals',[['club-report','Club reports','chart'],['advanced-analytics','Advanced analytics','chart'],['club-goals','Club goals','flag']]],
 ['Settings & security',[['settings','Settings','flag'],['security-centre','Security centre','shield'],['audit','Audit history','clock'],['recycle','Recycle bin','trash']]],
 ['Personal tools',[['my-report','My portal','check'],['qr-scan','Mark my attendance','qr'],['my-history','My attendance','clock'],['attendance-requests','My attendance requests','file'],['idcard','Membership ID','members'],['my-certificates','My certificates','award'],['my-notifications','Notifications','bell'],['my-tasks','My tasks','check'],['my-polls','My polls','chart'],['my-announcements','Announcements','bell'],['my-device','My device','shield']]],
 ['Training',[['sample-data','Sample data','file']]]
 ];
 const grid=el('div',null,'correction-groups');
 for(const [title,items] of groups){
 const allowed=items.filter(([key])=>permitted.some(x=>x[0]===key));if(!allowed.length)continue;
 const group=el('section',null,'c correction-group');group.append(el('h3',title));const links=el('div',null,'correction-links');for(const [key,label,kind] of allowed)links.append(link(key,label,kind,go));group.append(links);grid.append(group);
 }
 root.append(grid);
 if(!isOwner&&can('members.designation')){const note=el('section',null,'c correction-note');note.append(el('h3','Designation assignment'),el('p','Your designation grant is recorded, but delegated assignment is not yet available. Super Admin can assign designations until the secure delegated workflow is corrected.'));root.append(note);}
}
export function placeholder(root,profile,key,go){heading(root,profile,routeLabel(profile,key),'This module belongs to the approved V11.1 workspace.');const p=panel(root,'Integration pending','Not yet available in the live application');p.append(el('p','This module has not been connected to the production-ready workflow. No sample data or simulated actions are shown.'),link('all-tools','Back to club tools','chart',go));}
export function isPending(key){return pending.has(key);}
const permissionLabels={'activities.manage':'Manage activities','attendance.manage':'Manage attendance','attendance.review':'Review corrections','members.designation':'Assign designations','reports.view':'View reports','reports.export':'Export reports','media.upload':'Upload media','tasks.manage':'Manage tasks','polls.manage':'Manage polls','documents.manage':'Manage documents','announcements.manage':'Manage announcements','certificates.manage':'Manage certificates','alerts.review':'Review alerts'};
export async function directory(root,profile,key,client,go,isCurrent,offset=0){const admin=key==='admin-management';heading(root,profile,admin?'Admin management':'Member management',admin?'Control individual administrator permissions.':'Manage real members and designations.');const hub=el('div',null,'correction-actions');for(const [target,label,kind] of [['owner-directory','Members','members'],['member-onboarding','Add or import members','members'],['admin-management','Admin permissions','shield'],['departments','Departments','members']]){if(target===key||!allowedRoute(profile,target))continue;const b=el('button',null,target==='member-onboarding'?'p':undefined);b.type='button';b.append(icon(kind),el('span',label));b.onclick=()=>go(target);hub.append(b);}root.append(hub);const box=panel(root,admin?'Administrators':'Member directory','Live database records'),status=el('p','Loading…');box.append(status);
 try{const data=await client('owner-directory',{limit:50,offset});if(!isCurrent())return;if(!Array.isArray(data?.members)||!Array.isArray(data?.designations))throw Error('Invalid directory');status.remove();const reload=()=>go(key,offset);const showError=(msg)=>{if(isCurrent())status2.textContent=msg;};const status2=el('p','');status2.setAttribute('role','status');box.append(status2);
 const action=(item,label,op,args,reasonRequired)=>{const b=el('button',label);b.type='button';b.onclick=()=>{const f=el('form',null,'form8');const text=el('p','Confirm '+label.toLowerCase()+'? Existing sessions may be revoked.');f.append(text);let reason;if(reasonRequired){const l=el('label','Reason','field8');reason=el('textarea');reason.required=true;reason.maxLength=500;l.append(reason);f.append(l);}const ok=el('button','Confirm','p');ok.type='submit';const cancel=el('button','Cancel');cancel.type='button';cancel.onclick=()=>f.remove();f.append(ok,cancel);item.append(f);b.disabled=true;cancel.addEventListener('click',()=>{b.disabled=false;});f.onsubmit=async e=>{e.preventDefault();if(!isCurrent()||reason&&!reason.value.trim())return;ok.disabled=true;try{await client(op,{...args,...(reason?{reason:reason.value.trim()}: {})});if(isCurrent())reload();}catch{showError('Action rejected. Check the member state and your session.');ok.disabled=false;}};};item.append(b);};
 if(!admin){const f=el('form',null,'form8'),l=el('label','New designation','field8'),input=el('input');input.required=true;input.maxLength=100;l.append(input);const b=el('button','Add designation','p');b.type='submit';f.append(l,b);f.onsubmit=async e=>{e.preventDefault();if(!input.value.trim())return;b.disabled=true;try{await client('designation-create',{name:input.value.trim()});if(isCurrent())reload();}catch{showError('Designation could not be added.');b.disabled=false;}};const designation=el('details',null,'tool-group');designation.append(el('summary','Manage designations'),f);box.append(designation);}
 const members=admin?data.members.filter(m=>m.role!=='super_admin'&&m.status==='active'&&!m.password_change_required):data.members;
 if(!members.length)empty(box,admin?'No eligible members or administrators on this page.':'No member records on this page.');
 const search=el('input'),memberGrid=el('div',null,'v11-directory-grid'),entries=[];search.type='search';search.placeholder='Search members on this page';search.setAttribute('aria-label','Search members');box.append(search,memberGrid);search.oninput=()=>{const q=search.value.trim().toLowerCase();for(const {m,item} of entries)item.hidden=![m.full_name,m.username,m.designation].filter(Boolean).join(' ').toLowerCase().includes(q);};for(const m of members){const item=el('article',null,'security-item v11-member-card'),identity=el('div',null,'v11-member-identity'),avatar=el('span',String(m.full_name||'?').split(/\s+/).filter(Boolean).slice(0,2).map(x=>x[0]).join('').toUpperCase(),'avatar');const details=el('div');details.append(el('h3',m.full_name),el('p',m.username+' · '+m.role.replaceAll('_',' ')),el('small',m.designation||'No designation assigned'));identity.append(avatar,details);item.append(identity,el('span',m.status,'v11-state v11-state-'+m.status));entries.push({m,item});memberGrid.append(item);
 if(admin){const f=el('form',null,'form8');const grid=el('div',null,'permission8');const selected=[];for(const [k,label] of Object.entries(permissionLabels)){const l=el('label'),check=el('input');check.type='checkbox';check.checked=Array.isArray(m.permissions)&&m.permissions.includes(k);l.append(check,document.createTextNode(' '+label));selected.push([k,check]);grid.append(l);}const l=el('label','Reason for permission change','field8'),reason=el('textarea');reason.required=true;reason.maxLength=500;l.append(reason);const save=el('button',m.role==='admin'?'Save permissions':'Grant admin access','p');save.type='submit';f.append(grid,l,save);f.onsubmit=async e=>{e.preventDefault();if(!reason.value.trim()||!isCurrent())return;save.disabled=true;try{await client('admin-access',{memberId:m.id,makeAdmin:true,permissions:selected.filter(([,c])=>c.checked).map(([k])=>k),reason:reason.value.trim()});if(isCurrent())reload();}catch{showError('Permission change rejected.');save.disabled=false;}};const access=el('details',null,'tool-group');access.append(el('summary',m.role==='admin'?'Edit permissions':'Grant administrator access'),f);item.append(access);if(m.role==='admin')action(item,'Remove admin access','admin-access',{memberId:m.id,makeAdmin:false,permissions:[]},true);}
 else if(m.status==='active'){const f=el('form',null,'form8'),l=el('label','Designation','field8'),select=el('select');const none=el('option','No designation');none.value='';select.append(none);for(const d of data.designations){const o=el('option',d.name);o.value=d.id;select.append(o);}select.value=m.designation_id||'';l.append(select);const b=el('button','Confirm designation');b.type='submit';f.append(l,b);f.onsubmit=async e=>{e.preventDefault();b.disabled=true;try{await client('designation-assign',{memberId:m.id,designationId:select.value||null});if(isCurrent())reload();}catch{showError('Designation update rejected.');b.disabled=false;}};item.append(f);if(m.role!=='super_admin'&&!m.password_change_required)action(item,'Suspend account','member-status',{memberId:m.id,active:false},true);}
 else if(m.role!=='super_admin'&&m.status==='suspended'&&!m.password_change_required)action(item,'Reactivate account','member-status',{memberId:m.id,active:true},true);}
 const page=el('div',null,'secure-row'),prev=el('button','Previous'),next=el('button','Next');prev.disabled=offset===0;next.disabled=data.members.length<50;prev.onclick=()=>go(key,Math.max(0,offset-50));next.onclick=()=>go(key,offset+50);page.append(prev,el('span','Page '+(offset/50+1)),next);box.append(page);
 }catch{if(isCurrent())status.textContent='The directory could not be loaded.';}
}
