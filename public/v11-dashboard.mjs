import {renderMatrix} from './v11-matrix.mjs';
// V11.1 visual components; only authorized live data, no prototype state or role switching.
const e=(tag,text,cls)=>{const n=document.createElement(tag);if(text!=null)n.textContent=String(text);if(cls)n.className=cls;return n;};
const svg=(tag,attrs)=>{const n=document.createElementNS('http://www.w3.org/2000/svg',tag);for(const [k,v] of Object.entries(attrs))n.setAttribute(k,String(v));return n;};
const numeric=v=>typeof v==='number'&&Number.isFinite(v)?v:null;
const fmt=v=>numeric(v)===null?'—':v.toLocaleString('en-IN',{maximumFractionDigits:1});
const pct=v=>numeric(v)===null?'—':fmt(v)+'%';
const cap=v=>Math.max(0,Math.min(100,numeric(v)??0));
const btn=(text,fn,cls)=>{const n=e('button',text,cls);n.type='button';n.onclick=fn;return n;};
const panel=(root,title,sub,span='span6')=>{const n=e('section',null,'c panel '+span),h=e('div',null,'panel-head'),b=e('div');b.append(e('h3',title),e('small',sub));h.append(b);n.append(h);root.append(n);return n;};
const message=(root,text)=>root.append(e('p',text,'empty-chart'));
export function dateKey(value){const p=new Intl.DateTimeFormat('en-CA',{timeZone:'Asia/Kolkata',year:'numeric',month:'2-digit',day:'2-digit'}).formatToParts(new Date(value));return ['year','month','day'].map(k=>p.find(x=>x.type===k).value).join('-');}
const shift=(day,n)=>new Date(Date.parse(day+'T00:00:00Z')+n*86400000).toISOString().slice(0,10);
export function heatDays(items,today,days=91){if(!Array.isArray(items))throw Error('Calendar missing');const start=shift(today,1-days);return Array.from({length:days},(_,i)=>{const date=shift(start,i);const matches=items.filter(a=>a.status!=='cancelled'&&dateKey(a.starts_at)<=date&&dateKey(a.ends_at)>=date);return {date,count:matches.length};});}
export function distribution(r){const values=[r.present,r.late,r.absent,r.excused,r.unmarked_finalised];if(values.some(v=>numeric(v)===null||v<0))return null;return {values,total:values.reduce((a,b)=>a+b,0)};}
export function quickKeys(profile,permitted){const order=profile.role==='member'?['qr-scan','activities','my-history','my-certificates']:['live-qr','activities','owner-directory','club-goals','advanced-analytics'];return order.filter(k=>permitted.some(x=>x[0]===k));}
export function searchMatches(query,activities,members,owner){const q=query.toLowerCase().trim().split(/\s+/).filter(Boolean);if(!q.length)return [];const match=x=>q.every(w=>x.toLowerCase().includes(w));return [...activities.filter(a=>match([a.title,a.category,a.venue].filter(Boolean).join(' '))).map(a=>({label:a.title,sub:'Activity · '+(a.category||'Club event'),route:'activities',id:a.id})),...(owner?members.filter(m=>match([m.full_name,m.designation].filter(Boolean).join(' '))).map(m=>({label:m.full_name,sub:'Member · '+(m.designation||'Club member'),route:'owner-directory'})):[])].slice(0,16);}
export function ring(value,label,sub,color){const wrap=e('div',null,'ring-wrap'),box=e('div',null,'ring'),s=svg('svg',{viewBox:'0 0 120 120',role:'img','aria-label':label+' '+pct(value)});s.append(svg('circle',{cx:60,cy:60,r:51,fill:'none',stroke:'var(--line)','stroke-width':9}),svg('circle',{cx:60,cy:60,r:51,fill:'none',stroke:color,'stroke-width':9,'stroke-linecap':'round',pathLength:100,'stroke-dasharray':cap(value)+' 100'}));const center=e('div',null,'ring-inner');center.append(e('b',pct(value)),e('small',sub));box.append(s,center);wrap.append(box,e('small',label));return wrap;}
export function attendanceDonut(r){const data=distribution(r),root=e('div',null,'donut-row');if(!data){message(root,'Attendance distribution unavailable.');return root;}const {values,total}=data;const d=e('div',null,'donut'),s=svg('svg',{viewBox:'0 0 160 160',role:'img','aria-label':'Finalised attendance distribution'});s.append(svg('circle',{cx:80,cy:80,r:63,fill:'none',stroke:'var(--line)','stroke-width':23}));const colors=['#17a886','#e7a34a','#e27684','#9aa1b6','#8b69db'],labels=['Present','Late','Absent','Excused','Unmarked'];let offset=0;const legend=e('div',null,'donut-legend');values.forEach((v,i)=>{const len=total?v/total*100:0;if(len){const c=svg('circle',{cx:80,cy:80,r:63,fill:'none',stroke:colors[i],'stroke-width':23,pathLength:100,'stroke-dasharray':len+' '+(100-len),'stroke-dashoffset':-offset});c.append(svg('title',{}));c.lastChild.textContent=labels[i]+': '+v;s.append(c);offset+=len;}const row=e('div'),dot=e('span',null,'v11-dot v11-dot-'+i);row.append(dot,e('span',labels[i]),e('b',fmt(v)));legend.append(row);});const center=e('div',null,'donut-center');center.append(e('b',fmt(total)),e('small','finalised slots'));d.append(s,center);root.append(d,legend);return root;}
const widgetLabels={insights:'Club insights',goals:'Annual targets',calendar:'Activity heatmap'};
export function periodRange(period,today=dateKey(new Date())){if(period==='all')return {};if(period==='30'||period==='90')return {from:shift(today,1-Number(period)),until:shift(today,1)};if(period==='year'){const y=Number(today.slice(0,4))-(Number(today.slice(5,7))<7?1:0);return {from:y+'-07-01',until:shift(today,1)};}throw Error('Invalid report period');}

const sessionPrefs=new WeakMap(),loadedPrefs=new WeakSet();
export function validPreferences(v){return !!v&&['insights','goals','calendar'].every(k=>typeof v[k]==='boolean');}
export async function loadPreferences(profile,client,current){if(loadedPrefs.has(profile))return;try{const p=await client('dashboard-preferences');if(current()&&validPreferences(p)){sessionPrefs.set(profile,{insights:p.insights,goals:p.goals,calendar:p.calendar});loadedPrefs.add(profile);}}catch{/* Defaults remain until account preference storage is activated. */}}

export function dashboardTools(root,profile,client,go,current,permitted,toolSearch,redraw){const wrap=e('div',null,'v11-toolbar');root.append(wrap);const dialog=e('dialog',null,'modal v11-dialog');root.append(dialog);const open=(title,body)=>{if(!current())return;dialog.replaceChildren(e('h2',title),btn('Close',()=>dialog.close(),'v11-close'),body);if(!dialog.open)dialog.showModal();};
 const search=btn('Search workspace',()=>{const body=e('div'),input=e('input');input.type='search';input.placeholder='Search tools, activities or members';input.maxLength=100;input.setAttribute('aria-label','Search workspace');const note=e('small','Searches permitted tools and the latest 50 accessible activity records; member directory only for Super Admin.'),out=e('div',null,'v11-search-results'),run=btn('Search records',searchNow);body.append(input,run,note,out);let seq=0;function drawTools(){out.replaceChildren();for(const [k,l] of toolSearch(input.value).slice(0,12))out.append(btn(l,()=>{dialog.close();go(k);},'v11-result'));}async function searchNow(){const n=++seq,q=input.value.trim();drawTools();if(!q)return;run.disabled=true;try{const [a,m]=await Promise.all([client('activities',{limit:50,offset:0}),profile.role==='super_admin'?client('owner-directory',{limit:50,offset:0}):Promise.resolve({members:[]})]);if(!current()||n!==seq||!dialog.open||q!==input.value.trim())return;for(const item of searchMatches(q,a.items??[],m.members??[],profile.role==='super_admin')){const b=btn(item.label,()=>{dialog.close();go(item.route,0,item.id??null);},'v11-result');b.append(e('small',item.sub));out.append(b);}if(!out.children.length)message(out,'No matches in the searched records.');}catch{if(current()&&n===seq)message(out,'Live record search unavailable.');}finally{if(current()&&n===seq)run.disabled=false;}}input.oninput=()=>{seq++;run.disabled=false;drawTools();};input.onkeydown=x=>{if(x.key==='Enter'){x.preventDefault();searchNow();}};open('Search workspace',body);drawTools();input.focus();},'searchtrigger');
 const customise=btn('Customise dashboard',async()=>{await loadPreferences(profile,client,current);if(!current())return;const body=e('div'),prefs=sessionPrefs.get(profile)??{},draft={},fields=[];for(const [k,label] of Object.entries(widgetLabels)){const row=e('label',null,'v11-widget-label'),check=e('input');check.type='checkbox';check.checked=prefs[k]!==false;draft[k]=check.checked;check.onchange=()=>{draft[k]=check.checked;};fields.push(check);row.append(check,e('span',label));body.append(row);}const status=e('p','');status.setAttribute('role','status');const save=btn('Save layout',async()=>{if(!current()||save.disabled)return;save.disabled=true;fields.forEach(x=>x.disabled=true);try{const result=await client('dashboard-preferences-save',{...draft});if(!current()||!dialog.open)return;if(!validPreferences(result))throw Error();sessionPrefs.set(profile,{insights:result.insights,goals:result.goals,calendar:result.calendar});loadedPrefs.add(profile);status.textContent='Saved to your account.';redraw();}catch{if(current()&&dialog.open)status.textContent='Account save unavailable. No persistent change confirmed.';}finally{save.disabled=false;fields.forEach(x=>x.disabled=false);}},'p');const temporary=btn('Apply for this session',()=>{if(!current())return;sessionPrefs.set(profile,{...draft});redraw();status.textContent='Applied for this session only.';});body.append(save,temporary,status,e('small','Account preferences contain widget visibility only. They never alter access permissions.'));open('Customise dashboard',body);});
 const actions=btn('Dashboard actions',()=>{
  const body=e('div',null,'workspace-actions');
  for(const key of quickKeys(profile,permitted)){
   const label=permitted.find(route=>route[0]===key)[1];
   body.append(btn(label,()=>{dialog.close();go(key);}));
  }
  body.append(btn('Notifications',()=>{dialog.close();go('my-notifications');}),customise);
  open('Dashboard actions',body);
 });
 wrap.append(search,actions);
}

// All charts derive from the authorized report response. Null is not zero.
export function dashboardTrendRange(period,today=dateKey(new Date())){
 const range=periodRange(period,today);
 if(range.from)return range;
 const year=Number(today.slice(0,4))-(Number(today.slice(5,7))<7?1:0);
 return {from:year+'-07-01',until:shift(today,1)};
}
const amount=v=>typeof v==='string'&&/^-?\d+$/.test(v)&&Number.isSafeInteger(Number(v))?Number(v):Number.isSafeInteger(v)?v:null;
const cash=v=>amount(v)===null?'—':'₹'+(amount(v)/100).toLocaleString('en-IN',{maximumFractionDigits:2});
function detailTable(root,headers,rows){
 if(!rows.length){message(root,'No records in this period.');return;}
 const wrap=e('div',null,'phase4-table dashboard-table'),table=e('table'),thead=e('thead'),tr=e('tr');
 for(const name of headers){const th=e('th',name);th.scope='col';tr.append(th);}
 thead.append(tr);table.append(thead);const body=e('tbody');
 for(const row of rows){const tr=e('tr');row.forEach((value,i)=>{const cell=e(i===0?'th':'td',value);if(i===0)cell.scope='row';tr.append(cell);});body.append(tr);}
 table.append(body);wrap.append(table);root.append(wrap);
}
function barRows(root,items,max){
 for(const [label,value,display] of items){
  const row=e('div',null,'analytics-bar-row'),head=e('div',null,'analytics-bar-label');head.append(e('span',label),e('strong',display));row.append(head);
  if(numeric(value)!==null&&numeric(max)!==null&&max>0){const track=e('div',null,'analytics-bar-track'),bar=e('div',null,'analytics-bar-fill');bar.style.width=Math.min(100,Math.max(0,value/max*100))+'%';track.setAttribute('aria-hidden','true');track.append(bar);row.append(track);}
  root.append(row);
 }
}
export function trendRows(monthly){
 return monthly.map(m=>[m.period_key,pct(m.rate),fmt(m.present),fmt(m.late),fmt(m.absent),fmt(m.excused)]);
}
function monthLabel(key){return /^\d{4}-\d{2}$/.test(key)?new Date(key+'-01T00:00:00Z').toLocaleDateString('en-IN',{month:'short',year:'2-digit',timeZone:'UTC'}):String(key);}
function monthlyGraph(root,monthly){
 if(!monthly.some(m=>numeric(m.rate)!==null)){message(root,'No counted finalised attendance in this period.');return;}
 const graph=e('div',null,'analytics-month-chart');
 for(const m of monthly){
  const cell=e('div',null,'analytics-month-column'),value=e('strong',pct(m.rate)),track=e('div',null,'analytics-month-track');
  const bar=e('div',null,'analytics-month-fill');if(numeric(m.rate)!==null)bar.style.height=cap(m.rate)+'%';else bar.hidden=true;
  track.append(bar);cell.append(value,track,e('small',monthLabel(m.period_key)));cell.title=String(m.period_key)+' · '+pct(m.rate);graph.append(cell);
 }
 root.append(graph);
}
export async function intelligence(root,profile,client,go,current,r,clubReport=false,selectedPeriod='all'){const prefs=sessionPrefs.get(profile)??{},club=clubReport&&(profile.role==='super_admin'||profile.role==='admin'&&profile.permissions?.includes('reports.view'));const section=e('div',null,'section-line');section.append(e('h3',club?'Club intelligence':'My activity intelligence'),e('small','Authorized live records'));root.append(section);const grid=e('div',null,'dgrid');root.append(grid);
 if(prefs.insights!==false){const p=panel(grid,'Insights','Calculated from finalised and open records');for(const [label,detail] of [[r.attendance_rate_pct==null?'Attendance not available':pct(r.attendance_rate_pct)+' finalised attendance','Present and late, excluding excused and unmarked'],[fmt(r.unmarked_open)+' unmarked open entries','Review open registers before finalisation'],[fmt(r.upcoming_activity_count)+' upcoming activities','See the authorized activity calendar']]){const row=e('div',null,'insight');const mark=e('span','•','insight-icon'),txt=e('div');txt.append(e('b',label),e('small',detail));row.append(mark,txt);p.append(row);}}
 if(club&&prefs.goals!==false){const p=panel(grid,'Annual goals','Configured club targets');p.append(btn('Open club goals',()=>go('club-goals')));void (async()=>{try{const data=await client('club-goals',{limit:50,offset:0});if(!current()||!root.isConnected)return;if(!data.items?.length)message(p,'No goals configured.');for(const g of (data.items??[]).slice(0,6)){const row=e('div',null,'goalrow'),head=e('div');head.append(e('b',g.title),e('span',fmt(g.current_value)+' / '+fmt(g.target)));row.append(head);if(numeric(g.current_value)!==null&&numeric(g.target)>0){const pr=e('progress');pr.max=g.target;pr.value=Math.min(g.target,Math.max(0,g.current_value));pr.setAttribute('aria-label',g.title);row.append(pr);}p.append(row);}}catch{if(current()&&root.isConnected)message(p,'Goals unavailable.');}})();}
 const today=dateKey(new Date()),from=shift(today,-90),until=shift(today,1);
 if(prefs.calendar!==false){const p=panel(grid,'Activity calendar heatmap','Last 13 weeks · India time','span12');const chart=e('div',null,'v11-heatmap');p.append(chart,btn('Open calendar',()=>go('calendar')));void (async()=>{try{
 const middle=shift(from,46);
 const windows=await Promise.all([client('activity-calendar',{from,until:middle}),client('activity-calendar',{from:middle,until})]);
 const events=new Map(windows.flatMap(window=>window.items).map(event=>[event.id,event]));
 const a={items:[...events.values()]};if(!current()||!root.isConnected)return;for(const d of heatDays(a.items,today)){const cell=e('span',null,'v11-heat v11-heat-'+Math.min(4,d.count));cell.title=d.date+' · '+d.count+' activities';cell.setAttribute('aria-label',cell.title);chart.append(cell);}p.append(e('small',from+' – '+today+' · darker cells indicate more activities'));}catch{if(current()&&root.isConnected)message(p,'Calendar unavailable.');}})();}
 if(!current()||!root.isConnected)return;
 const s=e('div',null,'section-line');s.append(e('h3','Participation intelligence'),e('small','Finalised records only'));root.append(s);const charts=e('div',null,'dgrid');root.append(charts);const d=panel(charts,'Attendance breakdown','Finalised attendance distribution');d.append(attendanceDonut(r));if(club){
 const range=dashboardTrendRange(selectedPeriod,today);
 const monthly=panel(charts,'Monthly attendance',range.from+' to '+range.until+' (end exclusive)'+(selectedPeriod==='all'?' · current Rotaract year':' · selected period'),'span12');
 const mstatus=e('p','Loading monthly report…');monthly.append(mstatus);
 const departments=panel(charts,'Department performance','Current memberships; overlapping departments must not be summed.','span12');
 const dstatus=e('p','Loading department report…');departments.append(dstatus);
 monthly.append(btn('Open detailed report',()=>go('advanced-analytics')));
 void (async()=>{try{
  const a=await client('advanced-analytics',range);if(!current()||!root.isConnected)return;
  if(!Array.isArray(a.monthly)||!Array.isArray(a.departments))throw Error('Invalid analytics');
  mstatus.remove();dstatus.remove();monthlyGraph(monthly,a.monthly);detailTable(monthly,['Month','Attendance','Present','Late','Absent','Excused'],trendRows(a.monthly));
  const sorted=[...a.departments].sort((x,y)=>String(x.name).localeCompare(String(y.name)));
  barRows(departments,sorted.map(x=>[x.name,x.rate,pct(x.rate)]),100);
  detailTable(departments,['Department','Members','Expected','Present','Late','Absent','Excused','Rate','Approved hours'],sorted.map(x=>[x.name,fmt(x.members),fmt(x.expected),fmt(x.present),fmt(x.late),fmt(x.absent),fmt(x.excused),pct(x.rate),fmt(numeric(x.approved_minutes)===null?null:x.approved_minutes/60)]));
 }catch{if(current()&&root.isConnected){mstatus.textContent='Monthly report unavailable.';dstatus.textContent='Department report unavailable.';}}})();
}
 if(!current()||!root.isConnected)return;const q=panel(charts,'Data quality','Attendance register completeness');for(const [l,v] of [['Unmarked open entries',r.unmarked_open],['Unfinalised entries',r.unfinalised_entries],['Provisional service hours',numeric(r.provisional_minutes)===null?null:r.provisional_minutes/60]]){const row=e('div',null,'row8');row.append(e('span',l),e('b',fmt(v)));q.append(row);}
 const methods=panel(charts,'Attendance methods','Recorded counts for the selected period');
 const counts=[['QR',r.qr_attended],['Manual',r.manual_attended],['Fallback',r.fallback_attended]];
 const max=Math.max(0,...counts.map(([,v])=>numeric(v)??0));
 barRows(methods,counts.map(([name,v])=>[name,v,fmt(v)]),max);
 detailTable(methods,['Method','Records'],counts.map(([name,v])=>[name,fmt(v)]));
 if(club){
  const p=panel(charts,'Budget & expenses','Activity costs for selected period');
  const planned=amount(r.planned_budget_paise),actual=amount(r.actual_budget_paise);
  barRows(p,[['Planned',planned,cash(planned)],['Actual',actual,cash(actual)]],Math.max(0,planned??0,actual??0));
  const variance=planned===null||actual===null?null:planned-actual;
  detailTable(p,['Metric','Amount'],[['Planned budget',cash(planned)],['Actual expense',cash(actual)],['Budget remaining / variance',cash(variance)]]);
  if(variance!==null&&variance<0)p.append(e('p','Actual expense exceeds planned budget.','security-empty'));
 }
 if(club)renderMatrix(charts,profile,client,go,current);
}
