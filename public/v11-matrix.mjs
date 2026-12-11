// Read-only restoration using the existing attendance register authorization.
const e=(tag,text,cls)=>{const x=document.createElement(tag);if(text!=null)x.textContent=String(text);if(cls)x.className=cls;return x;};
export function mayReadMatrix(profile){return profile.role==='super_admin'||profile.role==='admin'&&profile.permissions?.some(p=>p==='attendance.manage'||p==='attendance.review');}
export function matrixData(registers){
 const people=new Map(),columns=[];
 for(const {activity,register} of registers){
  if(!register?.finalised_at||(!register.can_mark&&!register.can_review)||!Array.isArray(register.members))continue;
  const complete=Number.isInteger(register.counts?.expected)&&register.members.length===register.counts.expected;
  columns.push({id:activity.id,title:activity.title,complete,counts:register.counts});
  for(const member of register.members){
   if(!member?.id||typeof member.full_name!=='string')continue;
   if(!people.has(member.id))people.set(member.id,{id:member.id,name:member.full_name,cells:{},minutes:0,attended:0});
   const row=people.get(member.id);
   if(Object.hasOwn(row.cells,activity.id))continue;
   row.cells[activity.id]=['present','late','absent','excused','unmarked'].includes(member.status)?member.status:'unknown';
   if(['present','late'].includes(member.status)){row.attended++;if(Number.isFinite(member.credited_minutes)&&member.credited_minutes>=0)row.minutes+=member.credited_minutes;}
  }
 }
 const rows=[...people.values()].sort((a,b)=>a.name.localeCompare(b.name)||a.id.localeCompare(b.id));
 return {columns,rows,complete:columns.length>0&&columns.every(c=>c.complete),leaders:[...rows].filter(r=>r.minutes>0).sort((a,b)=>b.minutes-a.minutes||a.name.localeCompare(b.name)).slice(0,6)};
}
export function attendanceRate(c){const p=c?.present,l=c?.late,a=c?.absent;if(![p,l,a].every(x=>Number.isInteger(x)&&x>=0)||p+l+a===0)return null;return Math.round((p+l)/(p+l+a)*1000)/10;}
export function renderMatrix(root,profile,client,go,current){
 if(!mayReadMatrix(profile))return;
 const box=e('section',null,'c panel span12'),title=e('h3','Member attendance matrix'),sub=e('small','Latest 6 finalised activities from the most recent 50 authorized activity records. Up to 100 roster entries per activity.'),load=e('button','Load attendance matrix','p'),status=e('p',''),out=e('div');load.type='button';status.setAttribute('role','status');box.append(title,sub,load,status,out);root.append(box);
 load.onclick=async()=>{if(!current()||!box.isConnected||load.disabled)return;load.disabled=true;status.textContent='Loading authorized finalised registers…';out.replaceChildren();
 try{const data=await client('activities',{limit:50,offset:0});if(!current()||!box.isConnected)return;const activities=(data.items??[]).filter(a=>a.attendance_finalised_at&&['published','completed'].includes(a.status)).slice(0,6);
 if(!activities.length){status.textContent='No finalised activities in the latest accessible records.';return;}
 const results=await Promise.allSettled(activities.map(async activity=>({activity,register:await client('attendance-register',{activityId:activity.id,limit:100,offset:0})})));
 if(!current()||!box.isConnected)return;const model=matrixData(results.filter(r=>r.status==='fulfilled').map(r=>r.value));if(!model.columns.length){status.textContent='No authorized finalised registers could be loaded.';return;}
 status.textContent=model.columns.length+' of '+activities.length+' registers loaded · '+model.rows.length+' members shown'+(model.complete?'':' · some rosters are incomplete');
 const legend=e('p','P Present · L Late · A Absent · E Excused · U Unmarked · — Not on complete roster · ? Unknown (partial roster)','tool-search-status');out.append(legend);
 const filter=e('input');filter.type='search';filter.placeholder='Find a member';filter.setAttribute('aria-label','Filter attendance matrix');out.append(filter);
 const wrap=e('div',null,'v11-matrix-wrap'),table=e('table'),head=e('thead'),hr=e('tr');hr.append(e('th','Member'));for(const c of model.columns){const th=e('th',c.title);th.scope='col';hr.append(th);}head.append(hr);table.append(head);const body=e('tbody'),entries=[];for(const row of model.rows){const tr=e('tr'),name=e('th',row.name);name.scope='row';tr.append(name);for(const c of model.columns){const s=row.cells[c.id]??(c.complete?'not_expected':'unknown');const td=e('td',({present:'P',late:'L',absent:'A',excused:'E',unmarked:'U',not_expected:'—',unknown:'?'})[s]??'?','v11-matrix-cell v11-state-'+s);td.title=row.name+' · '+c.title+' · '+s.replaceAll('_',' ');td.setAttribute('aria-label',td.title);tr.append(td);}body.append(tr);entries.push([row,tr]);}table.append(body);wrap.append(table);out.append(wrap);filter.oninput=()=>{const q=filter.value.toLowerCase().trim();for(const [row,tr] of entries)tr.hidden=!row.name.toLowerCase().includes(q);};
 const rates=e('div',null,'v11-matrix-rates');rates.append(e('h3','Activity attendance'));for(const c of model.columns){const rate=attendanceRate(c.counts),row=e('div',null,'phase4-trend');row.append(e('span',c.title),e('strong',rate===null?'No counted records':rate+'%'));if(rate!==null){const p=e('progress');p.max=100;p.value=rate;p.setAttribute('aria-label',c.title);row.append(p);}rates.append(row);}out.append(rates);
 const leaders=e('div',null,'v11-leaderboard');leaders.append(e('h3','Volunteer contribution'),e('small','Approved service hours across the loaded registers only'+(model.complete?'':' · partial roster data, not a full ranking')));for(const r of model.leaders){const line=e('div',null,'row8');line.append(e('span',r.name+' · '+r.attended+' activities'),e('b',(r.minutes/60).toLocaleString('en-IN',{maximumFractionDigits:1})+' h'));leaders.append(line);}if(!model.leaders.length)leaders.append(e('p','No approved service credit in these records.'));out.append(leaders);const open=e('button','Open activity registers');open.type='button';open.onclick=()=>go('activities');out.append(open);
 }catch{if(current()&&box.isConnected)status.textContent='Attendance matrix could not be loaded.';}finally{if(current()&&box.isConnected)load.disabled=false;}
 };
}
