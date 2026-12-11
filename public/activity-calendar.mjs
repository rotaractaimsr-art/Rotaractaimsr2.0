// Month calendar reads real authorized events in India time.
import {heading} from './live-workspace.mjs';
const el=(tag,txt,cls)=>{const e=document.createElement(tag);if(txt!=null)e.textContent=String(txt);if(cls)e.className=cls;return e;};
const btn=(label,fn)=>{const b=el('button',label);b.type='button';b.onclick=fn;return b;};
const date=v=>new Date(v).toLocaleString('en-IN',{timeZone:'Asia/Kolkata',dateStyle:'medium',timeStyle:'short'});
const dateKey=(y,m,d=1)=>new Date(Date.UTC(y,m,d)).toISOString().slice(0,10);
export function calendar(root,profile,client,go,current){
 heading(root,profile,'Activity calendar','Your authorized activity schedule · India time');
 const card=el('section',null,'c');root.append(card);const now=new Intl.DateTimeFormat('en-CA',{timeZone:'Asia/Kolkata',year:'numeric',month:'2-digit'}).formatToParts(new Date());let y=Number(now.find(x=>x.type==='year').value),m=Number(now.find(x=>x.type==='month').value)-1,seq=0;
 const tools=el('div',null,'secure-row'),label=el('h3',''),grid=el('div',null,'club-calendar'),events=el('div'),status=el('p','');status.setAttribute('role','status');tools.append(btn('Previous month',()=>shift(-1)),label,btn('Next month',()=>shift(1)),btn('Activities',()=>go('activities')));card.append(tools,status,grid,events);
 function shift(step){const d=new Date(Date.UTC(y,m+step,1));y=d.getUTCFullYear();m=d.getUTCMonth();load();}
 function localKey(v){const parts=new Intl.DateTimeFormat('en-CA',{timeZone:'Asia/Kolkata',year:'numeric',month:'2-digit',day:'2-digit'}).formatToParts(new Date(v));return ['year','month','day'].map(k=>parts.find(x=>x.type===k).value).join('-');}
 async function load(){const run=++seq;label.textContent=new Date(Date.UTC(y,m,1)).toLocaleString('en-IN',{month:'long',year:'numeric',timeZone:'UTC'});grid.replaceChildren();events.replaceChildren();status.textContent='Loading…';try{const start=dateKey(y,m),end=dateKey(y,m+1);const data=await client('activity-calendar',{from:start,until:end});if(!current()||run!==seq)return;if(!Array.isArray(data?.items))throw Error();status.textContent=data.items.length?data.items.length+' authorized activities':'No activities this month.';for(const day of ['Sun','Mon','Tue','Wed','Thu','Fri','Sat'])grid.append(el('small',day,'calendar-weekday'));const offset=new Date(Date.UTC(y,m,1)).getUTCDay(),days=new Date(Date.UTC(y,m+1,0)).getUTCDate();for(let i=0;i<offset;i++)grid.append(el('div','','calendar-empty'));
 for(let i=1;i<=days;i++){const key=dateKey(y,m,i),matches=data.items.filter(a=>localKey(a.starts_at)<=key&&localKey(a.ends_at)>=key);const cell=btn(String(i),()=>draw(matches,key));cell.className='calendar-day';if(matches.length)cell.append(el('small',matches.length+' event'+(matches.length===1?'':'s')));grid.append(cell);}draw(data.items,label.textContent);
 function draw(rows,title){events.replaceChildren(el('h4',title));if(!rows.length)events.append(el('p','No activities.'));for(const a of rows){const item=el('article',null,'security-item');item.append(el('strong',a.title),el('p',date(a.starts_at)+' – '+date(a.ends_at)),el('small',a.status.replaceAll('_',' ')+' · '+(a.venue||'Venue not specified')));events.append(item);}}
 }catch{if(current()&&run===seq)status.textContent='Could not load this calendar month.';}}
 load();
}
