export function mediaSettings(root,request,token){
 const box=document.createElement('details');box.className='c';root.append(box);
 function add(tag,text){const e=document.createElement(tag);e.textContent=text;box.append(e);return e;}
 add('summary','Photo and video size limits');
 const fields=['Photo','Video'].map(kind=>{const l=add('label',kind+' maximum (KB, 1–3000)');const i=document.createElement('input');i.type='number';i.min=1;i.max=3000;i.required=true;l.append(i);return i;});
 const save=add('button','Save limits'),status=add('p','');let loaded=false;save.disabled=true;
 box.ontoggle=async()=>{if(!box.open||loaded)return;try{await token();const v=await request('/api/auth/media-limits',{});fields[0].value=v.photo/1000;fields[1].value=v.video/1000;loaded=true;save.disabled=false;}catch{status.textContent='Could not read club limits.';}};
 save.onclick=async()=>{if(!fields.every(f=>f.reportValidity()))return;save.disabled=true;try{await token();await request('/api/auth/media-limits',{photo:fields[0].valueAsNumber*1000,video:fields[1].valueAsNumber*1000});status.textContent='Limits saved.';}catch{status.textContent='Change not confirmed.';}finally{save.disabled=false;}};
}
