export function sheetEditor(root,request){
 const box=document.createElement('details');box.className='c';root.append(box);
 function element(tag,text){const e=document.createElement(tag);e.textContent=text;box.append(e);return e;}
 element('summary','Import activity changes from Sheets');
 element('p','Update draft or pending activity titles and venues. Paste the five columns from Google Sheets, or read the ActivityChanges tab of the connected workbook. Include the header and up to 50 rows.');
 element('code','activity_id · current_title · current_venue · new_title · new_venue');
 const input=element('textarea','');input.setAttribute('aria-label','Rows copied from Sheets');
 const preview=element('button','Preview pasted rows'),read=element('button','Read connected sheet'),apply=element('button','Apply reviewed changes');
 const result=element('div',''),status=element('p','');status.setAttribute('role','status');
 let reviewed=null;apply.hidden=true;
 function clear(){reviewed=null;apply.hidden=true;result.replaceChildren();}
 input.oninput=clear;
 async function action(operation){
  const prior=reviewed;clear();for(const b of [preview,read,apply])b.disabled=true;input.disabled=true;
  try{
   const pasted=input.value.replace(/\r/g,'').replace(/\n+$/,'').split('\n').map(row=>row.split('\t'));
   const response=await request('/api/auth/'+operation,operation==='sheet-read'?{}:{rows:operation==='sheet-apply'?prior:pasted});
   if(operation==='sheet-apply'){status.textContent=response.count+' activities updated.';return;}
   reviewed=response.rows;for(const [id,title,venue,nextTitle,nextVenue] of reviewed.slice(1)){
    const p=document.createElement('p');p.textContent=title+' → '+nextTitle+' | '+(venue||'No venue')+' → '+(nextVenue||'No venue');result.append(p);
   }apply.hidden=false;status.textContent=response.count+' validated rows. Review before applying.';
  }catch{status.textContent=operation==='sheet-read'?'Cannot read the connected workbook. Check Google authorisation or paste the rows.':'No batch confirmed. Check the IDs, headings and current values, then preview again.';}
  finally{for(const b of [preview,read,apply])b.disabled=false;input.disabled=false;}
 }
 preview.onclick=()=>action('sheet-preview');read.onclick=()=>action('sheet-read');apply.onclick=()=>action('sheet-apply');
}
