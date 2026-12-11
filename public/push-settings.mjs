export function pushSettings(root,request){
 const section=document.createElement('section');section.className='c';root.append(section);
 const button=document.createElement('button'),note=document.createElement('p');note.setAttribute('role','status');section.append(button,note);button.disabled=true;
 if(!('PushManager' in window)||!('serviceWorker' in navigator)){button.textContent='Device notifications unavailable';return;}
 let sub,reg;
 function label(){button.textContent=sub?'Turn off device notifications':'Enable device notifications';button.disabled=false;}
 navigator.serviceWorker.ready.then(async r=>{reg=r;sub=await reg.pushManager.getSubscription();label();}).catch(()=>note.textContent='Could not check notification settings.');
 button.onclick=async()=>{
  button.disabled=true;
  try{
   if(sub){await request('/api/auth/push-remove',{endpoint:sub.endpoint});await sub.unsubscribe();sub=null;note.textContent='Device notifications off.';}
   else{
    if(await Notification.requestPermission()!=='granted')throw Error();
    const {publicKey}=await request('/api/auth/push-key');
    const bytes=Uint8Array.from(atob(publicKey.replaceAll('-','+').replaceAll('_','/')+'='.repeat((4-publicKey.length%4)%4)),c=>c.charCodeAt(0));
    const next=await reg.pushManager.subscribe({userVisibleOnly:true,applicationServerKey:bytes});
    try{await request('/api/auth/push-enable',{endpoint:next.endpoint});}catch(e){await next.unsubscribe();throw e;}
    sub=next;note.textContent='Device notifications enabled.';
   }
  }catch{note.textContent='Could not change notifications. Check browser permissions and try again.';}
  finally{label();}
 };
}
