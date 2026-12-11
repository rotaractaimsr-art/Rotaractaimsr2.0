const install=document.getElementById('install-app'),update=document.getElementById('update-app'),version=document.getElementById('app-version');let promptEvent=null,reg=null,activating=false;
const standalone=()=>matchMedia('(display-mode: standalone)').matches||navigator.standalone===true;
function showInstall(){if(install)install.hidden=standalone();}
showInstall();
window.addEventListener('beforeinstallprompt',e=>{e.preventDefault();promptEvent=e;showInstall();});
window.addEventListener('appinstalled',()=>{promptEvent=null;if(install)install.hidden=true;});
if(install)install.onclick=async()=>{if(promptEvent){const p=promptEvent;promptEvent=null;await p.prompt();await p.userChoice;showInstall();}else alert('In Chrome or Samsung Internet, open the browser menu and choose Install app or Add to Home screen. On iPhone, open Safari, tap Share, then Add to Home Screen. Installation depends on your browser.');};
function ready(){if(reg?.waiting&&navigator.serviceWorker.controller&&update)update.hidden=false;}
if(update)update.onclick=()=>{if(!reg?.waiting)return;const proceed=confirm('Apply update now? Finish or save any activity form or attendance work first. The app will reload.');if(!proceed)return;activating=true;update.disabled=true;reg.waiting.postMessage({type:'ACTIVATE_UPDATE'});};
if('serviceWorker' in navigator){navigator.serviceWorker.addEventListener('controllerchange',()=>{if(activating)location.reload();});navigator.serviceWorker.register('/sw.js',{scope:'/',updateViaCache:'none'}).then(r=>{reg=r;ready();r.addEventListener('updatefound',()=>{const w=r.installing;if(w)w.addEventListener('statechange',()=>{if(w.state==='installed')ready();});});document.addEventListener('visibilitychange',()=>{if(document.visibilityState==='visible')r.update().catch(()=>{});});}).catch(()=>{});}
if(version)version.textContent='1.0 · V11.1 Analytics';
