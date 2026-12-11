const code=new URL(location.href).searchParams.get('code');
history.replaceState(null,'','/reset.html');
const field=document.querySelector('#value'),note=document.querySelector('#note'),button=document.querySelector('#submit');
if(code){field.type='password';field.autocomplete='new-password';field.minLength=12;document.querySelector('#label').textContent='New password (at least 12 characters)';button.textContent='Set new password';}
document.querySelector('#reset').onsubmit=async event=>{
 event.preventDefault();button.disabled=true;
 try{
  const response=await fetch('/api/auth/recovery-'+(code?'finish':'start'),{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify(code?{code,password:field.value}:{email:field.value.trim()})});
  if(!response.ok)throw Error();
  note.textContent=code?'Password updated. Sign in with your new password.':'If the email is registered, check your inbox for the reset link.';
  field.value='';if(code)event.target.hidden=true;
 }catch{note.textContent=code?'Reset could not be confirmed. Request another email link in this browser.':'Could not request a reset. Please try again later.';}
 finally{button.disabled=false;}
};
