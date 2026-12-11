import {randomBytes} from 'node:crypto';
// These helpers generate candidates only. Database uniqueness and provider
// provisioning must be transactional or compensated by the provisioning service.
export function usernameCandidate(name,attempt=0){
  if(typeof name!=='string'||name.trim().length===0||name.length>150||!Number.isInteger(attempt)||attempt<0)throw new TypeError('Invalid name or attempt');
  const base=name.normalize('NFKD').replace(/\p{M}/gu,'').toLowerCase().replace(/[^a-z0-9]+/g,'.').replace(/^\.+|\.+$/g,'').slice(0,48).replace(/\.$/,'');
  const safe=base.length>=3?base:'member';
  return attempt===0&&base.length>=3?safe:safe+'.'+randomBytes(6).toString('hex');
}
export function temporaryPassword(){
  // 192 random bits, plus mandatory character categories.
  return 'Aa1!'+randomBytes(24).toString('base64url');
}
export function validReplacementPassword(value){
  return typeof value==='string'&&value.length>=12&&Buffer.byteLength(value,'utf8')<=72;
}
