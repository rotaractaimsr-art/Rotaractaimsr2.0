import { createHash, timingSafeEqual } from 'node:crypto';

// Trusted server-only inputs: origin/RP from deployment config; challenge and
// credential from scoped database reads, never from the request body.
const fail = () => { throw new Error('Passkey verification failed'); };
const idOk = v => typeof v === 'string' && /^[A-Za-z0-9_-]{1,1024}$/.test(v);
const countOk = v => Number.isInteger(v) && v >= 0 && v <= 4294967295;
export function challengeMatches(value, hash) {
  if (typeof value !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(value) || typeof hash !== 'string' || !/^[a-f0-9]{64}$/.test(hash)) return false;
  return timingSafeEqual(createHash('sha256').update(value, 'utf8').digest(), Buffer.from(hash,'hex'));
}
function parameters(scope, configuration, now) {
  if (!scope || !configuration || scope.consumed_at !== null || !Number.isFinite(now) || !Number.isFinite(Date.parse(scope.expires_at)) || Date.parse(scope.expires_at) <= now || !/^[a-f0-9]{64}$/.test(scope.challenge_hash ?? '')) fail();
  let origin; try { origin = new URL(configuration.origin); } catch { fail(); }
  if (origin.protocol !== 'https:' || origin.origin !== configuration.origin || origin.hostname !== configuration.rpID || scope.rp_id !== configuration.rpID || scope.expected_origin !== configuration.origin) fail();
  return {expectedOrigin: configuration.origin, expectedRPID: configuration.rpID, expectedChallenge: v => challengeMatches(v, scope.challenge_hash), requireUserVerification: true};
}
function flags(info) {
  if (!['singleDevice','multiDevice'].includes(info?.credentialDeviceType) || typeof info.credentialBackedUp !== 'boolean' || (info.credentialBackedUp && info.credentialDeviceType !== 'multiDevice')) fail();
  return {backupEligible: info.credentialDeviceType === 'multiDevice', backupState: info.credentialBackedUp};
}
export async function verifyRegistration({verifier, response, scope, configuration, now = Date.now()}) {
  if (scope?.purpose !== 'register' || !idOk(response?.id)) fail();
  const options = parameters(scope, configuration, now);
  const result = await verifier.verifyRegistrationResponse({...options, response});
  const info = result?.registrationInfo, c = info?.credential;
  if (result?.verified !== true || !c || c.id !== response.id || !idOk(c.id) || !(c.publicKey instanceof Uint8Array) || c.publicKey.length < 1 || c.publicKey.length > 2048 || !countOk(c.counter)) fail();
  return {credentialId:c.id, publicKey:'\\x'+Buffer.from(c.publicKey).toString('hex'), counter:c.counter, ...flags(info)};
}
export async function verifyAssertion({verifier, response, scope, credential, configuration, now = Date.now()}) {
  if (!['attendance_checkin','attendance_checkout'].includes(scope?.purpose) || !idOk(response?.id) || credential?.credential_id !== response.id || credential.revoked_at !== null || credential.member_id !== scope.member_id || credential.binding_id !== scope.binding_id || credential.rp_id !== scope.rp_id || !countOk(credential.sign_count) || typeof credential.public_key !== 'string' || !/^\\x(?:[a-fA-F0-9]{2}){1,2048}$/.test(credential.public_key)) fail();
  const options = parameters(scope, configuration, now);
  const result = await verifier.verifyAuthenticationResponse({...options, response, credential:{id:credential.credential_id,publicKey:new Uint8Array(Buffer.from(credential.public_key.slice(2),'hex')),counter:credential.sign_count}});
  const info = result?.authenticationInfo;
  if (result?.verified !== true || info?.userVerified !== true || info.credentialID !== credential.credential_id || !countOk(info.newCounter) || ((credential.sign_count>0 || info.newCounter>0) && info.newCounter<=credential.sign_count)) fail();
  const f=flags(info); if (f.backupEligible !== credential.backup_eligible) fail();
  return {credentialId:credential.credential_id,counter:info.newCounter,...f};
}
