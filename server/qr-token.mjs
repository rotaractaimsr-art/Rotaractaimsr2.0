import { createHmac, timingSafeEqual } from 'node:crypto';
const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const uint = /^(0|[1-9][0-9]{0,18})$/;
const purposes = new Set(['attendance_checkin', 'attendance_checkout']);
function tuple(w) {
  if (!w || typeof w.session_id !== 'string' || !uuid.test(w.session_id) || typeof w.activity_id !== 'string' || !uuid.test(w.activity_id) || typeof w.version !== 'string' || !uint.test(w.version) || w.version === '0' || typeof w.slot !== 'string' || !uint.test(w.slot) || !purposes.has(w.purpose)) throw new Error('Invalid QR window');
  return [w.session_id, w.activity_id, w.version, w.slot, w.purpose];
}
function mac(body, key) {
  if (!Buffer.isBuffer(key) || key.length < 32) throw new Error('Invalid QR signing key');
  return createHmac('sha256', key).update('rotaract-club:qr:v1:' + body, 'ascii').digest();
}
export function signQrWindow(window, key) {
  const body = Buffer.from(JSON.stringify(tuple(window)), 'utf8').toString('base64url');
  return 'rq1.' + body + '.' + mac(body, key).toString('base64url');
}
// Signature validation is not attendance authorization. The current window must
// be checked again inside the database transaction that records attendance.
export function verifyQrSignature(token, key) {
  if (typeof token !== 'string' || token.length > 512 || !/^rq1\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]{43}$/.test(token)) throw new Error('Invalid QR token');
  const [, body, sig] = token.split('.');
  const decoded = Buffer.from(body, 'base64url');
  const actual = Buffer.from(sig, 'base64url');
  if (decoded.toString('base64url') !== body || actual.toString('base64url') !== sig || actual.length !== 32 || !timingSafeEqual(mac(body, key), actual)) throw new Error('Invalid QR token');
  const values = JSON.parse(decoded.toString('utf8'));
  if (!Array.isArray(values) || values.length !== 5) throw new Error('Invalid QR token');
  const [session_id, activity_id, version, slot, purpose] = values;
  const claims = { session_id, activity_id, version, slot, purpose };
  if (JSON.stringify(tuple(claims)) !== decoded.toString('utf8')) throw new Error('Invalid QR token');
  return Object.freeze(claims);
}
export function matchesQrWindow(claims, currentWindow) {
  try { return JSON.stringify(tuple(claims)) === JSON.stringify(tuple(currentWindow)); } catch { return false; }
}
