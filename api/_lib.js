// Shared helpers for the account API. Files starting with "_" are not exposed as routes.
import { put, get, del } from '@vercel/blob';
import { scryptSync, randomBytes, timingSafeEqual, createHmac, createHash } from 'node:crypto';

const SECRET = process.env.SESSION_SECRET || '';
const COOKIE = 'hog_session';
const DAYS = 30;

export const json = (data, status = 200, headers = {}) =>
  new Response(JSON.stringify(data), { status, headers: { 'content-type': 'application/json', 'cache-control': 'no-store', ...headers } });

export const userKey = email => 'users/' + createHash('sha256').update(email.trim().toLowerCase()).digest('hex') + '.json';

export async function readUser(key){
  const r = await get(key, { access: 'private', useCache: false });
  if (!r || r.statusCode !== 200) return null;
  return JSON.parse(await new Response(r.stream).text());
}
export async function writeUser(key, user){
  await put(key, JSON.stringify(user), { access: 'private', addRandomSuffix: false, allowOverwrite: true, contentType: 'application/json' });
}
export async function deleteUser(key){ await del(key); }

export function hashPassword(pw){
  const salt = randomBytes(16).toString('hex');
  return { salt, hash: scryptSync(pw, salt, 64).toString('hex') };
}
export function checkPassword(pw, rec){
  const h = scryptSync(pw, rec.salt, 64);
  const want = Buffer.from(rec.hash, 'hex');
  return want.length === h.length && timingSafeEqual(h, want);
}

const b64 = s => Buffer.from(s).toString('base64url');
const sign = s => createHmac('sha256', SECRET).update(s).digest('base64url');
export function sessionCookie(key){
  const body = b64(JSON.stringify({ k: key, exp: Date.now() + DAYS * 864e5 }));
  return `${COOKIE}=${body}.${sign(body)}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${DAYS * 86400}`;
}
export const clearCookie = () => `${COOKIE}=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0`;
export function sessionKey(request){
  if (!SECRET) return null;
  const c = (request.headers.get('cookie') || '').split(/;\s*/).find(x => x.startsWith(COOKIE + '='));
  if (!c) return null;
  const [body, sig] = c.slice(COOKIE.length + 1).split('.');
  if (!body || !sig) return null;
  const good = sign(body);
  if (good.length !== sig.length || !timingSafeEqual(Buffer.from(good), Buffer.from(sig))) return null;
  try { const p = JSON.parse(Buffer.from(body, 'base64url').toString()); return p.exp > Date.now() ? p.k : null; } catch { return null; }
}

export const publicUser = u => ({ name: u.name, email: u.email, created: u.created, data: u.data || {} });
export const validEmail = e => typeof e === 'string' && e.length <= 200 && /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(e.trim());
export async function body(request){ try { return await request.json(); } catch { return {}; } }
export const sameOrigin = request => { const o = request.headers.get('origin'); return !o || o === new URL(request.url).origin; };
