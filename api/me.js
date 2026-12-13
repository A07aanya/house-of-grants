import { json, body, sessionKey, readUser, writeUser, deleteUser, publicUser, clearCookie, sameOrigin } from './_lib.js';
const LIMIT = 200_000;
export async function GET(request){
  const key = sessionKey(request); if (!key) return json({ user: null }, 401);
  const user = await readUser(key); if (!user) return json({ user: null }, 401, { 'set-cookie': clearCookie() });
  return json({ user: publicUser(user) });
}
export async function PUT(request){
  if (!sameOrigin(request)) return json({ error: 'Bad origin' }, 403);
  const key = sessionKey(request); if (!key) return json({ error: 'Log in again.' }, 401);
  const user = await readUser(key); if (!user) return json({ error: 'Log in again.' }, 401);
  const b = await body(request);
  if (typeof b.name === 'string') user.name = b.name.trim().slice(0, 60);
  if (b.data && typeof b.data === 'object') {
    const next = { ...(user.data || {}), ...b.data };
    if (JSON.stringify(next).length > LIMIT) return json({ error: 'Too much saved data.' }, 413);
    user.data = next;
  }
  user.updated = new Date().toISOString();
  await writeUser(key, user);
  return json({ user: publicUser(user) });
}
export async function DELETE(request){
  if (!sameOrigin(request)) return json({ error: 'Bad origin' }, 403);
  const key = sessionKey(request); if (!key) return json({ error: 'Log in again.' }, 401);
  await deleteUser(key);
  return json({ ok: true }, 200, { 'set-cookie': clearCookie() });
}
