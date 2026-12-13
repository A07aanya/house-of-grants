import { json, body, userKey, readUser, checkPassword, sessionCookie, publicUser, validEmail, sameOrigin } from './_lib.js';
export async function POST(request){
  if (!sameOrigin(request)) return json({ error: 'Bad origin' }, 403);
  const { email = '', password = '' } = await body(request);
  const fail = () => new Promise(r => setTimeout(() => r(json({ error: 'That email and password don’t match an account.' }, 401)), 400));
  if (!validEmail(email) || typeof password !== 'string') return fail();
  const key = userKey(email);
  const user = await readUser(key);
  if (!user || !checkPassword(password, user.pw)) return fail();
  return json({ user: publicUser(user) }, 200, { 'set-cookie': sessionCookie(key) });
}
