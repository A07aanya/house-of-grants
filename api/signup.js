import { json, body, userKey, readUser, writeUser, hashPassword, sessionCookie, publicUser, validEmail, sameOrigin } from './_lib.js';
export async function POST(request){
  if (!sameOrigin(request)) return json({ error: 'Bad origin' }, 403);
  const { name = '', email = '', password = '' } = await body(request);
  if (!validEmail(email)) return json({ error: 'Enter a valid email address.' }, 400);
  if (typeof password !== 'string' || password.length < 8 || password.length > 200) return json({ error: 'Use a password of at least 8 characters.' }, 400);
  const key = userKey(email);
  if (await readUser(key)) return json({ error: 'An account with this email already exists. Log in instead.' }, 409);
  const user = { name: String(name).trim().slice(0, 60), email: email.trim().toLowerCase(), pw: hashPassword(password), created: new Date().toISOString(), data: {} };
  await writeUser(key, user);
  return json({ user: publicUser(user) }, 201, { 'set-cookie': sessionCookie(key) });
}
