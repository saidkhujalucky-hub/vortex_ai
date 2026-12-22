const MODELS = ['gemini-3.1-flash-lite', 'gemini-3.8-flash', 'gemini-3.8-flash-lite'];
const SESSION_DAYS = 30;
const PBKDF2_ITERATIONS = 210000;

function corsHeaders(request) {
  const origin = new URL(request.url).origin;
  return {
    'Access-Control-Allow-Origin': origin,
    'Access-Control-Allow-Credentials': 'true',
    'Access-Control-Allow-Methods': 'GET, POST, DELETE, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type',
    'Vary': 'Origin',
    'Content-Type': 'application/json; charset=utf-8'
  };
}
function json(request, data, status = 200, extra = {}) {
  return new Response(JSON.stringify(data), { status, headers: { ...corsHeaders(request), ...extra } });
}
function hex(bytes) { return [...new Uint8Array(bytes)].map(x => x.toString(16).padStart(2, '0')).join(''); }
function fromHex(value) { return new Uint8Array(value.match(/.{2}/g).map(x => parseInt(x, 16))); }
async function sha256(value) { return hex(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(value))); }
async function passwordHash(password, saltHex) {
  const salt = saltHex ? fromHex(saltHex) : crypto.getRandomValues(new Uint8Array(16));
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', salt, iterations: PBKDF2_ITERATIONS, hash: 'SHA-256' }, key, 256);
  return { salt: hex(salt), hash: hex(bits) };
}
function cookieValue(request, name) {
  const cookie = request.headers.get('Cookie') || '';
  const item = cookie.split(';').map(x => x.trim()).find(x => x.startsWith(name + '='));
  return item ? decodeURIComponent(item.slice(name.length + 1)) : '';
}
function sessionCookie(value, maxAge) {
  return 'vortex_session=' + encodeURIComponent(value) + '; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=' + maxAge;
}
async function currentUser(request, env) {
  if (!env.DB) return null;
  const token = cookieValue(request, 'vortex_session');
  if (!token) return null;
  const tokenHash = await sha256(token);
  const row = await env.DB.prepare(`SELECT users.id, users.email, users.display_name
    FROM sessions JOIN users ON users.id = sessions.user_id
    WHERE sessions.token_hash = ? AND sessions.expires_at > CURRENT_TIMESTAMP`).bind(tokenHash).first();
  return row || null;
}
async function createSession(request, env, user) {
  const token = hex(crypto.getRandomValues(new Uint8Array(32)));
  const expiresAt = new Date(Date.now() + SESSION_DAYS * 86400000).toISOString().replace('T', ' ').replace('Z', '');
  await env.DB.prepare('INSERT INTO sessions (id, user_id, token_hash, expires_at) VALUES (?, ?, ?, ?)')
    .bind(crypto.randomUUID(), user.id, await sha256(token), expiresAt).run();
  return json(request, { user }, 200, { 'Set-Cookie': sessionCookie(token, SESSION_DAYS * 86400) });
}
function sameOrigin(request) {
  const origin = request.headers.get('Origin');
  return !origin || origin === new URL(request.url).origin;
}
async function allowAuthAttempt(request, env, action) {
  const ip = request.headers.get('CF-Connecting-IP') || 'unknown';
  const bucketKey = await sha256(action + ':' + ip);
  const now = Math.floor(Date.now() / 1000);
  const cutoff = now - 900;
  await env.DB.prepare(`INSERT INTO auth_rate_limits (bucket_key, window_start, attempts)
    VALUES (?, ?, 1)
    ON CONFLICT(bucket_key) DO UPDATE SET
      attempts = CASE WHEN auth_rate_limits.window_start <= ? THEN 1 ELSE auth_rate_limits.attempts + 1 END,
      window_start = CASE WHEN auth_rate_limits.window_start <= ? THEN excluded.window_start ELSE auth_rate_limits.window_start END`)
    .bind(bucketKey, now, cutoff, cutoff).run();
  const row = await env.DB.prepare('SELECT attempts FROM auth_rate_limits WHERE bucket_key = ?').bind(bucketKey).first();
  return (row?.attempts || 0) <= 10;
}
export default {
  async fetch(request, env) {
    if (request.method === 'OPTIONS') return new Response(null, { headers: corsHeaders(request) });
    const url = new URL(request.url);
    if (!sameOrigin(request)) return json(request, { error: 'Origin not allowed' }, 403);

    if (url.pathname.startsWith('/auth/')) {
      if (!env.DB) return json(request, { error: 'Database is not configured' }, 503);
      if (url.pathname === '/auth/register' && request.method === 'POST') {
        try {
          if (!(await allowAuthAttempt(request, env, 'register'))) return json(request, { error: 'Слишком много попыток. Попробуй через 15 минут.' }, 429);
        } catch (_) {
          return json(request, { error: 'Сервис авторизации временно недоступен. Попробуй позже.' }, 503);
        }
        try {
          const body = await request.json();
          const email = typeof body.email === 'string' ? body.email.trim().toLowerCase() : '';
          const password = typeof body.password === 'string' ? body.password : '';
          const confirmPassword = typeof body.confirmPassword === 'string' ? body.confirmPassword : '';
          const displayName = typeof body.displayName === 'string' ? body.displayName.trim().slice(0, 60) : '';
          if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return json(request, { error: 'Укажи корректный email.' }, 400);
          if (password.length < 10 || password.length > 128) return json(request, { error: 'Пароль должен содержать от 10 до 128 символов.' }, 400);
          if (password !== confirmPassword) return json(request, { error: 'Пароли не совпадают.' }, 400);
          const id = crypto.randomUUID();
          const { salt, hash } = await passwordHash(password);
          try {
            await env.DB.prepare('INSERT INTO users (id, email, display_name, password_hash) VALUES (?, ?, ?, ?)')
              .bind(id, email, displayName || email.split('@')[0], salt + ':' + hash).run();
          } catch (_) { return json(request, { error: 'Аккаунт с таким email уже существует. Войди в него.' }, 409); }
          return await createSession(request, env, { id, email, display_name: displayName || email.split('@')[0] });
        } catch (error) {
          console.error('Registration failed:', error?.message || String(error));
          return json(request, { error: 'Не удалось создать аккаунт.' }, 400);
        }
      }
      if (url.pathname === '/auth/login' && request.method === 'POST') {
        try {
          if (!(await allowAuthAttempt(request, env, 'login'))) return json(request, { error: 'Слишком много попыток. Попробуй через 15 минут.' }, 429);
        } catch (_) {
          return json(request, { error: 'Сервис авторизации временно недоступен. Попробуй позже.' }, 503);
        }
        try {
          const body = await request.json();
          const email = typeof body.email === 'string' ? body.email.trim().toLowerCase() : '';
          const password = typeof body.password === 'string' ? body.password : '';
          if (password.length > 128) return json(request, { error: 'Неверный email или пароль.' }, 401);
          const user = await env.DB.prepare('SELECT id, email, display_name, password_hash FROM users WHERE email = ?').bind(email).first();
          if (!user || !user.password_hash) return json(request, { error: 'Неверный email или пароль.' }, 401);
          const [salt, stored] = user.password_hash.split(':');
          if (!salt || !stored || !/^[0-9a-f]{32}$/i.test(salt) || !/^[0-9a-f]{64}$/i.test(stored)) return json(request, { error: 'Неверный email или пароль.' }, 401);
          const calculated = await passwordHash(password, salt);
          let difference = 0;
          for (let i = 0; i < stored.length; i++) difference |= calculated.hash.charCodeAt(i) ^ stored.toLowerCase().charCodeAt(i);
          if (difference !== 0) return json(request, { error: 'Неверный email или пароль.' }, 401);
          return await createSession(request, env, { id: user.id, email: user.email, display_name: user.display_name });
        } catch (_) { return json(request, { error: 'Не удалось выполнить вход.' }, 400); }
      }
      if (url.pathname === '/auth/me' && request.method === 'GET') {
        const user = await currentUser(request, env);
        return user ? json(request, { user }) : json(request, { error: 'Требуется вход.' }, 401);
      }
      if (url.pathname === '/auth/logout' && request.method === 'POST') {
        const token = cookieValue(request, 'vortex_session');
        if (token) await env.DB.prepare('DELETE FROM sessions WHERE token_hash = ?').bind(await sha256(token)).run();
        return json(request, { success: true }, 200, { 'Set-Cookie': sessionCookie('', 0) });
      }
      return json(request, { error: 'Not found' }, 404);
    }

    if (url.pathname === '/history' && request.method === 'GET') {
      const user = await currentUser(request, env);
      if (!user) return json(request, { error: 'Требуется вход.' }, 401);
      const chatId = url.searchParams.get('chatId');
      if (chatId) {
        const chat = await env.DB.prepare('SELECT id FROM chats WHERE id = ? AND user_id = ?').bind(chatId, user.id).first();
        if (!chat) return json(request, { error: 'Чат не найден.' }, 404);
        const messages = await env.DB.prepare('SELECT role, content, created_at FROM messages WHERE chat_id = ? ORDER BY created_at ASC').bind(chatId).all();
        return json(request, { messages: messages.results });
      }
      const result = await env.DB.prepare('SELECT id, title, created_at, updated_at FROM chats WHERE user_id = ? ORDER BY updated_at DESC LIMIT 50').bind(user.id).all();
      return json(request, { chats: result.results });
    }
    if (url.pathname === '/history' && request.method === 'DELETE') {
      const user = await currentUser(request, env);
      if (!user) return json(request, { error: 'Требуется вход.' }, 401);
      const chatId = url.searchParams.get('chatId');
      if (!chatId) return json(request, { error: 'chatId is required' }, 400);
      const owned = await env.DB.prepare('SELECT id FROM chats WHERE id = ? AND user_id = ?').bind(chatId, user.id).first();
      if (!owned) return json(request, { error: 'Чат не найден.' }, 404);
      await env.DB.batch([
        env.DB.prepare('DELETE FROM messages WHERE chat_id = ?').bind(chatId),
        env.DB.prepare('DELETE FROM chats WHERE id = ? AND user_id = ?').bind(chatId, user.id)
      ]);
      return json(request, { success: true });
    }

    if (url.pathname !== '/chat' || request.method !== 'POST') {
      if (request.method === 'GET' && env.ASSETS) return env.ASSETS.fetch(request);
      return json(request, { error: 'Not found' }, 404);
    }
    const user = await currentUser(request, env);
    if (!user) return json(request, { error: 'Для чата войди в аккаунт VORTEX AI.' }, 401);
    if (!env.GEMINI_API_KEY) return json(request, { error: 'GEMINI_API_KEY is not configured' }, 500);
    try {
      const body = await request.json();
      const message = typeof body.message === 'string' ? body.message.trim() : '';
      const image = typeof body.image === 'string' && body.image.startsWith('data:image/') ? body.image : null;
      const chatId = typeof body.chatId === 'string' && body.chatId ? body.chatId : crypto.randomUUID();
      if (!message) return json(request, { error: 'Message is required' }, 400);
      if (message.length > 12000) return json(request, { error: 'Message is too long' }, 413);
      let chat = await env.DB.prepare('SELECT id FROM chats WHERE id = ? AND user_id = ?').bind(chatId, user.id).first();
      if (!chat) {
        const exists = await env.DB.prepare('SELECT id FROM chats WHERE id = ?').bind(chatId).first();
        if (exists) return json(request, { error: 'Chat not found' }, 404);
        await env.DB.prepare('INSERT INTO chats (id, user_id, title) VALUES (?, ?, ?)').bind(chatId, user.id, message.slice(0, 80)).run();
      }
      const previous = await env.DB.prepare('SELECT role, content FROM messages WHERE chat_id = ? ORDER BY created_at DESC LIMIT 24').bind(chatId).all();
      const contents = previous.results.reverse().map(item => ({ role: item.role === 'assistant' ? 'model' : 'user', parts: [{ text: item.content }] }));
      const parts = [{ text: message }];
      if (image) {
        const match = image.match(/^data:(image\/[\w.+-]+);base64,(.+)$/);
        if (match && match[2].length < 7000000) parts.push({ inlineData: { mimeType: match[1], data: match[2] } });
      }
      contents.push({ role: 'user', parts });
      let lastError = 'Unknown error';
      for (const model of MODELS) {
        const response = await fetch(`https://generativelanguage.googleapis.com/v1beta/models/${model}:generateContent?key=${env.GEMINI_API_KEY}`, {
          method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ contents })
        });
        const result = await response.json();
        if (response.ok) {
          const answer = result?.candidates?.[0]?.content?.parts?.map(part => part.text || '').join('') || 'Не удалось получить ответ.';
          await env.DB.batch([
            env.DB.prepare('INSERT INTO messages (id, chat_id, role, content) VALUES (?, ?, ?, ?)').bind(crypto.randomUUID(), chatId, 'user', message),
            env.DB.prepare('INSERT INTO messages (id, chat_id, role, content) VALUES (?, ?, ?, ?)').bind(crypto.randomUUID(), chatId, 'assistant', answer),
            env.DB.prepare('UPDATE chats SET updated_at = CURRENT_TIMESTAMP WHERE id = ? AND user_id = ?').bind(chatId, user.id)
          ]);
          return json(request, { text: answer, chatId });
        }
        lastError = result?.error?.message || lastError;
        if (![429, 500, 503].includes(response.status)) break;
      }
      return json(request, { error: 'Gemini request failed', details: lastError }, 502);
    } catch (error) {
      return json(request, { error: 'Не удалось обработать запрос.' }, 400);
    }
  }
};
