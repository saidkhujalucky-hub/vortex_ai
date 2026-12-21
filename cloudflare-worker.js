const MODELS = ['gemini-3.1-flash-lite', 'gemini-3.8-flash', 'gemini-3.8-flash-lite'];

function corsHeaders(origin = '*') {
  return {
    'Access-Control-Allow-Origin': origin,
    'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type',
    'Content-Type': 'application/json; charset=utf-8'
  };
}

function json(data, status = 200, origin = '*') {
  return new Response(JSON.stringify(data), { status, headers: corsHeaders(origin) });
}

export default {
  async fetch(request, env) {
    const origin = request.headers.get('Origin') || '*';
    if (request.method === 'OPTIONS') return new Response(null, { headers: corsHeaders(origin) });
    const url = new URL(request.url);
    if (url.pathname === '/history' && request.method === 'GET') {
      if (!env.DB) return json({ chats: [], configured: false }, 200, origin);
      const userId = url.searchParams.get('userId');
      if (!userId) return json({ error: 'userId is required' }, 400, origin);
      const chatIdQuery = url.searchParams.get('chatId');
      if (chatIdQuery) {
        const chat = await env.DB.prepare('SELECT id FROM chats WHERE id = ? AND user_id = ?').bind(chatIdQuery, userId).first();
        if (!chat) return json({ error: 'Chat not found' }, 404, origin);
        const messages = await env.DB.prepare('SELECT role, content, created_at FROM messages WHERE chat_id = ? ORDER BY created_at ASC').bind(chatIdQuery).all();
        return json({ messages: messages.results, configured: true }, 200, origin);
      }
      const result = await env.DB.prepare('SELECT id, title, created_at, updated_at FROM chats WHERE user_id = ? ORDER BY updated_at DESC LIMIT 50').bind(userId).all();
      return json({ chats: result.results, configured: true }, 200, origin);
    }
    if (url.pathname !== '/chat' || request.method !== 'POST') { if (request.method === 'GET' && env.ASSETS) return env.ASSETS.fetch(request); return json({ error: 'Use POST /chat or GET /history' }, 404, origin); }
    if (!env.GEMINI_API_KEY) return json({ error: 'GEMINI_API_KEY is not configured' }, 500, origin);

    try {
      const body = await request.json();
      const message = typeof body.message === 'string' ? body.message.trim() : '';
      const image = typeof body.image === 'string' && body.image.startsWith('data:image/') ? body.image : null;
      const userId = typeof body.userId === 'string' && body.userId ? body.userId : crypto.randomUUID();
      const chatId = typeof body.chatId === 'string' && body.chatId ? body.chatId : crypto.randomUUID();
      if (!message) return json({ error: 'Message is required' }, 400, origin);
      if (message.length > 12000) return json({ error: 'Message is too long' }, 413, origin);

      const contents = [];
      if (env.DB) {
        const previous = await env.DB.prepare('SELECT role, content FROM messages WHERE chat_id = ? ORDER BY created_at DESC LIMIT 24').bind(chatId).all();
        previous.results.reverse().forEach(item => contents.push({ role: item.role === 'assistant' ? 'model' : 'user', parts: [{ text: item.content }] }));
      }
      const parts = [{ text: message }];
      if (image) { const match = image.match(/^data:(image\/[\w.+-]+);base64,(.+)$/); if (match && match[2].length < 7000000) parts.push({ inlineData: { mimeType: match[1], data: match[2] } }); }
      contents.push({ role: 'user', parts });
      let lastError = 'Unknown error';
      for (const model of MODELS) {
        const response = await fetch(`https://generativelanguage.googleapis.com/v1beta/models/${model}:generateContent?key=${env.GEMINI_API_KEY}`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ contents }) });
        const result = await response.json();
        if (response.ok) {
          const text = result?.candidates?.[0]?.content?.parts?.map(part => part.text || '').join('') || 'Не удалось получить ответ.';
          if (env.DB) {
            await env.DB.batch([
              env.DB.prepare('INSERT OR IGNORE INTO users (id) VALUES (?)').bind(userId),
              env.DB.prepare('INSERT OR IGNORE INTO chats (id, user_id, title) VALUES (?, ?, ?)').bind(chatId, userId, message.slice(0, 80)),
              env.DB.prepare('INSERT INTO messages (id, chat_id, role, content) VALUES (?, ?, ?, ?)').bind(crypto.randomUUID(), chatId, 'user', message),
              env.DB.prepare('INSERT INTO messages (id, chat_id, role, content) VALUES (?, ?, ?, ?)').bind(crypto.randomUUID(), chatId, 'assistant', text),
              env.DB.prepare('UPDATE chats SET updated_at = CURRENT_TIMESTAMP WHERE id = ?').bind(chatId)
            ]);
          }
          return json({ text, userId, chatId }, 200, origin);
        }
        lastError = result?.error?.message || lastError;
        if (![429, 500, 503].includes(response.status)) break;
      }
      return json({ error: 'Gemini request failed', details: lastError }, 502, origin);
    } catch (error) {
      return json({ error: 'Invalid request' }, 400, origin);
    }
  }
};
