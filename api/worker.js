// Pitchside API: contas (e-mail + senha) e dados salvos por usuário.
const DAY = 864e5, SESSION_DAYS = 90, ITER = 100000;
const MAX_STATE = 900_000, MAX_PLAY = 400_000, MAX_PLAYS = 500;

const enc = new TextEncoder();
const b64 = buf => btoa(String.fromCharCode(...new Uint8Array(buf)));
const rnd = n => { const a = new Uint8Array(n); crypto.getRandomValues(a); return a; };
const hex = a => [...a].map(x => x.toString(16).padStart(2, '0')).join('');

async function hashPass(pass, saltB64) {
  const salt = Uint8Array.from(atob(saltB64), c => c.charCodeAt(0));
  const key = await crypto.subtle.importKey('raw', enc.encode(pass), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: ITER }, key, 256);
  return b64(bits);
}
function same(a, b) { if (a.length !== b.length) return false; let r = 0; for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i); return r === 0; }

function cors(req, env) {
  const o = req.headers.get('Origin') || '';
  const allowed = (env.ALLOWED_ORIGINS || '').split(',').map(s => s.trim()).filter(Boolean);
  const ok = !allowed.length || allowed.includes(o) || o.startsWith('http://localhost') || o === 'null';
  return {
    'Access-Control-Allow-Origin': ok ? (o || '*') : allowed[0],
    'Access-Control-Allow-Methods': 'GET,POST,PUT,DELETE,OPTIONS',
    'Access-Control-Allow-Headers': 'Authorization,Content-Type',
    'Access-Control-Max-Age': '86400',
    'Vary': 'Origin',
  };
}
const json = (h, data, status = 200) => new Response(JSON.stringify(data), { status, headers: { ...h, 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' } });
const err = (h, status, msg) => json(h, { error: msg }, status);

async function body(req, max = 1_000_000) {
  const t = await req.text();
  if (t.length > max) throw Object.assign(new Error('grande'), { status: 413 });
  try { return t ? JSON.parse(t) : {}; } catch { throw Object.assign(new Error('json'), { status: 400 }); }
}

// Armazenamento no Workers KV.
const kget = (env, k) => env.KV.get(k, 'json');
const kput = (env, k, v, ttl) => env.KV.put(k, JSON.stringify(v), ttl ? { expirationTtl: ttl } : undefined);

async function newSession(env, userId) {
  const token = hex(rnd(32));
  await kput(env, 'sess:' + token, { uid: userId, exp: Date.now() + SESSION_DAYS * DAY }, SESSION_DAYS * 86400);
  return token;
}
async function auth(req, env) {
  const m = (req.headers.get('Authorization') || '').match(/^Bearer ([a-f0-9]{64})$/);
  if (!m) return null;
  const s = await kget(env, 'sess:' + m[1]);
  if (!s || s.exp < Date.now()) return null;
  const u = await kget(env, 'uid:' + s.uid);
  if (!u) return null;
  return { id: s.uid, email: u.email, name: u.name, token: m[1] };
}
const userByEmail = async (env, email) => { const r = await kget(env, 'email:' + email); return r ? { ...(await kget(env, 'uid:' + r.uid)), id: r.uid } : null; };

// Limite simples contra tentativas repetidas de senha: 8 erros bloqueiam por 15 minutos.
async function blocked(env, key) { const r = await kget(env, 'try:' + key); return r && r.n >= 8; }
async function fail(env, key) { const r = await kget(env, 'try:' + key); await kput(env, 'try:' + key, { n: (r ? r.n : 0) + 1 }, 900); }

const EMAIL = /^[^\s@]{1,64}@[^\s@]{1,190}\.[^\s@]{2,}$/;

export default {
  async fetch(req, env) {
    const h = cors(req, env);
    if (req.method === 'OPTIONS') return new Response(null, { status: 204, headers: h });
    const url = new URL(req.url), p = url.pathname.replace(/\/+$/, '') || '/';
    try {
      if (p === '/' && req.method === 'GET') return json(h, { ok: true, app: 'pitchside' });

      if (p === '/signup' && req.method === 'POST') {
        const b = await body(req, 10_000);
        const email = String(b.email || '').trim().toLowerCase(), pass = String(b.password || ''), name = String(b.name || '').trim().slice(0, 60);
        if (!EMAIL.test(email)) return err(h, 400, 'E-mail inválido.');
        if (pass.length < 6 || pass.length > 200) return err(h, 400, 'A senha precisa ter pelo menos 6 caracteres.');
        if (await kget(env, 'email:' + email)) return err(h, 409, 'Já existe uma conta com esse e-mail. Use Entrar.');
        const id = hex(rnd(12)), salt = b64(rnd(16)), hash = await hashPass(pass, salt);
        await kput(env, 'uid:' + id, { email, name: name || null, hash, salt, created: Date.now() });
        await kput(env, 'email:' + email, { uid: id });
        return json(h, { token: await newSession(env, id), user: { email, name } }, 201);
      }

      if (p === '/login' && req.method === 'POST') {
        const b = await body(req, 10_000);
        const email = String(b.email || '').trim().toLowerCase(), pass = String(b.password || '');
        const key = 'login:' + email;
        if (await blocked(env, key)) return err(h, 429, 'Muitas tentativas. Espere 15 minutos e tente de novo.');
        const u = await userByEmail(env, email);
        if (!u || !same(await hashPass(pass, u.salt), u.hash)) { await fail(env, key); return err(h, 401, 'E-mail ou senha incorretos.'); }
        await env.KV.delete('try:' + key);
        return json(h, { token: await newSession(env, u.id), user: { email: u.email, name: u.name } });
      }

      const me = await auth(req, env);
      if (!me) return err(h, 401, 'Sessão expirada. Entre de novo.');

      if (p === '/me' && req.method === 'GET') return json(h, { user: { email: me.email, name: me.name } });
      if (p === '/logout' && req.method === 'POST') { await env.KV.delete('sess:' + me.token); return json(h, { ok: true }); }

      if (p === '/password' && req.method === 'POST') {
        const b = await body(req, 10_000);
        const u = await kget(env, 'uid:' + me.id);
        if (!same(await hashPass(String(b.current || ''), u.salt), u.hash)) return err(h, 401, 'Senha atual incorreta.');
        const np = String(b.password || '');
        if (np.length < 6 || np.length > 200) return err(h, 400, 'A nova senha precisa ter pelo menos 6 caracteres.');
        const salt = b64(rnd(16));
        await kput(env, 'uid:' + me.id, { ...u, hash: await hashPass(np, salt), salt });
        return json(h, { ok: true });
      }

      if (p === '/state' && req.method === 'GET') {
        const r = await kget(env, 'state:' + me.id);
        return json(h, r ? { state: r.state, updated: r.updated } : { state: null });
      }
      if (p === '/state' && req.method === 'PUT') {
        const b = await body(req, MAX_STATE);
        if (!b.state || typeof b.state !== 'object') return err(h, 400, 'Dados inválidos.');
        const now = Date.now();
        await kput(env, 'state:' + me.id, { state: b.state, updated: now });
        return json(h, { ok: true, updated: now });
      }

      if (p === '/plays' && req.method === 'GET') {
        const pre = 'play:' + me.id + ':', keys = [];
        let cur; do { const r = await env.KV.list({ prefix: pre, cursor: cur }); keys.push(...r.keys); cur = r.list_complete ? null : r.cursor; } while (cur && keys.length < MAX_PLAYS);
        const vals = await Promise.all(keys.slice(0, MAX_PLAYS).map(k => kget(env, k.name)));
        return json(h, { plays: vals.filter(Boolean).sort((a, b) => b.t - a.t) });
      }
      const pm = p.match(/^\/plays\/([A-Za-z0-9_-]{1,40})$/);
      if (pm && req.method === 'PUT') {
        const b = await body(req, MAX_PLAY);
        if (typeof b.json !== 'string') return err(h, 400, 'Dados inválidos.');
        await kput(env, 'play:' + me.id + ':' + pm[1], { id: pm[1], name: String(b.name || 'Jogada').slice(0, 120), mode: +b.mode || null, t: +b.t || Date.now(), json: b.json });
        return json(h, { ok: true });
      }
      if (pm && req.method === 'DELETE') {
        await env.KV.delete('play:' + me.id + ':' + pm[1]);
        return json(h, { ok: true });
      }
      return err(h, 404, 'Não encontrado.');
    } catch (e) {
      return err(h, e.status || 500, e.status ? 'Requisição inválida.' : 'Erro no servidor. Tente de novo.');
    }
  },
};
