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

async function newSession(env, userId, sv = 0) {
  const token = hex(rnd(32));
  await kput(env, 'sess:' + token, { uid: userId, sv, exp: Date.now() + SESSION_DAYS * DAY }, SESSION_DAYS * 86400);
  return token;
}
async function auth(req, env) {
  const m = (req.headers.get('Authorization') || '').match(/^Bearer ([a-f0-9]{64})$/);
  if (!m) return null;
  const s = await kget(env, 'sess:' + m[1]);
  if (!s || s.exp < Date.now()) return null;
  const u = await kget(env, 'uid:' + s.uid);
  if (!u || (s.sv || 0) !== (u.sv || 0)) return null;
  return { id: s.uid, email: u.email, name: u.name, token: m[1] };
}
const userByEmail = async (env, email) => { const r = await kget(env, 'email:' + email); return r ? { ...(await kget(env, 'uid:' + r.uid)), id: r.uid } : null; };

// Limite simples contra tentativas repetidas de senha: 8 erros bloqueiam por 15 minutos.
async function blocked(env, key) { const r = await kget(env, 'try:' + key); return r && r.n >= 8; }
async function fail(env, key) { const r = await kget(env, 'try:' + key); await kput(env, 'try:' + key, { n: (r ? r.n : 0) + 1 }, 900); }


// ---- Login com Apple, Google e Meta ----
const PROV = { apple: 'Apple', google: 'Google', meta: 'Facebook' };
const b64u = s => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((s.length + 3) % 4)), c => c.charCodeAt(0));
const jget = async (u, init) => { const r = await fetch(u, init); if (!r.ok) throw Object.assign(new Error('prov'), { status: 401 }); return r.json(); };
const bad = () => Object.assign(new Error('token'), { status: 401 });

async function verifyApple(env, idToken) {
  const [h64, p64, s64] = String(idToken).split('.');
  if (!s64) throw bad();
  const head = JSON.parse(new TextDecoder().decode(b64u(h64))), pl = JSON.parse(new TextDecoder().decode(b64u(p64)));
  const { keys } = await jget('https://appleid.apple.com/auth/keys');
  const jwk = keys.find(k => k.kid === head.kid);
  if (!jwk || head.alg !== 'RS256') throw bad();
  const key = await crypto.subtle.importKey('jwk', jwk, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);
  const ok = await crypto.subtle.verify('RSASSA-PKCS1-v1_5', key, b64u(s64), enc.encode(h64 + '.' + p64));
  if (!ok || pl.iss !== 'https://appleid.apple.com' || pl.aud !== env.APPLE_CLIENT_ID || pl.exp * 1000 < Date.now()) throw bad();
  return { sub: pl.sub, email: pl.email || null, verified: pl.email_verified === true || pl.email_verified === 'true' };
}
async function verifyGoogle(env, accessToken) {
  const t = await jget('https://oauth2.googleapis.com/tokeninfo?access_token=' + encodeURIComponent(accessToken));
  if (t.aud !== env.GOOGLE_CLIENT_ID && t.azp !== env.GOOGLE_CLIENT_ID) throw bad();
  const u = await jget('https://openidconnect.googleapis.com/v1/userinfo', { headers: { Authorization: 'Bearer ' + accessToken } });
  if (!u.sub) throw bad();
  return { sub: u.sub, email: u.email || null, verified: u.email_verified === true, name: u.name || null };
}
async function verifyMeta(env, accessToken) {
  const q = 'access_token=' + encodeURIComponent(accessToken);
  const app = await jget('https://graph.facebook.com/v21.0/app?' + q);
  if (String(app.id) !== String(env.META_APP_ID)) throw bad();
  const u = await jget('https://graph.facebook.com/v21.0/me?fields=id,name,email&' + q);
  if (!u.id) throw bad();
  return { sub: u.id, email: u.email || null, verified: !!u.email, name: u.name || null };
}

async function oauthLogin(env, prov, b) {
  const cfg = { apple: env.APPLE_CLIENT_ID, google: env.GOOGLE_CLIENT_ID, meta: env.META_APP_ID }[prov];
  if (!cfg) throw Object.assign(new Error('off'), { status: 400, msg: `Login com ${PROV[prov]} ainda não está disponível.` });
  const v = await (prov === 'apple' ? verifyApple : prov === 'google' ? verifyGoogle : verifyMeta)(env, String(b.token || ''));
  const email = v.email ? String(v.email).toLowerCase() : null;
  const name = (v.name || String(b.name || '').trim()).slice(0, 60) || null;
  const link = await kget(env, `oauth:${prov}:${v.sub}`);
  let uid = link && link.uid, u = uid && await kget(env, 'uid:' + uid), created = false;
  if (!u && email && v.verified) {
    const r = await kget(env, 'email:' + email);
    if (r) {
      uid = r.uid; u = await kget(env, 'uid:' + uid);
      // O e-mail do cadastro com senha nunca foi confirmado. Quem prova ser dono dele pelo provedor
      // assume a conta: a senha antiga deixa de valer e as sessões abertas caem.
      if (u && u.hash) { delete u.hash; delete u.salt; u.sv = (u.sv || 0) + 1; }
    }
  }
  if (!u) {
    uid = hex(rnd(12)); u = { email, name, created: Date.now(), providers: [] }; created = true;
    if (email) await kput(env, 'email:' + email, { uid });
  }
  if (!(u.providers || []).includes(prov)) u.providers = [...(u.providers || []), prov];
  if (!u.name && name) u.name = name;
  await kput(env, 'uid:' + uid, u);
  await kput(env, `oauth:${prov}:${v.sub}`, { uid });
  return { token: await newSession(env, uid, u.sv || 0), user: { email: u.email, name: u.name, provider: prov }, created };
}
const provList = u => (u.providers || []).map(p => PROV[p]).join(' ou ');

const EMAIL = /^[^\s@]{1,64}@[^\s@]{1,190}\.[^\s@]{2,}$/;

export default {
  async fetch(req, env) {
    const h = cors(req, env);
    if (req.method === 'OPTIONS') return new Response(null, { status: 204, headers: h });
    const url = new URL(req.url), p = url.pathname.replace(/\/+$/, '') || '/';
    try {
      if (p === '/' && req.method === 'GET') return json(h, { ok: true, app: 'pitchside' });

      if (p === '/config' && req.method === 'GET') return json(h, { apple: env.APPLE_CLIENT_ID || null, google: env.GOOGLE_CLIENT_ID || null, meta: env.META_APP_ID || null });

      const om = p.match(/^\/oauth\/(apple|google|meta)$/);
      if (om && req.method === 'POST') {
        try { return json(h, await oauthLogin(env, om[1], await body(req, 20_000))); }
        catch (e) { return err(h, e.status || 500, e.msg || (e.status === 401 ? `Não deu para confirmar o login com ${PROV[om[1]]}. Tente de novo.` : 'Erro no servidor. Tente de novo.')); }
      }

      if (p === '/signup' && req.method === 'POST') {
        const b = await body(req, 10_000);
        const email = String(b.email || '').trim().toLowerCase(), pass = String(b.password || ''), name = String(b.name || '').trim().slice(0, 60);
        if (!EMAIL.test(email)) return err(h, 400, 'E-mail inválido.');
        if (pass.length < 6 || pass.length > 200) return err(h, 400, 'A senha precisa ter pelo menos 6 caracteres.');
        const ex = await userByEmail(env, email);
        if (ex) return err(h, 409, ex.hash ? 'Já existe uma conta com esse e-mail. Use Entrar.' : `Esse e-mail já entra com ${provList(ex)}. Use o botão correspondente.`);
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
        if (u && !u.hash) return err(h, 401, `Essa conta entra com ${provList(u)}. Use o botão correspondente.`);
        if (!u || !same(await hashPass(pass, u.salt), u.hash)) { await fail(env, key); return err(h, 401, 'E-mail ou senha incorretos.'); }
        await env.KV.delete('try:' + key);
        return json(h, { token: await newSession(env, u.id, u.sv || 0), user: { email: u.email, name: u.name } });
      }

      // Link público de uma jogada compartilhada: só leitura, sem login.
      const sh = p.match(/^\/share\/([A-Za-z0-9_-]{8,24})$/);
      if (sh && req.method === 'GET') {
        const v = await kget(env, 'share:' + sh[1]);
        if (!v) return err(h, 404, 'Jogada não encontrada. O link pode ter sido apagado.');
        return json(h, { name: v.name, state: v.state, created: v.created });
      }

      const me = await auth(req, env);
      if (!me) return err(h, 401, 'Sessão expirada. Entre de novo.');

      if (p === '/me' && req.method === 'GET') return json(h, { user: { email: me.email, name: me.name } });
      if (p === '/share' && req.method === 'POST') {
        const b = await body(req, MAX_PLAY);
        if (!b.state || typeof b.state !== 'object' || !b.state.mode || !Array.isArray(b.state.arrows) || !b.state.arrows.length) return err(h, 400, 'Dados inválidos.');
        const id = b64(rnd(9)).replace(/\+/g, '-').replace(/\//g, '_'), now = Date.now();
        await kput(env, 'share:' + id, { name: String(b.name || '').trim().slice(0, 120) || null, state: b.state, uid: me.id, created: now });
        await kput(env, 'myshare:' + me.id + ':' + id, { created: now });
        return json(h, { id }, 201);
      }

      if (p === '/account' && req.method === 'DELETE') {
        // Apaga a conta e tudo o que foi salvo nela: dados, jogadas, logins com Google/Facebook e a sessão.
        const u = await kget(env, 'uid:' + me.id), del = ['uid:' + me.id, 'state:' + me.id, 'sess:' + me.token];
        if (u && u.email) { const r = await kget(env, 'email:' + u.email); if (r && r.uid === me.id) del.push('email:' + u.email); }
        for (const pre of ['play:' + me.id + ':', 'myshare:' + me.id + ':', 'oauth:']) {
          let cur; do {
            const r = await env.KV.list({ prefix: pre, cursor: cur });
            if (pre === 'oauth:') { for (const k of r.keys) { const v = await kget(env, k.name); if (v && v.uid === me.id) del.push(k.name); } }
            else for (const k of r.keys) { del.push(k.name); if (pre.startsWith('myshare:')) del.push('share:' + k.name.slice(pre.length)); }
            cur = r.list_complete ? null : r.cursor;
          } while (cur);
        }
        await Promise.all(del.map(k => env.KV.delete(k)));
        return json(h, { ok: true });
      }
      if (p === '/logout' && req.method === 'POST') { await env.KV.delete('sess:' + me.token); return json(h, { ok: true }); }

      if (p === '/password' && req.method === 'POST') {
        const b = await body(req, 10_000);
        const u = await kget(env, 'uid:' + me.id);
        if (!u.hash) return err(h, 400, 'Essa conta não usa senha.');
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
