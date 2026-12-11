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
    'Access-Control-Allow-Methods': 'GET,POST,PUT,PATCH,DELETE,OPTIONS',
    'Access-Control-Allow-Headers': 'Authorization,Content-Type,X-Teams',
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
// ---- Time compartilhado: vários usuários editam o mesmo time (elenco, tática, cores, jogadas) ----
const MAX_MEMBERS = 10;
const kfresh = (env, k) => env.KV.get(k, { type: 'json', cacheTtl: 30 });
const label = u => (u && (u.name || u.email)) || 'Conta';
// ---- Vários times por conta: lista em teams:<uid> = {list:[{id,name,c}], cur}. O time 'main' usa as chaves antigas. ----
const MAX_TEAMS = 20;
const ownKeys = (uid, id) => id === 'main' ? { stateKey: 'state:' + uid, playPre: 'play:' + uid + ':' } : { stateKey: 'xstate:' + uid + ':' + id, playPre: 'xplay:' + uid + ':' + id + ':' };
// O KV pode devolver uma cópia antiga por alguns segundos depois de gravar. O app manda a última lista que recebeu
// (com o carimbo 'at'); se a do KV for mais velha, vale a do app. Só afeta as chaves da própria conta.
const okTid = id => id === 'main' || /^[0-9a-f]{12}$/.test(id);
function parseHint(req) {
  try {
    const raw = req.headers.get('X-Teams'); if (!raw || raw.length > 6000) return null;
    const o = JSON.parse(decodeURIComponent(raw)), at = Number(o.at) || 0;
    const list = (Array.isArray(o.list) ? o.list : []).filter(x => x && okTid(String(x.id))).slice(0, MAX_TEAMS).map(x => ({ id: String(x.id), name: okName(x.name), c: okColor(x.c) }));
    const cur = o.cur === 'shared' || (typeof o.cur === 'string' && list.some(x => x.id === o.cur)) ? o.cur : null;
    return at && list.length && list[0].id === 'main' ? { list, cur, at } : null;
  } catch (e) { return null; }
}
async function teamsGet(env, me) {
  const r = await kget(env, 'teams:' + me.id), kv = r && Array.isArray(r.list) && r.list.length ? r : null, h = me.hint;
  const best = h && (!kv || (kv.at || 0) < h.at) ? h : kv;
  return best ? { list: best.list.map(x => ({ ...x })), cur: best.cur, at: best.at || 0 } : { list: [{ id: 'main', name: '', c: null }], cur: null, at: 0 };
}
const okColor = c => typeof c === 'string' && c.length <= 40 ? c : null;
const okName = n => String(n || '').replace(/[\u0000-\u001f]/g, '').trim().slice(0, 40);
async function workspace(env, me) {
  const u = await kget(env, 'uid:' + me.id), tl = await teamsGet(env, me);
  let t = null;
  if (u && u.team) { t = await kfresh(env, 'team:' + u.team); if (!(t && (t.owner === me.id || (t.members || []).includes(me.id)))) t = null; }
  const own = !!t && t.owner === me.id, src = t && (t.src || 'main');
  let cur = tl.cur;
  if (cur == null) cur = t ? (own ? src : 'shared') : tl.list[0].id;
  if (cur === 'shared' ? !(t && !own) : !tl.list.some(x => x.id === cur)) cur = tl.list[0].id;
  const base = { u, tl, cur, mt: t ? u.team : null, mteam: t, mown: own };
  if (t && (cur === 'shared' || (own && src === cur))) return { ...base, tid: u.team, team: t, stateKey: 'tstate:' + u.team, playPre: 'tplay:' + u.team + ':' };
  return { ...base, tid: null, team: null, ...ownKeys(me.id, cur) };
}
async function teamsOut(env, w) {
  const list = w.tl.list.map(x => ({ id: x.id, name: x.name || '', c: x.c || null, ...(w.mown && (w.mteam.src || 'main') === x.id ? { shared: true, c: w.mteam.c || x.c || null } : {}) }));
  if (w.mt && !w.mown) list.push({ id: 'shared', name: w.mteam.name || '', c: w.mteam.c || null, guest: true, ownerLabel: label(await kget(env, 'uid:' + w.mteam.owner)) });
  return { list, cur: w.cur, at: w.tl.at || 0 };
}
async function teamsPut(env, me, tl, cur) { const at = Math.max(Date.now(), (tl.at || 0) + 1), v = { list: tl.list.map(x => ({ id: x.id, name: x.name || '', c: x.c || null })), cur, at }; await kput(env, 'teams:' + me.id, v); me.hint = v; tl.at = at; tl.cur = cur; }
async function listKeys(env, pre, max = 5000) { const keys = []; let cur; do { const r = await env.KV.list({ prefix: pre, cursor: cur }); keys.push(...r.keys.map(k => k.name)); cur = r.list_complete ? null : r.cursor; } while (cur && keys.length < max); return keys; }
// O KV demora até ~1 min para listar chaves novas; um índice por pasta de jogadas deixa a lista certa na hora.
const pixGet = async (env, pre) => ((await kget(env, 'pix:' + pre)) || {}).ids || [];
const pixSet = (env, pre, ids) => ids.length ? kput(env, 'pix:' + pre, { ids: [...new Set(ids)].slice(-MAX_PLAYS) }) : env.KV.delete('pix:' + pre);
async function playKeys(env, pre) { return [...new Set([...(await listKeys(env, pre)), ...(await pixGet(env, pre)).map(id => pre + id)])]; }
async function copyPrefix(env, from, to) { const ids = []; for (const k of await playKeys(env, from)) { const v = await kget(env, k); if (v) { const id = k.slice(from.length); await kput(env, to + id, v); ids.push(id); } } await pixSet(env, to, [...(await pixGet(env, to)), ...ids]); }
async function teamInfo(env, me, tid, t) {
  const ids = [t.owner, ...(t.members || [])], us = await Promise.all(ids.map(id => kget(env, 'uid:' + id)));
  return { id: tid, owner: t.owner === me.id, ownerLabel: label(us[0]), members: ids.map((id, i) => ({ id, label: label(us[i]), owner: i === 0, me: id === me.id })), code: t.owner === me.id ? t.code : undefined };
}
const newCode = () => b64(rnd(9)).replace(/\+/g, '-').replace(/\//g, '_');
async function endTeam(env, tid, t, copyBackTo) {
  // Encerra o compartilhamento: devolve o time ao dono (se pedido) e tira todos do time.
  if (copyBackTo) {
    const st = await kget(env, 'tstate:' + tid);
    const ok = ownKeys(copyBackTo, t.src || 'main');
    if (st) await kput(env, ok.stateKey, { state: st.state, updated: Date.now() });
    for (const k of await playKeys(env, ok.playPre)) await env.KV.delete(k);
    await env.KV.delete('pix:' + ok.playPre);
    await copyPrefix(env, 'tplay:' + tid + ':', ok.playPre);
  }
  for (const id of [t.owner, ...(t.members || [])]) { const u = await kget(env, 'uid:' + id); if (u && u.team === tid) { delete u.team; await kput(env, 'uid:' + id, u); } }
  const del = ['team:' + tid, 'tstate:' + tid, 'tpv:' + tid, 'pix:tplay:' + tid + ':', ...(await playKeys(env, 'tplay:' + tid + ':'))];
  if (t.code) del.push('invite:' + t.code);
  await Promise.all(del.map(k => env.KV.delete(k)));
}
const bumpPv = (env, tid) => kput(env, 'tpv:' + tid, { pv: Date.now() });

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

      const me = await auth(req, env); if (me) me.hint = parseHint(req);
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
        const w = await workspace(env, me);
        if (w.mt && w.mown) await endTeam(env, w.mt, w.mteam, null);
        else if (w.mt) { w.mteam.members = w.mteam.members.filter(x => x !== me.id); await kput(env, 'team:' + w.mt, w.mteam); }
        const xdel = ['teams:' + me.id];
        for (const x of w.tl.list) if (x.id !== 'main') { const k = ownKeys(me.id, x.id); xdel.push(k.stateKey, 'pix:' + k.playPre, ...(await playKeys(env, k.playPre))); }
        await Promise.all(xdel.map(k => env.KV.delete(k)));
        const u = await kget(env, 'uid:' + me.id), del = ['uid:' + me.id, 'state:' + me.id, 'sess:' + me.token, 'pix:play:' + me.id + ':', ...(await playKeys(env, 'play:' + me.id + ':'))];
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
        const w = await workspace(env, me), r = await (w.tid ? kfresh : kget)(env, w.stateKey), pv = w.tid ? ((await kfresh(env, 'tpv:' + w.tid)) || {}).pv || 0 : 0;
        const since = +url.searchParams.get('since') || 0;
        if (since && r && r.updated === since) return json(h, { same: true, updated: r.updated, team: w.tid, pv });
        return json(h, r ? { state: r.state, updated: r.updated, team: w.tid, pv } : { state: null, team: w.tid, pv });
      }
      if (p === '/state' && req.method === 'PUT') {
        const b = await body(req, MAX_STATE);
        if (!b.state || typeof b.state !== 'object') return err(h, 400, 'Dados inválidos.');
        const w = await workspace(env, me), now = Date.now();
        if (w.tid && b.base) { const cur = await kfresh(env, w.stateKey); if (cur && cur.updated !== +b.base) return json(h, { conflict: true, state: cur.state, updated: cur.updated, team: w.tid }, 409); }
        await kput(env, w.stateKey, { state: b.state, updated: now, by: me.id });
        const c = okColor(b.state.myC);
        if (w.tid) { if (c && w.team.c !== c) { const t = await kget(env, 'team:' + w.tid); if (t) await kput(env, 'team:' + w.tid, { ...t, c }); } }
        else { const e = w.tl.list.find(x => x.id === w.cur); if (e && c && (e.c !== c || w.tl.cur !== w.cur)) { e.c = c; await teamsPut(env, me, w.tl, w.cur); } }
        return json(h, { ok: true, updated: now, team: w.tid });
      }

      if (p === '/team' && req.method === 'GET') {
        const w = await workspace(env, me);
        return json(h, { team: w.tid ? await teamInfo(env, me, w.tid, w.team) : null });
      }
      if (p === '/team' && req.method === 'POST') {
        const w = await workspace(env, me);
        if (w.tid) return json(h, { team: await teamInfo(env, me, w.tid, w.team) });
        if (w.mt) return err(h, 409, w.mown ? 'Você já compartilha outro time. Pare de compartilhar aquele antes.' : 'Você está no time de outra pessoa. Saia dele antes de compartilhar um time seu.');
        const e = w.tl.list.find(x => x.id === w.cur) || {};
        const tid = hex(rnd(10)), code = newCode(), now = Date.now(), t = { owner: me.id, members: [], code, created: now, src: w.cur, name: e.name || '', c: e.c || null };
        const st = await kget(env, w.stateKey);
        if (st) await kput(env, 'tstate:' + tid, { state: st.state, updated: now, by: me.id });
        await copyPrefix(env, w.playPre, 'tplay:' + tid + ':');
        if (w.tl.cur !== w.cur) await teamsPut(env, me, w.tl, w.cur);
        await kput(env, 'team:' + tid, t); await kput(env, 'invite:' + code, { tid }); await bumpPv(env, tid);
        await kput(env, 'uid:' + me.id, { ...w.u, team: tid });
        return json(h, { team: await teamInfo(env, me, tid, t) }, 201);
      }
      if (p === '/team' && req.method === 'DELETE') {
        const w = await workspace(env, me);
        if (!w.tid) return json(h, { ok: true });
        if (w.team.owner !== me.id) return err(h, 403, 'Só quem criou o time pode parar de compartilhar.');
        await endTeam(env, w.tid, w.team, me.id);
        return json(h, { ok: true });
      }
      if (p === '/team/code' && req.method === 'POST') {
        const w = await workspace(env, me);
        if (!w.tid || w.team.owner !== me.id) return err(h, 403, 'Só quem criou o time pode trocar o convite.');
        if (w.team.code) await env.KV.delete('invite:' + w.team.code);
        const code = newCode(); w.team.code = code;
        await kput(env, 'team:' + w.tid, w.team); await kput(env, 'invite:' + code, { tid: w.tid });
        return json(h, { team: await teamInfo(env, me, w.tid, w.team) });
      }
      if (p === '/team/join' && req.method === 'POST') {
        const b = await body(req, 2_000), code = String(b.code || '').replace(/[^A-Za-z0-9_-]/g, '').slice(0, 24);
        const inv = code && await kget(env, 'invite:' + code), t = inv && await kget(env, 'team:' + inv.tid);
        if (!t) return err(h, 404, 'Convite inválido ou expirado. Peça um link novo.');
        const w = await workspace(env, me);
        if (w.mt === inv.tid) { if (!w.mown) await teamsPut(env, me, w.tl, 'shared'); return json(h, { team: await teamInfo(env, me, inv.tid, t) }); }
        if (w.mt && w.mown) return err(h, 409, 'Você já compartilha o seu time. Pare de compartilhar antes de entrar em outro.');
        if (t.members.length >= MAX_MEMBERS) return err(h, 409, 'Esse time já está com o número máximo de pessoas.');
        if (w.mt) { w.mteam.members = w.mteam.members.filter(x => x !== me.id); await kput(env, 'team:' + w.mt, w.mteam); }
        t.members.push(me.id); await kput(env, 'team:' + inv.tid, t);
        await kput(env, 'uid:' + me.id, { ...w.u, team: inv.tid }); await teamsPut(env, me, w.tl, 'shared');
        return json(h, { team: await teamInfo(env, me, inv.tid, t) });
      }
      if (p === '/team/leave' && req.method === 'POST') {
        const w = await workspace(env, me);
        if (!w.mt) return json(h, { ok: true });
        if (w.mown) return err(h, 400, 'Você criou esse time. Use Parar de compartilhar.');
        w.mteam.members = w.mteam.members.filter(x => x !== me.id); await kput(env, 'team:' + w.mt, w.mteam);
        const u = { ...w.u }; delete u.team; await kput(env, 'uid:' + me.id, u);
        if (w.tl.cur === 'shared' || w.cur === 'shared') await teamsPut(env, me, w.tl, w.tl.list[0].id);
        return json(h, { ok: true });
      }
      const tm = p.match(/^\/team\/members\/([a-f0-9]{24})$/);
      if (tm && req.method === 'DELETE') {
        const w = await workspace(env, me);
        if (!w.tid || w.team.owner !== me.id) return err(h, 403, 'Só quem criou o time pode remover pessoas.');
        w.team.members = w.team.members.filter(x => x !== tm[1]); await kput(env, 'team:' + w.tid, w.team);
        const u = await kget(env, 'uid:' + tm[1]); if (u && u.team === w.tid) { delete u.team; await kput(env, 'uid:' + tm[1], u); }
        return json(h, { team: await teamInfo(env, me, w.tid, w.team) });
      }

      if (p === '/teams' && req.method === 'GET') return json(h, await teamsOut(env, await workspace(env, me)));
      if (p === '/teams' && req.method === 'POST') {
        const b = await body(req, 2_000), w = await workspace(env, me);
        if (w.tl.list.length >= MAX_TEAMS) return err(h, 409, 'Limite de ' + MAX_TEAMS + ' times por conta.');
        const id = hex(rnd(6)); w.tl.list.push({ id, name: okName(b.name), c: okColor(b.c) });
        await teamsPut(env, me, w.tl, id);
        return json(h, await teamsOut(env, await workspace(env, me)), 201);
      }
      if (p === '/teams/cur' && req.method === 'PUT') {
        const b = await body(req, 2_000), w = await workspace(env, me), id = String(b.id || '');
        if (!(id === 'shared' ? w.mt && !w.mown : w.tl.list.some(x => x.id === id))) return err(h, 404, 'Time não encontrado.');
        await teamsPut(env, me, w.tl, id);
        return json(h, await teamsOut(env, await workspace(env, me)));
      }
      const tt = p.match(/^\/teams\/([a-z0-9]{1,16})$/);
      if (tt && req.method === 'PATCH') {
        const b = await body(req, 2_000), w = await workspace(env, me), e = w.tl.list.find(x => x.id === tt[1]);
        if (!e) return err(h, 404, 'Time não encontrado.');
        e.name = okName(b.name); await teamsPut(env, me, w.tl, w.tl.cur);
        if (w.mown && (w.mteam.src || 'main') === e.id) await kput(env, 'team:' + w.mt, { ...w.mteam, name: e.name });
        return json(h, await teamsOut(env, await workspace(env, me)));
      }
      if (tt && req.method === 'DELETE') {
        const w = await workspace(env, me), i = w.tl.list.findIndex(x => x.id === tt[1]);
        if (i < 0) return err(h, 404, 'Time não encontrado.');
        if (w.tl.list.length < 2) return err(h, 400, 'Você precisa ter pelo menos um time.');
        if (w.mown && (w.mteam.src || 'main') === tt[1]) return err(h, 409, 'Esse time está compartilhado. Pare de compartilhar antes de apagar.');
        const k = ownKeys(me.id, tt[1]);
        await Promise.all([k.stateKey, 'pix:' + k.playPre, ...(await playKeys(env, k.playPre))].map(x => env.KV.delete(x)));
        w.tl.list.splice(i, 1);
        await teamsPut(env, me, w.tl, w.cur === tt[1] ? w.tl.list[0].id : w.cur);
        return json(h, await teamsOut(env, await workspace(env, me)));
      }
      if (p === '/plays' && req.method === 'GET') {
        const pre = (await workspace(env, me)).playPre, keys = await playKeys(env, pre);
        const vals = await Promise.all(keys.slice(0, MAX_PLAYS).map(k => kget(env, k)));
        return json(h, { plays: vals.filter(Boolean).sort((a, b) => b.t - a.t) });
      }
      const pm = p.match(/^\/plays\/([A-Za-z0-9_-]{1,40})$/);
      if (pm && req.method === 'PUT') {
        const b = await body(req, MAX_PLAY);
        if (typeof b.json !== 'string') return err(h, 400, 'Dados inválidos.');
        const w = await workspace(env, me);
        await kput(env, w.playPre + pm[1], { id: pm[1], name: String(b.name || 'Jogada').slice(0, 120), mode: +b.mode || null, t: +b.t || Date.now(), json: b.json, f: String(b.f || '').replace(/[\u0000-\u001f]/g, '').trim().slice(0, 40) || undefined });
        const ids = await pixGet(env, w.playPre); if (!ids.includes(pm[1])) await pixSet(env, w.playPre, [...ids, pm[1]]);
        if (w.tid) await bumpPv(env, w.tid);
        return json(h, { ok: true });
      }
      if (pm && req.method === 'DELETE') {
        const w = await workspace(env, me);
        await env.KV.delete(w.playPre + pm[1]); await pixSet(env, w.playPre, (await pixGet(env, w.playPre)).filter(x => x !== pm[1])); if (w.tid) await bumpPv(env, w.tid);
        return json(h, { ok: true });
      }
      return err(h, 404, 'Não encontrado.');
    } catch (e) {
      return err(h, e.status || 500, e.status ? 'Requisição inválida.' : 'Erro no servidor. Tente de novo.');
    }
  },
};
