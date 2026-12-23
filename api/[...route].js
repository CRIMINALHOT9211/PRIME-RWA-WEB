const crypto = require('crypto');

const UPSTASH_URL = process.env.UPSTASH_REDIS_REST_URL;
const UPSTASH_TOKEN = process.env.UPSTASH_REDIS_REST_TOKEN;
const VPLINK_API_URL = process.env.VPLINK_API_URL || 'https://vplink.in/api';
const VPLINK_API_TOKEN = process.env.VPLINK_API_TOKEN;
const SESSION_TTL = 600;       // shortener session expires after 10 minutes
const MIN_WAIT_MS = 120000;    // minimum 2 minutes
const ACCESS_TTL = 86400;      // successful verification: 24 hours
const BYPASS_TTL = 86400;
const MAX_BYPASS = 5;

function send(res, status, body, headers = {}) {
  res.statusCode = status;
  for (const [k, v] of Object.entries(headers)) res.setHeader(k, v);
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.end(JSON.stringify(body));
}
function getIp(req) {
  const xff = req.headers['x-forwarded-for'];
  return String(xff || req.headers['x-real-ip'] || req.socket?.remoteAddress || 'unknown').split(',')[0].trim().slice(0, 80);
}
function cookies(req) {
  const out = {};
  String(req.headers.cookie || '').split(';').forEach(part => {
    const i = part.indexOf('='); if (i > 0) { try { out[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim()); } catch (_) {} }
  });
  return out;
}
async function redis(command) {
  if (!UPSTASH_URL || !UPSTASH_TOKEN) throw new Error('Upstash environment variables missing');
  const r = await fetch(UPSTASH_URL, { method:'POST', headers:{ Authorization:`Bearer ${UPSTASH_TOKEN}`, 'Content-Type':'application/json' }, body:JSON.stringify(command) });
  const j = await r.json(); if (!r.ok || j.error) throw new Error(j.error || 'Redis request failed'); return j.result;
}
async function getJson(key) { const v = await redis(['GET', key]); if (!v) return null; try { return typeof v === 'string' ? JSON.parse(v) : v; } catch (_) { return null; } }
async function setJson(key, value, ttl) { return redis(['SET', key, JSON.stringify(value), 'EX', ttl]); }
function safeReturnTo(v) { return typeof v === 'string' && /^#\/[A-Za-z0-9_~%./-]*$/.test(v) ? v : '#/'; }
function cookieHeader(token, maxAge) { return `pg_access=${encodeURIComponent(token)}; Path=/; Max-Age=${maxAge}; HttpOnly; Secure; SameSite=Lax`; }
function getAction(req) { const u = new URL(req.url, `https://${req.headers.host || 'localhost'}`); return { action:u.pathname.split('/').filter(Boolean).pop() || '', url:u }; }

module.exports = async (req, res) => {
  res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate');
  try {
    const { action, url } = getAction(req);
    const ip = getIp(req);
    const blocked = await redis(['EXISTS', `pg:block:${ip}`]);

    if (action === 'access' && req.method === 'GET') {
      if (blocked) return send(res, 403, { allowed:false, blocked:true, error:'Too many bypass attempts. 24 hours baad try karo.' });
      const token = cookies(req).pg_access;
      if (!token) return send(res, 200, { allowed:false });
      const grant = await getJson(`pg:grant:${token}`);
      return send(res, 200, { allowed:!!grant });
    }

    if (action === 'shorten' && req.method === 'POST') {
      if (blocked) return send(res, 403, { error:'Too many bypass attempts. 24 hours baad try karo.' });
      if (!VPLINK_API_TOKEN) return send(res, 500, { error:'VPLINK_API_TOKEN missing in Vercel environment variables.' });
      let body = ''; for await (const chunk of req) body += chunk; const data = body ? JSON.parse(body) : {};
      const sid = crypto.randomUUID();
      const returnTo = safeReturnTo(data.returnTo);
      const callback = `https://${req.headers.host}/api/return?sid=${encodeURIComponent(sid)}`;
      await setJson(`pg:sess:${sid}`, { ip, createdAt:Date.now(), returnTo, used:false }, SESSION_TTL);
      const api = new URL(VPLINK_API_URL);
      api.searchParams.set('api', VPLINK_API_TOKEN);
      api.searchParams.set('url', callback);
      api.searchParams.set('format', 'json');
      const vr = await fetch(api.toString(), { method:'GET', headers:{'Accept':'application/json'} });
      const raw = await vr.text(); let result;
      try { result = JSON.parse(raw); } catch (_) { result = null; }
      const shortUrl = result && (result.shortenedUrl || result.shortened_url || result.shorturl || result.url);
      if (!vr.ok || !shortUrl || result.status === 'error') {
        await redis(['DEL', `pg:sess:${sid}`]);
        return send(res, 502, { error:(result && (result.message || result.error)) || 'VPlink shortener error. Check API token and account.' });
      }
      return send(res, 200, { url:shortUrl, expiresIn:SESSION_TTL });
    }

    if (action === 'return' && req.method === 'GET') {
      const sid = url.searchParams.get('sid');
      if (!sid) { res.statusCode=400; return res.end('Missing session'); }
      const sess = await getJson(`pg:sess:${sid}`);
      if (!sess || sess.used) { res.statusCode=410; return res.end('This verification link has expired. Return to PRIME GHOST and create a new link.'); }
      res.statusCode = 302;
      res.setHeader('Location', `/?verify_sid=${encodeURIComponent(sid)}${safeReturnTo(sess.returnTo)}`);
      return res.end();
    }

    if (action === 'verify' && req.method === 'POST') {
      if (blocked) return send(res, 403, { allowed:false, error:'Too many bypass attempts. 24 hours baad try karo.' });
      let body = ''; for await (const chunk of req) body += chunk; const data = body ? JSON.parse(body) : {};
      const sid = String(data.sid || ''); if (!/^[0-9a-f-]{36}$/i.test(sid)) return send(res, 400, { allowed:false, error:'Invalid verification session.' });
      const key = `pg:sess:${sid}`; const sess = await getJson(key);
      if (!sess || sess.used) return send(res, 410, { allowed:false, error:'Verification link expire ho chuka hai. Naya link banao.' });
      if (sess.ip !== ip) { await redis(['DEL', key]); return send(res, 403, { allowed:false, error:'Verification session IP mismatch. Naya link banao.' }); }
      // Consume session before checking elapsed time: one SID can count as only one bypass attempt.
      await redis(['DEL', key]);
      const elapsed = Date.now() - Number(sess.createdAt || 0);
      if (elapsed < MIN_WAIT_MS) {
        const count = Number(await redis(['INCR', `pg:bypass:${ip}`]));
        if (count === 1) await redis(['EXPIRE', `pg:bypass:${ip}`, BYPASS_TTL]);
        if (count >= MAX_BYPASS) { await redis(['SET', `pg:block:${ip}`, '1', 'EX', BYPASS_TTL]); return send(res, 403, { allowed:false, blocked:true, error:'5 bypass attempts ho gaye. IP 24 hours ke liye blocked hai.' }); }
        return send(res, 429, { allowed:false, error:`2 minutes complete nahi hue. Bypass attempt ${count}/${MAX_BYPASS}. Naya link generate karo.` });
      }
      const token = crypto.randomUUID();
      await setJson(`pg:grant:${token}`, { ip, createdAt:Date.now() }, ACCESS_TTL);
      res.setHeader('Set-Cookie', cookieHeader(token, ACCESS_TTL));
      return send(res, 200, { allowed:true, expiresIn:ACCESS_TTL });
    }

    return send(res, 404, { error:'API route not found.' });
  } catch (e) {
    console.error('PRIME GHOST access API:', e);
    return send(res, 500, { error:'Server error: ' + (e.message || 'unknown') });
  }
};
