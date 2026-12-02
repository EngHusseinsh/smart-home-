const express = require('express');
const crypto = require('crypto');
const { Pool } = require('pg');

const url = process.env.DATABASE_URL, ADMIN = process.env.ADMIN_PASSWORD || '';
const HA_URL = (process.env.HA_URL || '').replace(/\/$/, ''), HA_TOKEN = process.env.HA_TOKEN || '';
const haOn = !!(HA_URL && HA_TOKEN);
if (!url) { console.error('DATABASE_URL is required'); process.exit(1); }
if (ADMIN.length < 8) { console.error('ADMIN_PASSWORD must be set (8+ characters)'); process.exit(1); }
const pool = new Pool({ connectionString: url, ssl: /localhost|127\.0\.0\.1/.test(url) ? false : { rejectUnauthorized: false } });
const SECRET = process.env.SESSION_SECRET || crypto.createHash('sha256').update('home:' + ADMIN).digest('hex');

/* ---------- auth ---------- */
const hashPw = (p) => { const s = crypto.randomBytes(16).toString('hex'); return s + ':' + crypto.scryptSync(p, s, 64).toString('hex'); };
const checkPw = (p, st) => { const [s, hex] = String(st).split(':'); if (!s || !hex) return false; const a = Buffer.from(hex, 'hex'), b = crypto.scryptSync(String(p), s, 64); return a.length === b.length && crypto.timingSafeEqual(a, b); };
const DUMMY = hashPw('dummy-password');
const mac = (b) => crypto.createHmac('sha256', SECRET).update(b).digest('base64url');
const sign = (u) => { const b = Buffer.from(JSON.stringify({ u, e: Date.now() + 12 * 3600e3 })).toString('base64url'); return b + '.' + mac(b); };
function verify(tok) {
  if (!tok) return null;
  const [b, sig] = tok.split('.'); if (!b || !sig) return null;
  const x = Buffer.from(mac(b)), y = Buffer.from(sig);
  if (x.length !== y.length || !crypto.timingSafeEqual(x, y)) return null;
  try { const d = JSON.parse(Buffer.from(b, 'base64url').toString()); return d.e > Date.now() ? d.u : null; } catch (e) { return null; }
}
const getCookie = (req, n) => { const m = (req.headers.cookie || '').split(';').map((s) => s.trim()).find((s) => s.startsWith(n + '=')); return m ? m.slice(n.length + 1) : ''; };
const setCookie = (res, v, age) => res.setHeader('Set-Cookie', 'sid=' + v + '; HttpOnly; SameSite=Lax; Path=/; Max-Age=' + age + (process.env.RENDER ? '; Secure' : ''));
const w = (f) => (q, s, n) => Promise.resolve(f(q, s, n)).catch(n);
const bad = (m, status) => Object.assign(new Error(m), { status: status || 400 });
const num = (x) => x != null && x !== '' && isFinite(+x);

/* ---------- data ---------- */
const DEF = [
  ['k', 'k_l', 'light', ['إنارة المطبخ', 'Kitchen lights'], '💡', 60, 0], ['k', 'k_ac', 'ac', ['مكيف المطبخ', 'Kitchen AC'], '❄️', 1200, 0],
  ['k', 'fridge', 'app', ['الثلاجة', 'Refrigerator'], '🧊', 150, 0], ['k', 'oven', 'app', ['الفرن', 'Oven'], '🔥', 2000, 2],
  ['k', 'hood', 'app', ['شفاط المطبخ', 'Cooker hood'], '🌀', 100, 0], ['k', 'micro', 'app', ['المايكرويف', 'Microwave'], '📡', 1000, 6],
  ['k', 'dish', 'app', ['غسالة الصحون', 'Dishwasher'], '🍽️', 1800, 4], ['k', 'wash', 'app', ['الغسالة', 'Washing machine'], '🧺', 500, 5],
  ['k', 'kettle', 'app', ['الغلاية', 'Kettle'], '🫖', 2200, 3], ['k', 'coffee', 'app', ['ماكينة القهوة', 'Coffee maker'], '☕', 900, 7],
  ['h', 'h_l', 'light', ['إنارة الهول', 'Hall lights'], '💡', 50, 0], ['h', 'h_ac', 'ac', ['مكيف الهول', 'Hall AC'], '❄️', 1200, 0],
  ['l', 'l_l', 'light', ['إنارة الصالة', 'Living room lights'], '💡', 120, 0], ['l', 'l_ac', 'ac', ['مكيف الصالة', 'Living room AC'], '❄️', 2000, 0],
  ['m', 'm_l', 'light', ['إنارة غرفة النوم', 'Bedroom lights'], '💡', 60, 0], ['m', 'm_ac', 'ac', ['مكيف غرفة النوم', 'Bedroom AC'], '❄️', 1500, 0],
  ['b', 'b_l', 'light', ['إنارة الحمام', 'Bathroom lights'], '💡', 40, 0], ['b', 'b_ac', 'ac', ['مكيف الحمام', 'Bathroom AC'], '❄️', 900, 0],
  ['b', 'b_fan', 'app', ['مروحة شفط الحمام', 'Extractor fan'], '🌀', 30, 0], ['w', 'heater', 'heater', ['سخان الماء', 'Water heater'], '🚿', 3000, 1]];
const defState = (type, id) => type === 'light' ? { on: false, bri: 80 } : type === 'ac' ? { on: false, temp: 24, mode: 'cool', spd: 'mid' } : type === 'heater' ? { on: false, temp: 55, end: 0 } : { on: id === 'fridge' };
let settings = { voltage: 230, breaker: 63, battKwh: 10, battSign: 1, shed: true, shedPct: 90, solar: true, socLow: 20, surplusW: 1500, socHigh: 90, ha: { pv: '', soc: '', batt: '', grid: '', main: '', mainUnit: 'W' } };
let devices = [], schedules = [], events = [], sim = { soc: 60 }, ents = {};
const live = { ha: haOn ? 'pending' : 'off', T: null, solar: null };
const last = { shed: 0, surplus: 0 };
let lastHM = '', dirty = new Set(), ticks = 0;
const mark = (k) => dirty.add(k);
const kv = async (k) => { const r = await pool.query('SELECT value FROM home_kv WHERE key=$1', [k]); return r.rows[0] ? r.rows[0].value : null; };
const put = (k, v) => pool.query('INSERT INTO home_kv(key,value) VALUES($1,$2) ON CONFLICT (key) DO UPDATE SET value=$2', [k, JSON.stringify(v)]);
async function flush() {
  const src = { settings: () => settings, devices: () => devices.map((d) => ({ id: d.id, entity: d.entity, pentity: d.pentity, watts: d.watts, prio: d.prio, state: d.state })), schedules: () => schedules, events: () => events, sim: () => sim };
  const ks = [...dirty]; dirty = new Set();
  for (const k of ks) { try { await put(k, src[k]()); } catch (e) { console.error('save', k, e.message); dirty.add(k); } }
}
const WHY = { overload: ['حمل زائد على القاطع', 'Overload'], battery: ['بطارية منخفضة', 'Low battery'], timer: ['انتهى المؤقت', 'Timer ended'], schedule: ['جدولة', 'Schedule'], solar: ['فائض شمسي', 'Solar surplus'] };
function log(ar, en) { events.unshift({ t: Date.now(), m: { ar, en } }); if (events.length > 100) events.length = 100; mark('events'); }
const est = (d) => d.state.on ? (d.type === 'light' ? d.watts * d.state.bri / 100 : d.watts) : 0;

/* ---------- Home Assistant ---------- */
async function ha(path, body) {
  const r = await fetch(HA_URL + path, { method: body ? 'POST' : 'GET', headers: { Authorization: 'Bearer ' + HA_TOKEN, 'Content-Type': 'application/json' }, body: body ? JSON.stringify(body) : undefined, signal: AbortSignal.timeout(8000) });
  if (!r.ok) throw new Error('HA ' + r.status);
  return r.json();
}
const svc = (d, s, data) => ha('/api/services/' + d + '/' + s, data);
async function haApply(d, p) {
  const e = d.entity; if (!e) return; const dom = e.split('.')[0];
  if ('on' in p) await svc(['climate', 'water_heater', 'light', 'switch', 'fan'].includes(dom) ? dom : 'homeassistant', p.on ? 'turn_on' : 'turn_off', { entity_id: e });
  if (p.bri != null && dom === 'light' && p.on !== false) await svc('light', 'turn_on', { entity_id: e, brightness_pct: p.bri });
  if (p.temp != null && (dom === 'climate' || dom === 'water_heater')) await svc(dom, 'set_temperature', { entity_id: e, temperature: p.temp });
  if (p.mode && dom === 'climate') await svc('climate', 'set_hvac_mode', { entity_id: e, hvac_mode: { cool: 'cool', fan: 'fan_only', dry: 'dry' }[p.mode] });
  if (p.spd && dom === 'climate') await svc('climate', 'set_fan_mode', { entity_id: e, fan_mode: { low: 'low', mid: 'medium', high: 'high' }[p.spd] });
}
const unit = (s) => (s.attributes && s.attributes.unit_of_measurement) || '';
const hnum = (id) => { const s = id && ents[id]; if (!s || s.state === '' || !isFinite(+s.state)) return null; return unit(s) === 'kW' ? +s.state * 1000 : +s.state; };
async function refreshHA() {
  const all = await ha('/api/states'); ents = {}; all.forEach((s) => { ents[s.entity_id] = s; });
  devices.forEach((d) => {
    const s = d.entity && ents[d.entity]; d.unavail = false;
    if (s) {
      d.unavail = s.state === 'unavailable';
      if (!d.unavail) {
        const a = s.attributes || {}, dom = d.entity.split('.')[0];
        d.state.on = !['off', 'unavailable', 'unknown'].includes(s.state);
        if (dom === 'light' && a.brightness != null) d.state.bri = Math.max(10, Math.min(100, Math.round(a.brightness / 2.55)));
        if ((dom === 'climate' || dom === 'water_heater') && num(a.temperature)) d.state.temp = Math.round(+a.temperature);
        if (dom === 'climate') { const m = { cool: 'cool', fan_only: 'fan', dry: 'dry' }[s.state]; if (m) d.state.mode = m; }
      }
    }
    const p = hnum(d.pentity); d.power = p != null ? p : est(d);
  });
}
async function setDev(d, patch, why, user) {
  if (haOn && d.entity) await haApply(d, patch);
  Object.assign(d.state, patch);
  if (!(haOn && d.entity)) d.power = est(d);
  mark('devices');
  if ('on' in patch) {
    const wy = user ? [user, user] : (WHY[why] || [why, why]);
    log(d.name[0] + ': ' + (patch.on ? 'تشغيل' : 'إيقاف') + ' (' + wy[0] + ')', d.name[1] + ': ' + (patch.on ? 'on' : 'off') + ' (' + wy[1] + ')');
  }
}

/* ---------- totals, solar ---------- */
function totals() {
  const V = settings.voltage || 230, rooms = {}; let sum = 0;
  devices.forEach((d) => { const p = d.power || 0; sum += p; (rooms[d.room] = rooms[d.room] || { w: 0 }).w += p; });
  Object.values(rooms).forEach((r) => { r.a = r.w / V; });
  let mw = sum; const mid = settings.ha.main;
  if (haOn && mid && ents[mid] && isFinite(+ents[mid].state)) mw = settings.ha.mainUnit === 'A' ? +ents[mid].state * V : (hnum(mid) || 0);
  return { V, sum, rooms, main: { w: mw, a: mw / V }, breaker: settings.breaker };
}
function simSolar(load) {
  const b = new Date(Date.now() + 3 * 3600e3), h = b.getUTCHours() + b.getUTCMinutes() / 60;
  const pv = Math.max(0, Math.sin(Math.PI * (h - 6) / 12)) * 5000;
  let bp = Math.max(-3000, Math.min(3000, pv - load));
  if (bp > 0 && sim.soc >= 100) bp = 0; if (bp < 0 && sim.soc <= 5) bp = 0;
  sim.soc = Math.max(0, Math.min(100, sim.soc + bp * 5 / 3600 / (settings.battKwh * 1000) * 100));
  return { pv, soc: sim.soc, batt: bp, grid: load - pv + bp, sim: true };
}
function solarNow(T) {
  if (!haOn) return simSolar(T.main.w);
  const h = settings.ha; if (!h.pv && !h.soc && !h.batt && !h.grid) return null;
  const b = hnum(h.batt);
  return { pv: hnum(h.pv), soc: hnum(h.soc), batt: b == null ? null : b * (settings.battSign || 1), grid: hnum(h.grid) };
}

/* ---------- automation ---------- */
async function shed(reason) {
  const c = devices.filter((d) => d.prio > 0 && d.state.on).sort((a, b) => a.prio - b.prio)[0];
  if (c) { try { await setDev(c, { on: false }, reason); } catch (e) { console.error('shed', e.message); } }
}
async function automate(T) {
  const now = Date.now();
  for (const d of devices) { if (d.state.end && now >= d.state.end) { d.state.end = 0; try { await setDev(d, { on: false }, 'timer'); } catch (e) { /* retried next tick */ d.state.end = now + 30000; } mark('devices'); } }
  const b = new Date(now + 3 * 3600e3), hm = ('0' + b.getUTCHours()).slice(-2) + ':' + ('0' + b.getUTCMinutes()).slice(-2);
  if (hm !== lastHM) { lastHM = hm; for (const c of schedules) { if (c.time === hm) { const d = devices.find((x) => x.id === c.dev); if (d) { try { await setDev(d, c.act === 'on' ? { on: true } : { on: false, ...(d.type === 'heater' ? { end: 0 } : {}) }, 'schedule'); } catch (e) { console.error('sched', e.message); } } } } }
  if (settings.shed && T.main.a > T.breaker * settings.shedPct / 100 && now - last.shed > 20000) { last.shed = now; await shed('overload'); }
  const S = live.solar;
  if (settings.solar && S) {
    if (S.soc != null && S.batt != null && S.soc < settings.socLow && S.batt < -50 && now - last.shed > 60000) { last.shed = now; await shed('battery'); }
    const h = b.getUTCHours();
    if (S.pv != null && S.soc != null && S.pv - T.main.w > settings.surplusW && S.soc >= settings.socHigh && h >= 9 && h < 16 && now - last.surplus > 30 * 60000) {
      const d = devices.find((x) => x.type === 'heater');
      if (d && !d.state.on) { last.surplus = now; try { await setDev(d, { on: true, end: now + 3600e3 }, 'solar'); } catch (e) { console.error('solar', e.message); } }
    }
  }
}
let busy = false;
async function tick() {
  if (busy) return; busy = true;
  try {
    if (haOn) { try { await refreshHA(); live.ha = 'ok'; } catch (e) { live.ha = 'err'; } } else devices.forEach((d) => { d.power = est(d); });
    live.T = totals(); live.solar = solarNow(live.T);
    if (!haOn && ++ticks % 12 === 0) mark('sim');
    await automate(live.T);
  } catch (e) { console.error('tick', e.message); }
  busy = false;
}

/* ---------- api ---------- */
const clean = (d, b) => {
  const p = {};
  if (typeof b.on === 'boolean') p.on = b.on;
  if (d.type === 'light' && num(b.bri)) p.bri = Math.max(10, Math.min(100, Math.round(+b.bri)));
  if (d.type === 'ac') { if (num(b.temp)) p.temp = Math.max(16, Math.min(30, Math.round(+b.temp))); if (['cool', 'fan', 'dry'].includes(b.mode)) p.mode = b.mode; if (['low', 'mid', 'high'].includes(b.spd)) p.spd = b.spd; }
  if (d.type === 'heater') { if (num(b.temp)) p.temp = Math.max(30, Math.min(75, Math.round(+b.temp))); if (num(b.timer)) p.end = +b.timer > 0 ? Date.now() + Math.min(+b.timer, 480) * 60000 : 0; if (p.on === false) p.end = 0; }
  return p;
};
function view(u) {
  const adm = u.role === 'admin', T = live.T || totals();
  return {
    me: u.username, role: u.role, ha: live.ha, T, solar: live.solar, schedules, events: events.slice(0, 30),
    settings: adm ? settings : { voltage: settings.voltage, breaker: settings.breaker, battKwh: settings.battKwh, shed: settings.shed, shedPct: settings.shedPct, solar: settings.solar, socLow: settings.socLow, surplusW: settings.surplusW, socHigh: settings.socHigh },
    devices: devices.map((d) => ({ id: d.id, room: d.room, type: d.type, name: d.name, icon: d.icon, state: d.state, power: Math.round(d.power || 0), unavail: !!d.unavail, ...(adm ? { entity: d.entity, pentity: d.pentity, watts: d.watts, prio: d.prio } : {}) }))
  };
}
const requireUser = w(async (req, res, next) => {
  const u = verify(getCookie(req, 'sid'));
  if (!u) return res.status(401).json({ error: 'login required' });
  const r = await pool.query('SELECT username, role FROM home_users WHERE username=$1', [u]);
  if (!r.rows[0]) return res.status(401).json({ error: 'login required' });
  req.user = r.rows[0]; next();
});
const requireAdmin = (req, res, next) => req.user.role === 'admin' ? next() : res.status(403).json({ error: 'admin only' });

const tries = new Map();
const app = express();
app.set('trust proxy', 1);
app.use(express.json({ limit: '200kb' }));
app.use(express.static('public'));

app.post('/api/login', w(async (req, res) => {
  const ip = req.ip, now = Date.now(); let t = tries.get(ip);
  if (!t || now - t.t > 15 * 60e3) t = { n: 0, t: now };
  if (t.n >= 10) return res.status(429).json({ error: 'too many attempts' });
  const username = String((req.body || {}).username || '').trim().toLowerCase(), password = String((req.body || {}).password || '');
  const r = await pool.query('SELECT username, role, password_hash FROM home_users WHERE username=$1', [username]);
  const row = r.rows[0], ok = checkPw(password, row ? row.password_hash : DUMMY) && row;
  if (!ok) { t.n++; tries.set(ip, t); return res.status(401).json({ error: 'bad login' }); }
  tries.delete(ip); setCookie(res, sign(row.username), 12 * 3600);
  res.json({ username: row.username, role: row.role });
}));
app.post('/api/logout', (req, res) => { setCookie(res, '', 0); res.json({ ok: true }); });
app.get('/api/state', requireUser, (req, res) => res.json(view(req.user)));

app.post('/api/devices/:id', requireUser, w(async (req, res) => {
  const d = devices.find((x) => x.id === req.params.id); if (!d) throw bad('unknown device', 404);
  const p = clean(d, req.body || {}); if (!Object.keys(p).length) throw bad('nothing to change');
  try { await setDev(d, p, 'user', req.user.username); } catch (e) { throw bad('device unreachable', 502); }
  res.json(view(req.user));
}));
app.post('/api/scene', requireUser, w(async (req, res) => {
  const k = (req.body || {}).name; if (!['off', 'night', 'home'].includes(k)) throw bad('bad scene');
  const plan = [];
  devices.forEach((d) => {
    if (d.id === 'fridge') return; let p = null;
    if (k === 'off') p = { on: false };
    else if (k === 'night') p = d.id === 'h_l' ? { on: true, bri: 20 } : d.id === 'm_ac' ? { on: true, temp: 24, mode: 'cool' } : { on: false };
    else if (k === 'home') p = (d.id === 'h_l' || d.id === 'l_l') ? { on: true, bri: 80 } : d.id === 'l_ac' ? { on: true, temp: 24, mode: 'cool' } : null;
    if (p && !(p.on === false && !d.state.on)) plan.push([d, p]);
  });
  await Promise.allSettled(plan.map(([d, p]) => setDev(d, p, 'user', req.user.username)));
  res.json(view(req.user));
}));

const NUMS = { voltage: [100, 400], breaker: [10, 400], battKwh: [0.5, 500], shedPct: [50, 100], socLow: [5, 60], surplusW: [200, 20000], socHigh: [50, 100] };
app.put('/api/settings', requireUser, requireAdmin, w(async (req, res) => {
  const b = req.body || {};
  for (const k in NUMS) if (k in b) { if (!num(b[k])) throw bad('bad ' + k); settings[k] = Math.max(NUMS[k][0], Math.min(NUMS[k][1], +b[k])); }
  ['shed', 'solar'].forEach((k) => { if (typeof b[k] === 'boolean') settings[k] = b[k]; });
  if (num(b.battSign)) settings.battSign = +b.battSign >= 0 ? 1 : -1;
  if (b.ha && typeof b.ha === 'object') { for (const k of ['pv', 'soc', 'batt', 'grid', 'main']) if (typeof b.ha[k] === 'string') settings.ha[k] = b.ha[k].trim().slice(0, 120); if (['W', 'A'].includes(b.ha.mainUnit)) settings.ha.mainUnit = b.ha.mainUnit; }
  mark('settings'); res.json(view(req.user));
}));
app.put('/api/devices-config/:id', requireUser, requireAdmin, w(async (req, res) => {
  const d = devices.find((x) => x.id === req.params.id); if (!d) throw bad('unknown device', 404);
  const b = req.body || {};
  ['entity', 'pentity'].forEach((k) => { if (typeof b[k] === 'string') d[k] = b[k].trim().slice(0, 120); });
  if (num(b.watts)) d.watts = Math.max(0, Math.min(50000, +b.watts));
  if (num(b.prio)) d.prio = Math.max(0, Math.min(20, Math.round(+b.prio)));
  mark('devices'); res.json(view(req.user));
}));
app.get('/api/ha/entities', requireUser, requireAdmin, (req, res) => res.json(Object.keys(ents).filter((e) => /^(light|switch|climate|water_heater|fan|input_boolean|sensor)\./.test(e)).sort().slice(0, 3000)));

app.post('/api/schedules', requireUser, requireAdmin, w(async (req, res) => {
  const b = req.body || {};
  if (!devices.find((d) => d.id === b.dev) || !['on', 'off'].includes(b.act) || !/^\d{2}:\d{2}$/.test(String(b.time))) throw bad('bad input');
  if (schedules.length >= 100) throw bad('too many');
  schedules.push({ id: Date.now() + '' + Math.floor(Math.random() * 1000), dev: b.dev, act: b.act, time: b.time }); mark('schedules'); res.json(view(req.user));
}));
app.delete('/api/schedules/:id', requireUser, requireAdmin, w(async (req, res) => { schedules = schedules.filter((s) => s.id !== req.params.id); mark('schedules'); res.json(view(req.user)); }));

app.get('/api/users', requireUser, requireAdmin, w(async (req, res) => { const r = await pool.query('SELECT username, role FROM home_users ORDER BY role, username'); res.json(r.rows); }));
app.post('/api/users', requireUser, requireAdmin, w(async (req, res) => {
  const username = String((req.body || {}).username || '').trim().toLowerCase(), password = String((req.body || {}).password || '');
  if (!/^[\p{L}\p{N}_.-]{2,32}$/u.test(username) || username === 'admin') throw bad('bad username');
  if (password.length < 6) throw bad('password must be 6+ characters');
  const r = await pool.query("INSERT INTO home_users(username,password_hash,role) VALUES($1,$2,'family') ON CONFLICT DO NOTHING", [username, hashPw(password)]);
  if (!r.rowCount) throw bad('username already exists', 409);
  res.json({ ok: true });
}));
app.delete('/api/users/:u', requireUser, requireAdmin, w(async (req, res) => { await pool.query("DELETE FROM home_users WHERE username=$1 AND role<>'admin'", [req.params.u]); res.json({ ok: true }); }));

app.use((err, req, res, next) => { if (!err.status) console.error(err); res.status(err.status || 500).json({ error: err.status ? err.message : 'server error' }); });

module.exports = { app, _t: { devices: () => devices, tick, setDev, view, settings: () => settings, live, automate } };
(async () => {
  await pool.query('CREATE TABLE IF NOT EXISTS home_users(username TEXT PRIMARY KEY, password_hash TEXT NOT NULL, role TEXT NOT NULL)');
  await pool.query('CREATE TABLE IF NOT EXISTS home_kv(key TEXT PRIMARY KEY, value JSONB NOT NULL)');
  await pool.query("INSERT INTO home_users(username,password_hash,role) VALUES('admin',$1,'admin') ON CONFLICT (username) DO UPDATE SET password_hash=$1, role='admin'", [hashPw(ADMIN)]);
  const s = await kv('settings'); if (s) { const ha0 = settings.ha; settings = Object.assign(settings, s); settings.ha = Object.assign(ha0, s.ha || {}); }
  const dv = (await kv('devices')) || [];
  devices = DEF.map(([room, id, type, name, icon, watts, prio]) => {
    const o = dv.find((x) => x.id === id) || {};
    return { id, room, type, name, icon, entity: o.entity || '', pentity: o.pentity || '', watts: o.watts != null ? o.watts : watts, prio: o.prio != null ? o.prio : prio, state: Object.assign(defState(type, id), o.state || {}), power: 0 };
  });
  schedules = (await kv('schedules')) || []; events = (await kv('events')) || []; sim = (await kv('sim')) || sim;
  setInterval(flush, 3000); await tick(); setInterval(tick, 5000);
  app.listen(process.env.PORT || 3000, () => console.log('listening, HA ' + (haOn ? 'on' : 'off')));
})().catch((e) => { console.error(e); process.exit(1); });
