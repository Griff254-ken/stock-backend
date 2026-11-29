'use strict';

/**
 * Golden Grain — Stock Management API
 * Express + MongoDB Atlas (Mongoose)
 *
 * Serves the API used by dashboard, inventory, analytics, settings and support
 * pages, and (optionally) the HTML pages themselves from ./public
 *
 * API
 *   POST   /api/auth/login
 *   GET    /api/inventory                  DELETE /api/inventory   (delete all)
 *   POST   /api/inventory
 *   GET    /api/inventory/movements        DELETE /api/inventory/movements
 *   GET    /api/inventory/:id              PUT    /api/inventory/:id
 *   DELETE /api/inventory/:id
 *   POST   /api/inventory/:id/movements
 *   GET    /api/settings                   PUT    /api/settings
 *   POST   /api/settings/reset
 *   POST   /api/support/messages           (public, strictly rate limited)
 *   GET    /api/support/messages           (auth)
 *   PATCH  /api/support/messages/:id       (auth)  { status }
 *   DELETE /api/support/messages/:id       (auth)
 *   GET    /healthz (liveness)             GET /readyz (readiness)
 */

require('dotenv').config();

const crypto = require('crypto');
const http = require('http');
const path = require('path');

const express = require('express');
const mongoose = require('mongoose');
const helmet = require('helmet');
const cors = require('cors');
const compression = require('compression');
const rateLimit = require('express-rate-limit');
const jwt = require('jsonwebtoken');

/* ============================================================
   CONFIG
   ============================================================ */
const bool = (v, d) => (v === undefined || v === '' ? d : ['1', 'true', 'yes', 'on'].includes(String(v).toLowerCase()));
const int = (v, d) => { const n = parseInt(v, 10); return Number.isFinite(n) ? n : d; };

const NODE_ENV = process.env.NODE_ENV || 'development';
const IS_PROD = NODE_ENV === 'production';

function parseTrustProxy(v) {
  if (v === undefined || v === '') return IS_PROD ? 1 : false;
  if (/^\d+$/.test(v)) return Number(v);
  if (v === 'true') return true;
  if (v === 'false') return false;
  return v;
}

const config = {
  env: NODE_ENV,
  isProd: IS_PROD,
  port: int(process.env.PORT, 3000),
  mongoUri: process.env.MONGODB_URI || '',
  dbName: process.env.MONGODB_DB || undefined,
  useTx: bool(process.env.MONGODB_TRANSACTIONS, true),
  authEnabled: bool(process.env.AUTH_ENABLED, true),
  adminPassword: process.env.ADMIN_PASSWORD || '',
  jwtSecret: process.env.JWT_SECRET || '',
  jwtTtl: process.env.JWT_TTL || '30d',
  corsOrigins: (process.env.CORS_ORIGINS || '').split(',').map(s => s.trim()).filter(Boolean),
  trustProxy: parseTrustProxy(process.env.TRUST_PROXY),
  staticDir: path.resolve(process.env.STATIC_DIR || path.join(__dirname, 'public')),
  // A shop usually shares one IP (Wi-Fi), so the limits are generous per IP.
  rateLimitMax: int(process.env.RATE_LIMIT_MAX, 3000),
  supportRateLimit: int(process.env.SUPPORT_RATE_LIMIT, 10), // messages per hour per IP
  defaultEmail: process.env.DEFAULT_NOTIFY_EMAIL || 'immaculat.tallam@gmail.com'
};

const GENERIC = 'We couldn’t complete that right now. Please try again in a moment.';

/* ============================================================
   LOGGER (structured JSON, one line per event)
   ============================================================ */
function log(level, msg, extra) {
  const line = JSON.stringify({ level, time: new Date().toISOString(), msg, ...(extra || {}) });
  (level === 'error' ? console.error : console.log)(line);
}

function validateConfig() {
  const problems = [];
  if (!config.mongoUri) problems.push('MONGODB_URI is required (your MongoDB Atlas connection string).');
  if (config.authEnabled) {
    if (config.adminPassword.length < 10) problems.push('ADMIN_PASSWORD must be at least 10 characters (or set AUTH_ENABLED=false).');
    if (config.jwtSecret.length < 32) problems.push('JWT_SECRET must be at least 32 characters (or set AUTH_ENABLED=false).');
  }
  if (problems.length) {
    problems.forEach(p => log('error', 'Config error: ' + p));
    process.exit(1);
  }
}

/* ============================================================
   ERRORS
   ============================================================ */
class HttpError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}
const bad = m => new HttpError(400, m);
const notFound = (m = 'Item not found.') => new HttpError(404, m);
const wrap = fn => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);

/* ============================================================
   MODELS
   ============================================================ */
const CATEGORIES = ['Oats', 'Flakes', 'Granola', 'Puffs', 'Rings', 'Muesli', 'Other'];
const SUPPORT_SUBJECTS = ['order', 'stock', 'delivery', 'billing', 'feedback', 'other'];
const SUPPORT_STATUSES = ['new', 'read', 'resolved'];

const cleanJson = {
  transform(doc, ret) {
    ret.id = String(ret._id);
    delete ret._id;
    delete ret.__v;
    return ret;
  }
};

const itemSchema = new mongoose.Schema(
  {
    name: { type: String, required: true, trim: true, maxlength: 120 },
    sku: { type: String, required: true, trim: true, uppercase: true, maxlength: 40, unique: true },
    category: { type: String, required: true, enum: CATEGORIES },
    quantity: { type: Number, required: true, min: 0, default: 0 },
    unit: { type: String, trim: true, maxlength: 20, default: 'units' },
    price: { type: Number, required: true, min: 0 },
    threshold: { type: Number, min: 0, default: 5 },
    supplier: { type: String, trim: true, maxlength: 120, default: '' },
    notes: { type: String, trim: true, maxlength: 1000, default: '' }
  },
  { timestamps: true, toJSON: cleanJson }
);
itemSchema.index({ name: 1 });
itemSchema.index({ category: 1 });

const movementSchema = new mongoose.Schema(
  {
    itemId: { type: mongoose.Schema.Types.ObjectId, required: true, index: true },
    itemName: { type: String, required: true },
    sku: { type: String, default: '' },
    category: { type: String, default: '' },
    type: { type: String, required: true, enum: ['in', 'out', 'adj'] },
    quantity: { type: Number, required: true }, // in/out: positive. adj: signed delta
    balanceAfter: { type: Number, required: true },
    unit: { type: String, default: '' },
    note: { type: String, default: '' },
    customer: { type: String, default: '' }
  },
  { timestamps: { createdAt: true, updatedAt: false } }
);
movementSchema.index({ createdAt: -1 });

const settingsSchema = new mongoose.Schema(
  {
    _id: { type: String, default: 'main' },
    notifications: {
      low: { type: Boolean, default: true },
      out: { type: Boolean, default: true },
      daily: { type: Boolean, default: false },
      email: { type: String, default: config.defaultEmail }
    },
    receipts: {
      autoPrint: { type: Boolean, default: false },
      address: { type: Boolean, default: true },
      footer: { type: String, default: 'Asante sana! Thank you for your business.' }
    }
  },
  { timestamps: true }
);

const supportSchema = new mongoose.Schema(
  {
    name: { type: String, required: true, trim: true, maxlength: 120 },
    email: { type: String, required: true, trim: true, lowercase: true, maxlength: 200 },
    subject: { type: String, required: true, enum: SUPPORT_SUBJECTS },
    message: { type: String, required: true, trim: true, maxlength: 4000 },
    status: { type: String, enum: SUPPORT_STATUSES, default: 'new', index: true },
    userAgent: { type: String, default: '', maxlength: 300 },
    ip: { type: String, default: '' },
    submittedAt: { type: Date, default: null }
  },
  { timestamps: true, toJSON: cleanJson }
);
supportSchema.index({ createdAt: -1 });

const Item = mongoose.model('Item', itemSchema);
const Movement = mongoose.model('Movement', movementSchema);
const Settings = mongoose.model('Settings', settingsSchema);
const SupportMessage = mongoose.model('SupportMessage', supportSchema);

const serializeMovement = doc => {
  const m = typeof doc.toObject === 'function' ? doc.toObject() : doc;
  return {
    id: String(m._id),
    itemId: String(m.itemId),
    itemName: m.itemName,
    sku: m.sku,
    category: m.category,
    type: m.type,
    quantity: m.quantity,
    balanceAfter: m.balanceAfter,
    unit: m.unit,
    note: m.note,
    customer: m.customer,
    createdAt: m.createdAt
  };
};

const DEFAULT_SETTINGS = () => ({
  notifications: { low: true, out: true, daily: false, email: config.defaultEmail },
  receipts: { autoPrint: false, address: true, footer: 'Asante sana! Thank you for your business.' }
});

const serializeSettings = doc => {
  const d = DEFAULT_SETTINGS();
  if (!doc) return d;
  const s = doc.toObject();
  return {
    notifications: Object.assign({}, d.notifications, s.notifications),
    receipts: Object.assign({}, d.receipts, s.receipts)
  };
};

/* ============================================================
   TRANSACTION HELPER
   ============================================================ */
async function withTx(fn) {
  if (!config.useTx) return fn(null);
  const session = await mongoose.startSession();
  try {
    let result;
    await session.withTransaction(async () => { result = await fn(session); });
    return result;
  } finally {
    await session.endSession();
  }
}

/* ============================================================
   VALIDATION
   ============================================================ */
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const SKU_RE = /^[A-Z0-9][A-Z0-9._\-\/ ]*$/;

function optText(v, label, max) {
  if (v == null || v === '') return '';
  if (typeof v !== 'string' && typeof v !== 'number') throw bad(`${label} is invalid.`);
  const s = String(v).trim();
  if (s.length > max) throw bad(`${label} must be ${max} characters or fewer.`);
  return s;
}

function reqText(v, label, max) {
  const s = optText(v, label, max);
  if (!s) throw bad(`${label} is required.`);
  return s;
}

function parseItem(b) {
  if (!b || typeof b !== 'object' || Array.isArray(b)) throw bad('Invalid request.');

  const num = (key, label, { integer = false, max = 1e9, def } = {}) => {
    let v = b[key];
    if (v == null || v === '') {
      if (def !== undefined) return def;
      throw bad(`${label} is required.`);
    }
    v = Number(v);
    if (!Number.isFinite(v) || v < 0) throw bad(`${label} must be a valid number (zero or more).`);
    if (v > max) throw bad(`${label} is too large.`);
    if (integer && !Number.isInteger(v)) throw bad(`${label} must be a whole number.`);
    return integer ? v : Math.round(v * 100) / 100;
  };

  const sku = reqText(b.sku, 'SKU', 40).toUpperCase().replace(/\s+/g, ' ');
  if (!SKU_RE.test(sku)) throw bad('SKU can only contain letters, numbers, spaces, dots, dashes, underscores and slashes.');

  const category = reqText(b.category, 'Category', 40);
  if (!CATEGORIES.includes(category)) throw bad('Please choose a valid category.');

  return {
    name: reqText(b.name, 'Item name', 120),
    sku,
    category,
    quantity: num('quantity', 'Quantity', { integer: true }),
    unit: optText(b.unit, 'Unit', 20) || 'units',
    price: num('price', 'Unit price'),
    threshold: num('threshold', 'Low-stock alert', { integer: true, def: 5 }),
    supplier: optText(b.supplier, 'Supplier', 120),
    notes: optText(b.notes, 'Notes', 1000)
  };
}

function parseSettings(b) {
  if (!b || typeof b !== 'object' || Array.isArray(b)) throw bad('Invalid request.');
  const n = b.notifications || {};
  const r = b.receipts || {};
  const flag = (v, label) => {
    if (typeof v !== 'boolean') throw bad(`${label} is invalid.`);
    return v;
  };
  const email = optText(n.email, 'Email', 254);
  if (email && !EMAIL_RE.test(email)) throw bad('Please enter a valid email address.');
  const footer = optText(r.footer, 'Receipt footer', 200) || DEFAULT_SETTINGS().receipts.footer;

  return {
    notifications: {
      low: flag(n.low, 'Low-stock alerts'),
      out: flag(n.out, 'Out-of-stock alerts'),
      daily: flag(n.daily, 'Daily summary'),
      email
    },
    receipts: {
      autoPrint: flag(r.autoPrint, 'Auto-print'),
      address: flag(r.address, 'Include address'),
      footer
    }
  };
}

function parseSupport(b) {
  if (!b || typeof b !== 'object' || Array.isArray(b)) throw bad('Invalid request.');
  const email = reqText(b.email, 'Email address', 200);
  if (!EMAIL_RE.test(email)) throw bad('Please enter a valid email address.');
  const subject = reqText(b.subject, 'Subject', 40);
  if (!SUPPORT_SUBJECTS.includes(subject)) throw bad('Please choose a valid topic.');
  const message = reqText(b.message, 'Message', 4000);
  if (message.length < 10) throw bad('Please write at least 10 characters in your message.');
  const submitted = b.submittedAt ? new Date(b.submittedAt) : null;

  return {
    name: reqText(b.name, 'Name', 120),
    email,
    subject,
    message,
    userAgent: typeof b.userAgent === 'string' ? b.userAgent.slice(0, 300) : '',
    submittedAt: submitted && !isNaN(submitted.getTime()) ? submitted : null
  };
}

/* ============================================================
   AUTH
   ============================================================ */
const sha = s => crypto.createHash('sha256').update(String(s)).digest();
const safeEqual = (a, b) => crypto.timingSafeEqual(sha(a), sha(b));
const SESSION_EXPIRED = 'Your session has expired. Please sign in again.';

function requireAuth(req, res, next) {
  if (!config.authEnabled) return next();
  const h = req.headers.authorization || '';
  const token = h.startsWith('Bearer ') ? h.slice(7).trim() : '';
  if (!token) return next(new HttpError(401, SESSION_EXPIRED));
  try {
    jwt.verify(token, config.jwtSecret, { algorithms: ['HS256'] });
    return next();
  } catch (e) {
    return next(new HttpError(401, SESSION_EXPIRED));
  }
}

const idParam = (req, res, next, id) => (mongoose.isValidObjectId(id) ? next() : next(notFound()));

/* ============================================================
   ROUTERS
   ============================================================ */
const authRouter = express.Router();
authRouter.post('/login', wrap(async (req, res) => {
  if (!config.authEnabled) return res.json({ token: '', expiresIn: null });
  const pw = req.body && req.body.password;
  if (typeof pw !== 'string' || !pw || !safeEqual(pw, config.adminPassword)) {
    log('warn', 'Failed login', { ip: req.ip });
    throw new HttpError(401, 'Incorrect password.');
  }
  const token = jwt.sign({ role: 'admin' }, config.jwtSecret, { algorithm: 'HS256', expiresIn: config.jwtTtl });
  res.json({ token, expiresIn: config.jwtTtl });
}));

/* ---------- Inventory ---------- */
const inventory = express.Router();
inventory.param('id', idParam);

// Movements history (must come before /:id)
inventory.get('/movements', wrap(async (req, res) => {
  const limit = Math.min(Math.max(int(req.query.limit, 5000), 1), 20000);
  const filter = {};
  const days = int(req.query.days, 0);
  if (days > 0) filter.createdAt = { $gte: new Date(Date.now() - days * 86400000) };
  const rows = await Movement.find(filter).sort({ createdAt: -1 }).limit(limit).lean();
  res.json(rows.map(serializeMovement));
}));

inventory.delete('/movements', wrap(async (req, res) => {
  const r = await Movement.deleteMany({});
  log('warn', 'Movement history cleared', { deleted: r.deletedCount });
  res.json({ deleted: r.deletedCount });
}));

inventory.get('/', wrap(async (req, res) => {
  const items = await Item.find().sort({ name: 1 }).collation({ locale: 'en', strength: 2 }).limit(10000);
  res.json(items);
}));

inventory.post('/', wrap(async (req, res) => {
  const data = parseItem(req.body);
  const item = await withTx(async session => {
    const [created] = await Item.create([data], { session });
    if (created.quantity > 0) {
      await Movement.create([{
        itemId: created._id, itemName: created.name, sku: created.sku, category: created.category,
        type: 'adj', quantity: created.quantity, balanceAfter: created.quantity,
        unit: created.unit, note: 'Opening stock'
      }], { session });
    }
    return created;
  });
  res.status(201).json(item);
}));

inventory.delete('/', wrap(async (req, res) => {
  const r = await Item.deleteMany({});
  log('warn', 'All inventory items deleted', { deleted: r.deletedCount });
  res.json({ deleted: r.deletedCount });
}));

inventory.get('/:id', wrap(async (req, res) => {
  const item = await Item.findById(req.params.id);
  if (!item) throw notFound();
  res.json(item);
}));

inventory.put('/:id', wrap(async (req, res) => {
  const data = parseItem(req.body);
  const after = await withTx(async session => {
    const before = await Item.findOneAndUpdate(
      { _id: req.params.id }, { $set: data }, { new: false, session, runValidators: true }
    );
    if (!before) throw notFound();
    const delta = data.quantity - before.quantity;
    if (delta !== 0) {
      await Movement.create([{
        itemId: before._id, itemName: data.name, sku: data.sku, category: data.category,
        type: 'adj', quantity: delta, balanceAfter: data.quantity, unit: data.unit, note: 'Manual edit'
      }], { session });
    }
    return Item.findById(req.params.id).session(session);
  });
  res.json(after);
}));

inventory.delete('/:id', wrap(async (req, res) => {
  const item = await Item.findByIdAndDelete(req.params.id);
  if (!item) throw notFound();
  res.json({ deleted: 1 });
}));

inventory.post('/:id/movements', wrap(async (req, res) => {
  const b = req.body || {};
  if (b.type !== 'in' && b.type !== 'out') throw bad('Movement type must be receive or issue.');
  const qty = Number(b.quantity);
  if (!Number.isInteger(qty) || qty < 1 || qty > 10000000) throw bad('Enter a whole quantity above zero.');
  const note = optText(b.note, 'Reference', 200);
  const customer = optText(b.customer, 'Customer name', 120);

  const { item, movement } = await withTx(async session => {
    const filter = { _id: req.params.id };
    if (b.type === 'out') filter.quantity = { $gte: qty }; // atomic: stock never goes below zero
    const updated = await Item.findOneAndUpdate(
      filter, { $inc: { quantity: b.type === 'in' ? qty : -qty } }, { new: true, session }
    );
    if (!updated) {
      const exists = await Item.exists({ _id: req.params.id }).session(session);
      throw exists ? new HttpError(409, 'Not enough stock to issue that quantity.') : notFound();
    }
    const [mv] = await Movement.create([{
      itemId: updated._id, itemName: updated.name, sku: updated.sku, category: updated.category,
      type: b.type, quantity: qty, balanceAfter: updated.quantity, unit: updated.unit, note, customer
    }], { session });
    return { item: updated, movement: mv };
  });

  res.status(201).json({ item, movement: serializeMovement(movement) });
}));

/* ---------- Settings ---------- */
const settingsRouter = express.Router();

settingsRouter.get('/', wrap(async (req, res) => {
  const doc = await Settings.findById('main');
  res.json({ settings: serializeSettings(doc) });
}));

settingsRouter.put('/', wrap(async (req, res) => {
  const s = parseSettings(req.body);
  const doc = await Settings.findOneAndUpdate(
    { _id: 'main' }, { $set: { notifications: s.notifications, receipts: s.receipts } }, { upsert: true, new: true }
  );
  res.json({ settings: serializeSettings(doc) });
}));

settingsRouter.post('/reset', wrap(async (req, res) => {
  const d = DEFAULT_SETTINGS();
  const doc = await Settings.findOneAndUpdate(
    { _id: 'main' }, { $set: { notifications: d.notifications, receipts: d.receipts } }, { upsert: true, new: true }
  );
  res.json({ settings: serializeSettings(doc) });
}));

/* ---------- Support messages ---------- */
const supportRouter = express.Router();
supportRouter.param('id', idParam);

const supportLimiter = rateLimit({
  windowMs: 60 * 60 * 1000,
  limit: config.supportRateLimit,
  standardHeaders: true,
  legacyHeaders: false,
  message: { message: 'You have sent several messages already. Please try again later.' }
});

// Public: the contact form
supportRouter.post('/messages', supportLimiter, wrap(async (req, res) => {
  // Honeypot: real users never fill this hidden field; bots often do.
  if (req.body && typeof req.body.website === 'string' && req.body.website.trim()) {
    return res.status(201).json({ ok: true });
  }
  const data = parseSupport(req.body);
  const doc = await SupportMessage.create({ ...data, ip: req.ip || '' });
  log('info', 'Support message received', { id: String(doc._id), subject: doc.subject });
  res.status(201).json({ ok: true, id: String(doc._id) });
}));

// Admin (token required)
supportRouter.get('/messages', requireAuth, wrap(async (req, res) => {
  const limit = Math.min(Math.max(int(req.query.limit, 200), 1), 1000);
  const filter = SUPPORT_STATUSES.includes(req.query.status) ? { status: req.query.status } : {};
  const rows = await SupportMessage.find(filter).sort({ createdAt: -1 }).limit(limit);
  res.json(rows);
}));

supportRouter.patch('/messages/:id', requireAuth, wrap(async (req, res) => {
  const status = req.body && req.body.status;
  if (!SUPPORT_STATUSES.includes(status)) throw bad('Status must be new, read or resolved.');
  const doc = await SupportMessage.findByIdAndUpdate(req.params.id, { $set: { status } }, { new: true });
  if (!doc) throw notFound('Message not found.');
  res.json(doc);
}));

supportRouter.delete('/messages/:id', requireAuth, wrap(async (req, res) => {
  const doc = await SupportMessage.findByIdAndDelete(req.params.id);
  if (!doc) throw notFound('Message not found.');
  res.json({ deleted: 1 });
}));

/* ============================================================
   LOGIN PAGE (served at /login when auth is enabled)
   ============================================================ */
const LOGIN_HTML = `<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Golden Grain · Sign in</title>
<style>
:root{--bg:#f6f1e7;--sf:#fff;--tx:#241a10;--tx2:#6b5943;--ln:#ddd0bd;--ac:#d48c3b;--ac2:#a9611a;--dg:#b34141;color-scheme:light}
@media (prefers-color-scheme:dark){:root{--bg:#100d09;--sf:#1b1712;--tx:#f4ecdd;--tx2:#c6b49c;--ln:#41372a;--dg:#ef8080;color-scheme:dark}}
*{box-sizing:border-box;font-family:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
body{margin:0;min-height:100dvh;display:grid;place-items:center;background:var(--bg);color:var(--tx);padding:20px}
form{width:100%;max-width:380px;background:var(--sf);border:1px solid var(--ln);border-radius:24px;padding:28px;box-shadow:0 18px 50px rgba(70,45,15,.16)}
h1{margin:0 0 4px;font-size:1.4rem}p{margin:0 0 20px;color:var(--tx2);font-size:.9rem}
input{width:100%;padding:14px;border:1px solid var(--ln);border-radius:14px;font-size:16px;background:var(--sf);color:var(--tx)}
input:focus{outline:3px solid rgba(212,140,59,.35);border-color:var(--ac)}
button{width:100%;margin-top:14px;min-height:48px;border:0;border-radius:999px;font-weight:700;font-size:1rem;color:#fff;background:linear-gradient(135deg,#e8a54d,#a9611a);cursor:pointer}
button:disabled{opacity:.6}#e{color:var(--dg);font-size:.85rem;margin-top:12px;min-height:1.2em}
</style></head><body>
<form id="f"><h1>Golden Grain</h1><p>Sign in to manage your stock.</p>
<input id="p" type="password" placeholder="Password" autocomplete="current-password" required autofocus>
<button id="b" type="submit">Sign in</button><div id="e" role="alert"></div></form>
<script>
document.getElementById('f').addEventListener('submit',async function(ev){
  ev.preventDefault();
  var b=document.getElementById('b'),e=document.getElementById('e');
  b.disabled=true;e.textContent='';
  try{
    var r=await fetch('/api/auth/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({password:document.getElementById('p').value})});
    var j=await r.json().catch(function(){return {}});
    if(!r.ok)throw new Error(j.message||'We could not sign you in right now. Please try again.');
    localStorage.setItem('goldenGrainToken',j.token||'');
    location.replace('dashboard.html');
  }catch(x){e.textContent=x.message;b.disabled=false;}
});
</script></body></html>`;

/* ============================================================
   APP
   ============================================================ */
const app = express();
let shuttingDown = false;

app.disable('x-powered-by');
app.set('trust proxy', config.trustProxy);

// Request id + access log
app.use((req, res, next) => {
  req.id = crypto.randomUUID();
  res.setHeader('X-Request-Id', req.id);
  const start = process.hrtime.bigint();
  res.on('finish', () => {
    if (req.path === '/healthz' || req.path === '/readyz') return;
    log('info', 'request', {
      id: req.id, method: req.method, path: req.path, status: res.statusCode,
      ms: Math.round(Number(process.hrtime.bigint() - start) / 1e6), ip: req.ip
    });
  });
  next();
});

app.use(helmet({
  contentSecurityPolicy: {
    useDefaults: true,
    directives: {
      'default-src': ["'self'"],
      'script-src': ["'self'", "'unsafe-inline'", 'https://cdn.jsdelivr.net'],
      'style-src': ["'self'", "'unsafe-inline'", 'https://cdnjs.cloudflare.com'],
      'font-src': ["'self'", 'https://cdnjs.cloudflare.com', 'data:'],
      'img-src': ["'self'", 'data:'],
      'connect-src': ["'self'", ...config.corsOrigins],
      'object-src': ["'none'"],
      'frame-ancestors': ["'none'"],
      'upgrade-insecure-requests': config.isProd ? [] : null
    }
  },
  crossOriginEmbedderPolicy: false
}));

if (config.corsOrigins.length) {
  app.use('/api', cors({
    origin: (origin, cb) => cb(null, !origin || config.corsOrigins.includes(origin)),
    methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
    allowedHeaders: ['Authorization', 'Content-Type'],
    maxAge: 600
  }));
}

app.use(compression());

// Health checks (no auth, no rate limit)
app.get('/healthz', (req, res) => res.json({ status: 'ok', uptime: Math.round(process.uptime()) }));
app.get('/readyz', wrap(async (req, res) => {
  if (shuttingDown) return res.status(503).json({ status: 'shutting_down' });
  if (mongoose.connection.readyState !== 1) return res.status(503).json({ status: 'db_unavailable' });
  await mongoose.connection.db.admin().ping();
  res.json({ status: 'ready' });
}));

// API
app.use('/api', (req, res, next) => { res.setHeader('Cache-Control', 'no-store'); next(); });
app.use('/api', rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: config.rateLimitMax,
  standardHeaders: true,
  legacyHeaders: false,
  message: { message: 'Too many requests. Please slow down and try again shortly.' }
}));
app.use('/api', express.json({ limit: '100kb' }));

app.use('/api/auth/login', rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 10,
  skipSuccessfulRequests: true,
  standardHeaders: true,
  legacyHeaders: false,
  message: { message: 'Too many sign-in attempts. Please try again in 15 minutes.' }
}));
app.use('/api/auth', authRouter);
app.use('/api/inventory', requireAuth, inventory);
app.use('/api/settings', requireAuth, settingsRouter);
app.use('/api/support', supportRouter);
app.use('/api', (req, res, next) => next(notFound('Not found.')));

// Frontend
if (config.authEnabled) {
  app.get('/login', (req, res) => res.type('html').send(LOGIN_HTML));
}
app.use(express.static(config.staticDir, {
  extensions: ['html'],
  index: false,
  maxAge: config.isProd ? '1h' : 0,
  setHeaders: (res, filePath) => {
    if (filePath.endsWith('.html')) res.setHeader('Cache-Control', 'no-cache'); // always revalidate pages
  }
}));
app.get('/', (req, res) => res.redirect('/dashboard.html'));
app.use((req, res) => res.status(404).type('text').send('Not found'));

// Error handler
// eslint-disable-next-line no-unused-vars
app.use((err, req, res, next) => {
  if (res.headersSent) return next(err);

  let status = 500;
  let message = GENERIC;

  if (err instanceof HttpError) { status = err.status; message = err.message; }
  else if (err.type === 'entity.too.large') { status = 413; message = 'That request is too large.'; }
  else if (err.type === 'entity.parse.failed') { status = 400; message = 'Invalid request.'; }
  else if (err.name === 'ValidationError' && err.errors) {
    status = 400;
    message = Object.values(err.errors).map(e => e.message)[0] || 'Invalid data.';
  }
  else if (err.name === 'CastError') { status = 400; message = 'Invalid data.'; }
  else if (err.code === 11000) {
    status = 409;
    message = err.keyPattern && err.keyPattern.sku ? 'That SKU is already in use.' : 'That record already exists.';
  }
  else if (err.name === 'MongoServerSelectionError' || err.name === 'MongoNetworkError') { status = 503; }
  else if (err.status >= 400 && err.status < 500) { status = err.status; message = 'Invalid request.'; }

  if (status >= 500) {
    log('error', 'Unhandled error', {
      id: req.id, path: req.path, error: err.message, stack: config.isProd ? undefined : err.stack
    });
    message = GENERIC;
  }
  res.status(status).json({ message, requestId: req.id });
});

/* ============================================================
   STARTUP & SHUTDOWN
   ============================================================ */
let server;

async function connectMongo() {
  mongoose.set('strictQuery', true);
  mongoose.connection.on('disconnected', () => log('warn', 'MongoDB disconnected'));
  mongoose.connection.on('reconnected', () => log('info', 'MongoDB reconnected'));
  mongoose.connection.on('error', e => log('error', 'MongoDB error', { error: e.message }));

  const opts = {
    dbName: config.dbName,
    maxPoolSize: 20,
    minPoolSize: 2,
    serverSelectionTimeoutMS: 10000,
    socketTimeoutMS: 45000,
    retryWrites: true
  };

  for (let attempt = 1; ; attempt++) {
    try {
      await mongoose.connect(config.mongoUri, opts);
      log('info', 'Connected to MongoDB Atlas', { db: mongoose.connection.name });
      return;
    } catch (e) {
      if (attempt >= 5) throw e;
      const wait = attempt * 2000;
      log('warn', `MongoDB connection failed (attempt ${attempt}/5), retrying in ${wait}ms`, { error: e.message });
      await new Promise(r => setTimeout(r, wait));
    }
  }
}

async function start() {
  validateConfig();
  await connectMongo();
  // Create collections and indexes up front (required before transactions touch them)
  await Promise.all([Item.init(), Movement.init(), Settings.init(), SupportMessage.init()]);

  server = http.createServer(app);
  server.keepAliveTimeout = 65000; // above typical proxy/load balancer idle timeouts
  server.headersTimeout = 66000;
  server.listen(config.port, () => {
    log('info', 'Golden Grain API listening', {
      port: config.port, env: config.env, auth: config.authEnabled, transactions: config.useTx, static: config.staticDir
    });
  });
}

async function shutdown(signal, code = 0) {
  if (shuttingDown) return;
  shuttingDown = true;
  log('info', `${signal} received, shutting down`);
  setTimeout(() => { log('error', 'Forced shutdown'); process.exit(1); }, 10000).unref();
  try {
    if (server) {
      const closed = new Promise(r => server.close(r));
      if (typeof server.closeIdleConnections === 'function') server.closeIdleConnections();
      await closed;
    }
    await mongoose.connection.close();
    process.exit(code);
  } catch (e) {
    log('error', 'Error during shutdown', { error: e.message });
    process.exit(1);
  }
}

process.on('SIGTERM', () => shutdown('SIGTERM'));
process.on('SIGINT', () => shutdown('SIGINT'));
process.on('unhandledRejection', r => log('error', 'Unhandled rejection', { error: r && r.message ? r.message : String(r) }));
process.on('uncaughtException', e => {
  log('error', 'Uncaught exception', { error: e.message, stack: e.stack });
  shutdown('uncaughtException', 1);
});

if (require.main === module) {
  start().catch(e => {
    log('error', 'Failed to start', { error: e.message });
    process.exit(1);
  });
}

module.exports = { app, start, shutdown };
