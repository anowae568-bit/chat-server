import express from 'express';
import crypto from 'node:crypto';
import jwt from 'jsonwebtoken';
import mongoose from 'mongoose';

const router = express.Router();

// ---------- Settings ----------
const MIN = 60 * 1000;
const H = 60 * MIN;
const D = 24 * H;
const MAX_REQ = 15;        // OTP requests allowed per window
const WINDOW = 10 * MIN;   // window length
const LADDER = [10 * MIN, 15 * MIN, 20 * MIN, 2 * H, 5 * H, 2 * D, 5 * D, 30 * D];
const CODE_TTL = 5 * MIN;  // OTP code validity
const MAX_TRIES = 5;       // wrong code attempts per OTP
const EMAIL_TOKEN_TTL = '10m';

// ---------- Models ----------
const OtpGuard =
  mongoose.models.OtpGuard ||
  mongoose.model(
    'OtpGuard',
    new mongoose.Schema(
      {
        key: { type: String, required: true, unique: true },
        count: { type: Number, default: 0 },
        windowStart: { type: Date, default: Date.now },
        strikes: { type: Number, default: 0 },
        lockedUntil: { type: Date, default: null },
        banned: { type: Boolean, default: false },
      },
      { timestamps: true }
    )
  );

const OtpCode =
  mongoose.models.OtpCode ||
  mongoose.model(
    'OtpCode',
    new mongoose.Schema({
      email: { type: String, required: true, unique: true },
      hash: { type: String, default: null },
      exp: { type: Date, required: true },
      tries: { type: Number, default: 0 },
      expireAt: { type: Date, expires: 0 }, // old records are removed automatically
    })
  );

// ---------- Helpers ----------
const okEmail = (e) => /^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(e);

// Gmail: dots and +tags are ignored, so a.b+x@gmail.com == ab@gmail.com
export function normalizeEmail(raw) {
  const e = String(raw || '').trim().toLowerCase();
  if (!okEmail(e)) return '';
  let [local, domain] = e.split('@');
  local = local.split('+')[0];
  if (domain === 'gmail.com' || domain === 'googlemail.com') {
    local = local.replace(/\./g, '');
    domain = 'gmail.com';
  }
  return `${local}@${domain}`;
}

function secret() {
  const s = process.env.JWT_SECRET;
  if (!s) throw new Error('JWT_SECRET not set');
  return s;
}

const hashCode = (c) =>
  crypto.createHash('sha256').update(c + secret()).digest('hex');

// Used by /auth/register in server.js to confirm the email was verified
export function verifyEmailToken(token) {
  try {
    const p = jwt.verify(String(token || ''), secret());
    if (p.purpose !== 'email-verified' || !p.email) return '';
    return String(p.email);
  } catch {
    return '';
  }
}

function waitText(ms) {
  const m = Math.ceil(ms / MIN);
  if (m < 120) return `${m} minutes`;
  const h = Math.ceil(m / 60);
  if (h < 48) return `${h} hours`;
  return `${Math.ceil(h / 24)} days`;
}

async function guard(key, allowBan) {
  const now = Date.now();
  const g = (await OtpGuard.findOne({ key })) || new OtpGuard({ key });

  if (g.banned) return { ok: false, banned: true };
  if (g.lockedUntil && g.lockedUntil.getTime() > now) {
    return { ok: false, retryAfterMs: g.lockedUntil.getTime() - now };
  }
  if (now - g.windowStart.getTime() > WINDOW) {
    g.count = 0;
    g.windowStart = new Date(now);
  }
  g.count += 1;

  if (g.count > MAX_REQ) {
    g.strikes += 1;
    g.count = 0;
    g.windowStart = new Date(now);
    if (g.strikes > LADDER.length) {
      if (allowBan) {
        g.banned = true;
        await g.save();
        return { ok: false, banned: true };
      }
      g.strikes = LADDER.length; // IPs are only locked, never permanently banned
    }
    const wait = LADDER[g.strikes - 1];
    g.lockedUntil = new Date(now + wait);
    await g.save();
    return { ok: false, retryAfterMs: wait };
  }
  await g.save();
  return { ok: true };
}

function blocked(res, r) {
  if (r.banned) {
    return res
      .status(403)
      .json({ error: 'This email has been blocked. Please contact support.' });
  }
  return res.status(429).json({
    error: `Too many OTP requests. Try again in ${waitText(r.retryAfterMs)}.`,
    retryAfterMs: r.retryAfterMs,
  });
}

// ---------- Send OTP ----------
router.post('/send-otp', async (req, res) => {
  try {
    const email = normalizeEmail(req.body?.email);
    if (!email) return res.status(400).json({ error: 'Invalid email' });

    // Email already registered
    const User = mongoose.models.User;
    if (User && (await User.exists({ emailNormalized: email }))) {
      return res
        .status(409)
        .json({ error: 'An account with this email already exists.' });
    }

    const byEmail = await guard(`email:${email}`, true);
    if (!byEmail.ok) return blocked(res, byEmail);
    const byIp = await guard(`ip:${req.ip}`, false);
    if (!byIp.ok) return blocked(res, byIp);

    const code = String(crypto.randomInt(100000, 1000000));
    const to = String(req.body.email).trim().toLowerCase();

    const r = await fetch('https://api.brevo.com/v3/smtp/email', {
      method: 'POST',
      headers: {
        'api-key': process.env.BREVO_API_KEY,
        'content-type': 'application/json',
      },
      body: JSON.stringify({
        sender: { name: 'Gaming White Chat', email: process.env.SENDER_EMAIL },
        to: [{ email: to }],
        subject: 'Your verification code',
        textContent: `Your code is ${code}. It expires in 5 minutes.`,
      }),
    });
    if (!r.ok) {
      console.error('[OTP] Brevo', r.status, await r.text());
      return res.status(503).json({ error: 'Email service unavailable' });
    }

    const exp = new Date(Date.now() + CODE_TTL);
    await OtpCode.findOneAndUpdate(
      { email },
      {
        email,
        hash: hashCode(code),
        exp,
        tries: 0,
        expireAt: new Date(Date.now() + CODE_TTL + H),
      },
      { upsert: true }
    );
    console.log('[OTP] sent');
    return res.json({ ok: true });
  } catch (e) {
    console.error('[OTP] send failed', e.message);
    return res.status(500).json({ error: 'Failed to send OTP' });
  }
});

// ---------- Verify OTP ----------
router.post('/verify-otp', async (req, res) => {
  try {
    const email = normalizeEmail(req.body?.email);
    const code = String(req.body?.code || '').trim();
    if (!email || !code) {
      return res.status(400).json({ error: 'Email and code are required' });
    }

    const rec = await OtpCode.findOne({ email });
    if (!rec || !rec.hash || rec.exp.getTime() < Date.now()) {
      return res.status(400).json({ error: 'Code expired' });
    }
    if (rec.tries >= MAX_TRIES) {
      return res
        .status(429)
        .json({ error: 'Too many wrong attempts. Request a new code.' });
    }
    rec.tries += 1;

    const a = Buffer.from(hashCode(code));
    const b = Buffer.from(rec.hash);
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
      await rec.save();
      return res.status(400).json({ error: 'Wrong code' });
    }

    rec.hash = null;
    await rec.save();
    const emailToken = jwt.sign({ purpose: 'email-verified', email }, secret(), {
      expiresIn: EMAIL_TOKEN_TTL,
    });
    return res.json({ verified: true, emailToken });
  } catch (e) {
    console.error('[OTP] verify failed', e.message);
    return res.status(500).json({ error: 'Verification failed' });
  }
});

// ---------- Admin: remove ban/lock ----------
router.post('/admin/unban', async (req, res) => {
  const adminKey = process.env.ADMIN_KEY;
  if (!adminKey || req.headers['x-admin-key'] !== adminKey) {
    return res.status(403).json({ error: 'Not allowed' });
  }
  const email = normalizeEmail(req.body?.email);
  if (!email) return res.status(400).json({ error: 'Email required' });
  await OtpGuard.deleteOne({ key: `email:${email}` });
  return res.json({ ok: true });
});

export default router;
