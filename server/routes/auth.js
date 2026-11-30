import { Router } from 'express';
import bcrypt from 'bcryptjs';
import { eq, sql } from 'drizzle-orm';
import { getDb, schema } from '../db/index.js';
import { config } from '../config.js';
import { httpError } from '../lib/errors.js';
import { recordAudit } from '../lib/audit.js';
import { clearSessionCookie, setSessionCookie } from '../lib/session.js';
import { requireAuth, publicUser } from '../middleware/auth.js';

const router = Router();
const MAX_FAILED = 5;
const LOCK_MINUTES = 15;
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

async function countUsers() {
  const [{ count }] = await getDb().select({ count: sql`count(*)::int` }).from(schema.users);
  return count;
}

// Tells the sign-up page whether to show "create owner" or "create account" or "closed".
router.get('/status', async (req, res, next) => {
  try {
    const count = await countUsers();
    res.json({ hasUsers: count > 0, registrationOpen: count === 0 || config.allowRegistration });
  } catch (err) {
    next(err);
  }
});

// The first account becomes the owner. Later sign-ups need ALLOW_REGISTRATION=true.
router.post('/register', async (req, res, next) => {
  try {
    const email = String(req.body?.email || '').trim().toLowerCase();
    const password = String(req.body?.password || '');
    const name = String(req.body?.name || '').trim().slice(0, 100);

    if (!EMAIL_RE.test(email) || email.length > 254) throw httpError(400, 'Enter a valid email address');
    if (password.length < 10 || password.length > 200) {
      throw httpError(400, 'Password must be between 10 and 200 characters');
    }

    const count = await countUsers();
    if (count > 0 && !config.allowRegistration) throw httpError(403, 'Registration is closed');

    const passwordHash = await bcrypt.hash(password, 12);
    let user;
    try {
      [user] = await getDb()
        .insert(schema.users)
        .values({ email, name, passwordHash, role: count === 0 ? 'owner' : 'user' })
        .returning();
    } catch (err) {
      if (err.code === '23505') throw httpError(409, 'An account with that email already exists');
      throw err;
    }

    setSessionCookie(res, user);
    await recordAudit({ actorId: user.id, action: 'auth.register', detail: user.role, ip: req.ip });
    res.status(201).json({ user: publicUser(user) });
  } catch (err) {
    next(err);
  }
});

router.post('/login', async (req, res, next) => {
  try {
    const email = String(req.body?.email || '').trim().toLowerCase();
    const password = String(req.body?.password || '');
    const invalid = () => httpError(401, 'Invalid email or password');

    const [user] = await getDb()
      .select()
      .from(schema.users)
      .where(eq(schema.users.email, email))
      .limit(1);
    if (!user) throw invalid();

    if (user.lockedUntil && new Date(user.lockedUntil) > new Date()) {
      throw httpError(429, 'Too many failed attempts. Try again in a few minutes.');
    }

    const ok = await bcrypt.compare(password, user.passwordHash);
    if (!ok) {
      const failed = user.failedLogins + 1;
      const lockedUntil = failed >= MAX_FAILED ? new Date(Date.now() + LOCK_MINUTES * 60000) : null;
      await getDb()
        .update(schema.users)
        .set({ failedLogins: lockedUntil ? 0 : failed, lockedUntil })
        .where(eq(schema.users.id, user.id));
      await recordAudit({ actorId: user.id, action: 'auth.login_failed', ip: req.ip });
      throw invalid();
    }

    await getDb()
      .update(schema.users)
      .set({ failedLogins: 0, lockedUntil: null })
      .where(eq(schema.users.id, user.id));

    setSessionCookie(res, user);
    await recordAudit({ actorId: user.id, action: 'auth.login', ip: req.ip });
    res.json({ user: publicUser(user) });
  } catch (err) {
    next(err);
  }
});

router.post('/logout', (req, res) => {
  clearSessionCookie(res);
  res.json({ ok: true });
});

router.get('/me', requireAuth, (req, res) => {
  res.json({ user: publicUser(req.user) });
});

export default router;
