import { eq } from 'drizzle-orm';
import { getDb, schema } from '../db/index.js';
import { SESSION_COOKIE, verifySession } from '../lib/session.js';

export function publicUser(u) {
  return { id: u.id, email: u.email, name: u.name, role: u.role, createdAt: u.createdAt };
}

// Loads the user on every request, so role changes and deletions take effect immediately.
export async function requireAuth(req, res, next) {
  try {
    const token = req.cookies?.[SESSION_COOKIE];
    const payload = token ? verifySession(token) : null;
    if (!payload) return res.status(401).json({ error: 'Sign in required' });

    const [user] = await getDb()
      .select()
      .from(schema.users)
      .where(eq(schema.users.id, payload.sub))
      .limit(1);
    if (!user) return res.status(401).json({ error: 'Sign in required' });

    req.user = user;
    next();
  } catch (err) {
    next(err);
  }
}

export function requireAdmin(req, res, next) {
  if (!['owner', 'admin'].includes(req.user?.role)) {
    return res.status(403).json({ error: 'Administrator access required' });
  }
  next();
}

export function requireOwner(req, res, next) {
  if (req.user?.role !== 'owner') {
    return res.status(403).json({ error: 'Owner access required' });
  }
  next();
}
