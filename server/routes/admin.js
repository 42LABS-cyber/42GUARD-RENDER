import { Router } from 'express';
import { asc, desc, eq } from 'drizzle-orm';
import { getDb, schema } from '../db/index.js';
import { requireAuth, requireAdmin, requireOwner } from '../middleware/auth.js';
import { recordAudit } from '../lib/audit.js';
import { httpError, parseId } from '../lib/errors.js';

const router = Router();
const ROLES = ['owner', 'admin', 'user'];

router.use(requireAuth, requireAdmin);

router.get('/users', async (req, res, next) => {
  try {
    const users = await getDb()
      .select({
        id: schema.users.id,
        email: schema.users.email,
        name: schema.users.name,
        role: schema.users.role,
        createdAt: schema.users.createdAt,
      })
      .from(schema.users)
      .orderBy(asc(schema.users.id));
    res.json({ users });
  } catch (err) {
    next(err);
  }
});

// Only the owner can change roles, and nobody can change their own.
router.patch('/users/:id', requireOwner, async (req, res, next) => {
  try {
    const id = parseId(req.params.id);
    const role = req.body?.role;
    if (!ROLES.includes(role)) throw httpError(400, 'Invalid role');
    if (id === req.user.id) throw httpError(400, 'You cannot change your own role');

    const [row] = await getDb()
      .update(schema.users)
      .set({ role })
      .where(eq(schema.users.id, id))
      .returning({ id: schema.users.id, email: schema.users.email, role: schema.users.role });
    if (!row) throw httpError(404, 'User not found');

    await recordAudit({ actorId: req.user.id, action: 'admin.role_change', detail: `user #${id} -> ${role}`, ip: req.ip });
    res.json({ user: row });
  } catch (err) {
    next(err);
  }
});

router.get('/audit', async (req, res, next) => {
  try {
    const limit = Math.min(Number(req.query.limit) || 100, 500);
    const entries = await getDb()
      .select()
      .from(schema.auditLogs)
      .orderBy(desc(schema.auditLogs.createdAt))
      .limit(limit);
    res.json({ entries });
  } catch (err) {
    next(err);
  }
});

export default router;
