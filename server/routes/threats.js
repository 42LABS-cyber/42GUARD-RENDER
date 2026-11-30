import { Router } from 'express';
import { and, desc, eq } from 'drizzle-orm';
import { getDb, schema } from '../db/index.js';
import { requireAuth, requireOwner } from '../middleware/auth.js';
import { recordAudit } from '../lib/audit.js';
import { httpError, parseId } from '../lib/errors.js';

const router = Router();
const SEVERITIES = ['low', 'medium', 'high', 'critical'];
const STATUSES = ['open', 'investigating', 'mitigated', 'closed'];

router.use(requireAuth);

router.get('/', async (req, res, next) => {
  try {
    const conds = [];
    if (STATUSES.includes(req.query.status)) conds.push(eq(schema.threats.status, req.query.status));
    if (SEVERITIES.includes(req.query.severity)) conds.push(eq(schema.threats.severity, req.query.severity));

    const rows = await getDb()
      .select()
      .from(schema.threats)
      .where(conds.length ? and(...conds) : undefined)
      .orderBy(desc(schema.threats.createdAt))
      .limit(200);
    res.json({ threats: rows });
  } catch (err) {
    next(err);
  }
});

router.post('/', async (req, res, next) => {
  try {
    const title = String(req.body?.title || '').trim().slice(0, 200);
    if (!title) throw httpError(400, 'Title is required');
    const severity = req.body?.severity ?? 'medium';
    if (!SEVERITIES.includes(severity)) throw httpError(400, 'Invalid severity');

    const [row] = await getDb()
      .insert(schema.threats)
      .values({
        title,
        severity,
        description: String(req.body?.description || '').slice(0, 5000),
        target: String(req.body?.target || '').slice(0, 500),
        source: 'manual',
        createdBy: req.user.id,
      })
      .returning();

    await recordAudit({ actorId: req.user.id, action: 'threat.create', detail: `#${row.id} ${title}`, ip: req.ip });
    res.status(201).json({ threat: row });
  } catch (err) {
    next(err);
  }
});

router.get('/:id', async (req, res, next) => {
  try {
    const id = parseId(req.params.id);
    const [row] = await getDb().select().from(schema.threats).where(eq(schema.threats.id, id)).limit(1);
    if (!row) throw httpError(404, 'Threat not found');
    res.json({ threat: row });
  } catch (err) {
    next(err);
  }
});

router.patch('/:id', async (req, res, next) => {
  try {
    const id = parseId(req.params.id);
    const updates = {};

    if (req.body?.status !== undefined) {
      if (!STATUSES.includes(req.body.status)) throw httpError(400, 'Invalid status');
      updates.status = req.body.status;
    }
    if (req.body?.severity !== undefined) {
      if (!SEVERITIES.includes(req.body.severity)) throw httpError(400, 'Invalid severity');
      updates.severity = req.body.severity;
    }
    if (req.body?.title !== undefined) {
      updates.title = String(req.body.title).trim().slice(0, 200);
      if (!updates.title) throw httpError(400, 'Title cannot be empty');
    }
    if (req.body?.description !== undefined) {
      updates.description = String(req.body.description).slice(0, 5000);
    }
    if (!Object.keys(updates).length) throw httpError(400, 'Nothing to update');
    updates.updatedAt = new Date();

    const [row] = await getDb()
      .update(schema.threats)
      .set(updates)
      .where(eq(schema.threats.id, id))
      .returning();
    if (!row) throw httpError(404, 'Threat not found');

    await recordAudit({
      actorId: req.user.id,
      action: 'threat.update',
      detail: `#${id} ${Object.keys(updates).join(',')}`,
      ip: req.ip,
    });
    res.json({ threat: row });
  } catch (err) {
    next(err);
  }
});

router.delete('/:id', requireOwner, async (req, res, next) => {
  try {
    const id = parseId(req.params.id);
    const [row] = await getDb()
      .delete(schema.threats)
      .where(eq(schema.threats.id, id))
      .returning({ id: schema.threats.id });
    if (!row) throw httpError(404, 'Threat not found');
    await recordAudit({ actorId: req.user.id, action: 'threat.delete', detail: `#${id}`, ip: req.ip });
    res.json({ ok: true });
  } catch (err) {
    next(err);
  }
});

export default router;
