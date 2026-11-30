import { Router } from 'express';
import { desc, eq } from 'drizzle-orm';
import { getDb, schema } from '../db/index.js';
import { requireAuth } from '../middleware/auth.js';
import { scanWebsite } from '../lib/scanner.js';
import { recordAudit } from '../lib/audit.js';
import { httpError, parseId } from '../lib/errors.js';

const router = Router();
router.use(requireAuth);

router.get('/', async (req, res, next) => {
  try {
    const limit = Math.min(Number(req.query.limit) || 50, 200);
    const rows = await getDb()
      .select({
        id: schema.scans.id,
        url: schema.scans.url,
        finalUrl: schema.scans.finalUrl,
        score: schema.scans.score,
        grade: schema.scans.grade,
        createdAt: schema.scans.createdAt,
      })
      .from(schema.scans)
      .orderBy(desc(schema.scans.createdAt))
      .limit(limit);
    res.json({ scans: rows });
  } catch (err) {
    next(err);
  }
});

router.get('/:id', async (req, res, next) => {
  try {
    const id = parseId(req.params.id);
    const [row] = await getDb().select().from(schema.scans).where(eq(schema.scans.id, id)).limit(1);
    if (!row) throw httpError(404, 'Scan not found');
    res.json({ scan: row });
  } catch (err) {
    next(err);
  }
});

router.post('/', async (req, res, next) => {
  try {
    const result = await scanWebsite(req.body?.url);

    const [row] = await getDb()
      .insert(schema.scans)
      .values({
        url: result.url,
        finalUrl: result.finalUrl,
        score: result.score,
        grade: result.grade,
        result,
        createdBy: req.user.id,
      })
      .returning({ id: schema.scans.id });

    // Critical findings are also recorded as threats so they appear on the Threats page.
    const critical = result.findings.filter((f) => f.severity === 'critical');
    if (critical.length) {
      await getDb()
        .insert(schema.threats)
        .values(
          critical.map((f) => ({
            title: `${f.title} (${result.finalUrl})`.slice(0, 200),
            description: f.detail,
            severity: 'critical',
            source: 'scanner',
            target: result.finalUrl,
            createdBy: req.user.id,
          })),
        );
    }

    await recordAudit({ actorId: req.user.id, action: 'scan.run', detail: result.finalUrl, ip: req.ip });
    res.status(201).json({ id: row.id, ...result });
  } catch (err) {
    next(err);
  }
});

export default router;
