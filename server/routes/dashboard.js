import { Router } from 'express';
import { desc, ne, sql } from 'drizzle-orm';
import { getDb, schema } from '../db/index.js';
import { requireAuth } from '../middleware/auth.js';

const router = Router();
router.use(requireAuth);

router.get('/summary', async (req, res, next) => {
  try {
    const db = getDb();
    const openThreats = ne(schema.threats.status, 'closed');

    const [scanTotals] = await db
      .select({
        total: sql`count(*)::int`,
        avg: sql`coalesce(round(avg(${schema.scans.score})), 0)::int`,
      })
      .from(schema.scans);

    const bySeverity = await db
      .select({ severity: schema.threats.severity, count: sql`count(*)::int` })
      .from(schema.threats)
      .where(openThreats)
      .groupBy(schema.threats.severity);

    const recentScans = await db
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
      .limit(5);

    const recentThreats = await db
      .select()
      .from(schema.threats)
      .orderBy(desc(schema.threats.createdAt))
      .limit(5);

    res.json({
      totals: {
        scans: scanTotals.total,
        avgScore: scanTotals.avg,
        openThreats: bySeverity.reduce((sum, r) => sum + r.count, 0),
      },
      bySeverity,
      recentScans,
      recentThreats,
    });
  } catch (err) {
    next(err);
  }
});

export default router;
