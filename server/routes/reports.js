import { Router } from 'express';
import { desc } from 'drizzle-orm';
import { getDb, schema } from '../db/index.js';
import { requireAuth } from '../middleware/auth.js';
import { httpError } from '../lib/errors.js';

const router = Router();
router.use(requireAuth);

// Prevents spreadsheet formula injection when opening CSV exports.
function csvCell(value) {
  if (value === null || value === undefined) return '';
  let s = value instanceof Date ? value.toISOString() : typeof value === 'object' ? JSON.stringify(value) : String(value);
  if (/^[=+\-@]/.test(s)) s = `'${s}`;
  return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

function toCsv(rows) {
  if (!rows.length) return '';
  const cols = Object.keys(rows[0]);
  return [cols.join(','), ...rows.map((r) => cols.map((c) => csvCell(r[c])).join(','))].join('\n');
}

router.get('/export', async (req, res, next) => {
  try {
    const type = req.query.type;
    const format = req.query.format || 'json';
    if (!['scans', 'threats'].includes(type)) throw httpError(400, 'type must be "scans" or "threats"');
    if (!['json', 'csv'].includes(format)) throw httpError(400, 'format must be "json" or "csv"');

    const rows =
      type === 'scans'
        ? await getDb()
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
            .limit(1000)
        : await getDb()
            .select()
            .from(schema.threats)
            .orderBy(desc(schema.threats.createdAt))
            .limit(1000);

    const date = new Date().toISOString().slice(0, 10);
    const filename = `42guard-${type}-${date}.${format}`;
    res.setHeader('Content-Disposition', `attachment; filename="${filename}"`);

    if (format === 'json') return res.json(rows);
    res.setHeader('Content-Type', 'text/csv; charset=utf-8');
    res.send(toCsv(rows));
  } catch (err) {
    next(err);
  }
});

export default router;
