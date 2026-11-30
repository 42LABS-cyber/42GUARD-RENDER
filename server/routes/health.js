import { Router } from 'express';
import { sql } from 'drizzle-orm';
import { getDb } from '../db/index.js';
import { config } from '../config.js';

const router = Router();

router.get('/', async (req, res) => {
  let database = 'ok';
  try {
    await getDb().execute(sql`SELECT 1`);
  } catch {
    database = 'error';
  }
  const healthy = database === 'ok';
  res.status(healthy ? 200 : 503).json({
    status: healthy ? 'ok' : 'degraded',
    database,
    time: new Date().toISOString(),
    integrations: {
      safeBrowsing: Boolean(config.integrations.safeBrowsingKey),
      virusTotal: Boolean(config.integrations.virusTotalKey),
      haveIBeenPwned: Boolean(config.integrations.hibpKey),
      clamav: false,
    },
  });
});

export default router;
