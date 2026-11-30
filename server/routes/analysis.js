import { Router } from 'express';
import { requireAuth } from '../middleware/auth.js';
import { analyseUrlHeuristics, analyseDomain } from '../lib/analysis.js';
import { runUrlIntegrations, checkEmailBreaches } from '../lib/integrations.js';
import { recordAudit } from '../lib/audit.js';
import { httpError } from '../lib/errors.js';

const router = Router();
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
router.use(requireAuth);

router.post('/url', async (req, res, next) => {
  try {
    const heuristics = analyseUrlHeuristics(req.body?.url);
    const intel = await runUrlIntegrations(heuristics.url);
    await recordAudit({ actorId: req.user.id, action: 'analysis.url', detail: heuristics.url, ip: req.ip });
    res.json({ ...heuristics, flagged: intel.flagged, integrations: intel.details });
  } catch (err) {
    next(err);
  }
});

router.post('/domain', async (req, res, next) => {
  try {
    const result = await analyseDomain(req.body?.domain);
    await recordAudit({ actorId: req.user.id, action: 'analysis.domain', detail: result.domain, ip: req.ip });
    res.json(result);
  } catch (err) {
    next(err);
  }
});

router.post('/email', async (req, res, next) => {
  try {
    const email = String(req.body?.email || '').trim().toLowerCase();
    if (!EMAIL_RE.test(email)) throw httpError(400, 'Enter a valid email address');
    const result = await checkEmailBreaches(email);
    // The address itself is not stored in the audit trail, only the action.
    await recordAudit({ actorId: req.user.id, action: 'analysis.email', ip: req.ip });
    res.json(result);
  } catch (err) {
    next(err);
  }
});

export default router;
