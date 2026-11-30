import { getDb, schema } from '../db/index.js';

export async function recordAudit({ actorId = null, action, detail = '', ip = null }) {
  try {
    await getDb().insert(schema.auditLogs).values({
      actorId,
      action,
      detail: String(detail).slice(0, 500),
      ip: ip ? String(ip) : null,
    });
  } catch (err) {
    // Audit failures must never break the request that triggered them.
    console.error('audit write failed:', err.message);
  }
}
