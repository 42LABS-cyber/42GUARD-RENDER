import { neon } from '@neondatabase/serverless';
import { drizzle } from 'drizzle-orm/neon-http';
import { config } from '../config.js';
import * as schema from './schema.js';

let db = null;

export function getDb() {
  if (!config.databaseUrl) {
    throw new Error('DATABASE_URL is not set');
  }
  if (!db) {
    db = drizzle(neon(config.databaseUrl), { schema });
  }
  return db;
}

export { schema };
