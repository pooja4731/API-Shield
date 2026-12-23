'use strict';
// Usage: npm run key:create -- "service-name" read,write [daysValid]
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { sha256 } = require('../src/utils');

const [name, scopesArg = 'read', days] = process.argv.slice(2);
if (!name) { console.error('Usage: npm run key:create -- <name> [read,write,admin] [daysValid]'); process.exit(1); }

const file = process.env.API_KEYS_FILE || path.join(__dirname, '..', 'config', 'api-keys.json');
const plain = 'ask_' + crypto.randomBytes(24).toString('base64url');
const record = {
  id: 'key_' + crypto.randomBytes(4).toString('hex'),
  name,
  hash: sha256(plain),
  scopes: scopesArg.split(',').map((s) => s.trim()).filter(Boolean),
  active: true,
  createdAt: new Date().toISOString(),
  expiresAt: days ? new Date(Date.now() + Number(days) * 86400000).toISOString() : null,
};
let list = [];
try { list = JSON.parse(fs.readFileSync(file, 'utf8')); } catch { /* new file */ }
list.push(record);
fs.mkdirSync(path.dirname(file), { recursive: true });
fs.writeFileSync(file, JSON.stringify(list, null, 2));
async function persistPostgres() {
  if (!process.env.DATABASE_URL) return;
  const { Pool } = require('pg');
  const pool = new Pool({ connectionString: process.env.DATABASE_URL });
  await pool.query(`
    CREATE TABLE IF NOT EXISTS api_keys (
      id TEXT PRIMARY KEY,
      name TEXT,
      key_hash TEXT UNIQUE NOT NULL,
      scopes TEXT[] NOT NULL DEFAULT '{}',
      active BOOLEAN NOT NULL DEFAULT TRUE,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      expires_at TIMESTAMPTZ
    );
  `);
  await pool.query(
    `INSERT INTO api_keys (id, name, key_hash, scopes, active, created_at, expires_at)
     VALUES ($1,$2,$3,$4,$5,$6,$7)
     ON CONFLICT (id) DO UPDATE SET name=EXCLUDED.name, key_hash=EXCLUDED.key_hash,
       scopes=EXCLUDED.scopes, active=EXCLUDED.active, expires_at=EXCLUDED.expires_at`,
    [record.id, record.name, record.hash, record.scopes, record.active, record.createdAt,
     record.expiresAt]
  );
  await pool.end();
}

persistPostgres()
  .then(() => console.log(`Created ${record.id} (${record.scopes.join(',')}). Store this key now, it is not shown again:\n\n  ${plain}\n`))
  .catch((e) => { console.error('[keys] PostgreSQL persistence failed:', e.message); process.exit(1); });
