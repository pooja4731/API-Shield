'use strict';
const fs = require('fs');
const path = require('path');

const SECRET_FIELD = /authorization|cookie|password|token|secret|key|hash/i;

function safeValue(value) {
  if (Array.isArray(value)) return value.map(safeValue);
  if (!value || typeof value !== 'object') return value;
  return Object.fromEntries(
    Object.entries(value)
      .filter(([name]) => !SECRET_FIELD.test(name))
      .map(([name, entry]) => [name, safeValue(entry)])
  );
}

class AdminAuditLogger {
  constructor({ file, pool, ready = Promise.resolve() }) {
    this.file = file || null;
    this.pool = pool || null;
    this.ready = Promise.resolve(ready);
    this.buffer = [];
  }

  async log(change) {
    await this.ready;
    const entry = {
      timestamp: new Date().toISOString(),
      adminId: String(change.adminId),
      action: String(change.action),
      entity: String(change.entity),
      entityId: String(change.entityId),
      before: safeValue(change.before),
      after: safeValue(change.after),
    };
    if (this.file) {
      fs.mkdirSync(path.dirname(this.file), { recursive: true });
      fs.appendFileSync(this.file, `${JSON.stringify(entry)}\n`, { mode: 0o600 });
    }
    if (this.pool) {
      await this.pool.query(
        `INSERT INTO audit_logs (user_id, action, entity, entity_id, changes, created_at)
         VALUES ($1, $2, $3, $4, $5::jsonb, $6)`,
        [
          entry.adminId,
          entry.action,
          entry.entity,
          entry.entityId,
          JSON.stringify({ before: entry.before, after: entry.after }),
          entry.timestamp,
        ]
      );
    }
    this.buffer.push(entry);
    return entry;
  }

  recent(limit = 100) {
    if (!this.file || !fs.existsSync(this.file)) return this.buffer.slice(-limit);
    const entries = fs.readFileSync(this.file, 'utf8')
      .split(/\r?\n/)
      .filter(Boolean)
      .map((line) => JSON.parse(line));
    return entries.slice(-limit);
  }

  close() {}
}

module.exports = { AdminAuditLogger };
