'use strict';
const fs = require('fs');
const path = require('path');
const { sha256 } = require('../utils');

/**
 * API key registry. Only SHA-256 hashes are stored; plaintext keys are shown once
 * by `npm run key:create`. Keys load at startup (restart to pick up changes).
 * The lookup interface stays the same when keys later move to PostgreSQL.
 */
class KeyStore {
  constructor({ file, keys, pool, ready = Promise.resolve() } = {}) {
    this.file = file || null;
    this.persistToFile = (keys === undefined || keys === null) && !pool && Boolean(file);
    this.byHash = new Map();
    const records = keys !== undefined && keys !== null ? keys : this.read(file);
    for (const rec of records) {
      this.byHash.set(rec.hash, this.normalize(rec));
    }
    this.configuredByHash = new Map(this.byHash);
    this.pool = pool;
    this.ready = Promise.resolve(ready)
      .then(() => this.refreshFromPostgres())
      .catch((error) => {
        console.error('[keys] PostgreSQL cache load failed:', error.message);
      });
  }

  normalize(record) {
    return {
      ...record,
      revoked_at: record.revoked_at || record.revokedAt || null,
    };
  }

  read(file) {
    if (!file) return [];
    try { return JSON.parse(fs.readFileSync(file, 'utf8')); }
    catch (e) {
      if (e.code === 'ENOENT') return [];
      throw new Error(`Cannot read API keys file ${file}: ${e.message}`);
    }
  }
  async refreshFromPostgres() {
    if (!this.pool) return;
    const { rows } = await this.pool.query(
      'SELECT id, name, key_hash AS hash, scopes, active, expires_at, revoked_at FROM api_keys'
    );
    const nextByHash = new Map(this.configuredByHash);
    for (const rec of rows) {
      nextByHash.set(rec.hash, this.normalize({
        id: rec.id,
        name: rec.name,
        hash: rec.hash,
        scopes: rec.scopes || [],
        active: rec.active,
        expiresAt: rec.expires_at,
        revoked_at: rec.revoked_at,
      }));
    }
    this.byHash = nextByHash;
  }

  async getById(id) {
    await this.ready;
    return [...this.byHash.values()].find((record) => String(record.id) === id) || null;
  }

  persistFile() {
    if (!this.persistToFile) return;
    fs.mkdirSync(path.dirname(this.file), { recursive: true });
    const records = [...this.byHash.values()].map(({ revokedAt, ...record }) => record);
    const temporaryFile = `${this.file}.${process.pid}.tmp`;
    fs.writeFileSync(temporaryFile, `${JSON.stringify(records, null, 2)}\n`, { mode: 0o600 });
    fs.renameSync(temporaryFile, this.file);
  }

  async setActive(id, active) {
    await this.ready;
    const current = await this.getById(id);
    if (!current) return null;
    const currentlyActive = current.active !== false && !current.revoked_at;
    if (currentlyActive === active) {
      const error = new Error(active ? 'API key is already active.' : 'API key is already revoked.');
      error.code = 'INVALID_STATE';
      throw error;
    }

    let updated;
    if (this.pool) {
      const revokedAt = active ? null : new Date();
      const { rows } = await this.pool.query(
        `UPDATE api_keys
         SET active = $2, revoked_at = $3
         WHERE id = $1 AND ((active = TRUE AND revoked_at IS NULL) <> $2)
         RETURNING id, name, key_hash AS hash, scopes, active, expires_at, revoked_at`,
        [id, active, revokedAt]
      );
      if (!rows[0]) {
        const latest = await this.pool.query(
          'SELECT active FROM api_keys WHERE id = $1',
          [id]
        );
        if (!latest.rows[0]) return null;
        const error = new Error(active ? 'API key is already active.' : 'API key is already revoked.');
        error.code = 'INVALID_STATE';
        throw error;
      }
      updated = this.normalize({
        ...rows[0],
        expiresAt: rows[0].expires_at,
        revoked_at: rows[0].revoked_at,
      });
    } else {
      updated = this.normalize({
        ...current,
        active,
        revoked_at: active ? null : new Date().toISOString(),
      });
      this.byHash.set(current.hash, updated);
      this.persistFile();
    }

    if (this.pool) this.byHash.set(updated.hash, updated);
    return { before: current, after: updated };
  }
  list() {
    return [...this.byHash.values()].map((record) => ({
      id: record.id,
      name: record.name || record.label || 'API key',
      scopes: record.scopes || [],
      active: record.active !== false && !record.revoked_at,
      expiresAt: record.expiresAt || null,
      revokedAt: record.revoked_at || null,
      serviceId: record.serviceId || record.service_id || null,
    }));
  }
  verify(plain) {
    const rec = this.byHash.get(sha256(plain));
    if (!rec) return { valid: false, reason: 'INVALID_API_KEY' };
    if (rec.active === false || rec.revoked_at) return { valid: false, reason: 'API_KEY_REVOKED' };
    if (rec.expiresAt && Date.parse(rec.expiresAt) <= Date.now()) return { valid: false, reason: 'API_KEY_EXPIRED' };
    return { valid: true, subject: rec.id, scopes: rec.scopes || [] };
  }
}

module.exports = { KeyStore };
