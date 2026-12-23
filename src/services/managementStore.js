'use strict';
const fs = require('fs');
const path = require('path');

function copy(value) {
  return value == null ? value : JSON.parse(JSON.stringify(value));
}

class ManagementStore {
  constructor({ file, pool, ready = Promise.resolve(), defaultService }) {
    this.file = file || null;
    this.pool = pool || null;
    this.defaultService = copy(defaultService);
    this.data = this.readFile();
    if (!this.pool && !this.data) {
      this.data = {
        services: this.defaultService ? [this.defaultService] : [],
        rules: [],
        ipLists: [],
      };
    }
    if (this.pool && !this.data) {
      this.data = { services: [], rules: [], ipLists: [] };
    }
    if (this.pool && this.defaultService
      && !this.data.services.some((service) => service.id === this.defaultService.id)) {
      this.data.services.push(this.defaultService);
    }
    this.ready = Promise.resolve(ready).then(async () => {
      if (!this.pool || !this.defaultService) return;
      await this.pool.query(
        `INSERT INTO services (id, name, slug, upstream_url, mode, active)
         VALUES ($1, $2, $3, $4, $5, TRUE)
         ON CONFLICT (id) DO NOTHING`,
        [
          this.defaultService.id,
          this.defaultService.name,
          this.defaultService.slug,
          this.defaultService.upstream_url,
          this.defaultService.mode,
        ]
      );
      await this.refreshCache();
    }).catch((error) => {
      console.error('[management] PostgreSQL cache load failed:', error.message);
    });
  }

  async refreshCache() {
    const [services, rules, ipLists] = await Promise.all([
      this.pool.query('SELECT id, name, slug, upstream_url, mode, active FROM services WHERE active = TRUE ORDER BY id'),
      this.pool.query(
        `SELECT id, name, category, pattern, target, severity, points, is_enabled
         FROM rules WHERE built_in = FALSE ORDER BY id`
      ),
      this.pool.query('SELECT id, ip_or_cidr, list_type, reason, expires_at FROM ip_lists ORDER BY id'),
    ]);
    this.data = {
      services: services.rows.map((row) => ({ ...row, is_active: row.active })),
      rules: rules.rows,
      ipLists: ipLists.rows,
    };
  }

  readFile() {
    if (!this.file) return null;
    try {
      const data = JSON.parse(fs.readFileSync(this.file, 'utf8'));
      return {
        services: Array.isArray(data.services) ? data.services : [],
        rules: Array.isArray(data.rules) ? data.rules : [],
        ipLists: Array.isArray(data.ipLists) ? data.ipLists : [],
      };
    } catch (error) {
      if (error.code === 'ENOENT') return null;
      throw new Error(`Cannot read management data file ${this.file}: ${error.message}`);
    }
  }

  persist() {
    if (!this.file) return;
    fs.mkdirSync(path.dirname(this.file), { recursive: true });
    const temporaryFile = `${this.file}.${process.pid}.tmp`;
    fs.writeFileSync(temporaryFile, `${JSON.stringify(this.data, null, 2)}\n`, { mode: 0o600 });
    fs.renameSync(temporaryFile, this.file);
  }

  async listServices() {
    await this.ready;
    if (this.pool) {
      try {
        const { rows } = await this.pool.query(
          'SELECT id, name, slug, upstream_url, mode, active FROM services WHERE active = TRUE ORDER BY id'
        );
        this.data.services = rows.map((row) => ({ ...row, is_active: row.active }));
      } catch (error) {
        console.error('[management] service cache used:', error.message);
      }
    }
    return this.data.services
      .filter((service) => service.active !== false && service.is_active !== false)
      .map((service) => ({ ...service, is_active: service.active !== false && service.is_active !== false }));
  }

  async deleteService(id) {
    await this.ready;
    if (this.pool) {
      const { rows } = await this.pool.query(
        `UPDATE services SET active = FALSE
         WHERE id = $1 AND active = TRUE
         RETURNING id, name, slug, mode, active`,
        [id]
      );
      if (!rows[0]) return null;
      this.data.services = this.data.services.filter((service) => String(service.id) !== id);
      return { before: { ...rows[0], active: true }, after: { ...rows[0], active: false } };
    }
    const service = this.data.services.find(
      (record) => String(record.id) === id && record.active !== false && record.is_active !== false
    );
    if (!service) return null;
    const before = copy(service);
    service.active = false;
    this.persist();
    return { before, after: copy(service) };
  }

  async listCustomRules() {
    await this.ready;
    if (this.pool) {
      try {
        const { rows } = await this.pool.query(
          `SELECT id, name, category, pattern, target, severity, points, is_enabled
           FROM rules WHERE built_in = FALSE ORDER BY id`
        );
        this.data.rules = rows;
      } catch (error) {
        console.error('[management] rule cache used:', error.message);
      }
    }
    return copy(this.data.rules);
  }

  async deleteCustomRule(id) {
    await this.ready;
    if (this.pool) {
      const { rows } = await this.pool.query(
        'DELETE FROM rules WHERE id = $1 AND built_in = FALSE RETURNING id, name, category, target, severity, points, is_enabled',
        [id]
      );
      if (rows[0]) this.data.rules = this.data.rules.filter((rule) => String(rule.id) !== id);
      return rows[0] ? { before: rows[0], after: null } : null;
    }
    const index = this.data.rules.findIndex((rule) => String(rule.id) === id);
    if (index === -1) return null;
    const [before] = this.data.rules.splice(index, 1);
    this.persist();
    return { before: copy(before), after: null };
  }

  async listIpLists() {
    await this.ready;
    if (this.pool) {
      try {
        const { rows } = await this.pool.query(
          'SELECT id, ip_or_cidr, list_type, reason, expires_at FROM ip_lists ORDER BY id'
        );
        this.data.ipLists = rows;
      } catch (error) {
        console.error('[management] IP-list cache used:', error.message);
      }
    }
    return copy(this.data.ipLists);
  }

  async deleteIpList(id) {
    await this.ready;
    if (this.pool) {
      const { rows } = await this.pool.query(
        'DELETE FROM ip_lists WHERE id = $1 RETURNING id, ip_or_cidr, list_type',
        [id]
      );
      if (rows[0]) this.data.ipLists = this.data.ipLists.filter((item) => String(item.id) !== id);
      return rows[0] ? { before: rows[0], after: null } : null;
    }
    const index = this.data.ipLists.findIndex((item) => String(item.id) === id);
    if (index === -1) return null;
    const [before] = this.data.ipLists.splice(index, 1);
    this.persist();
    return { before: copy(before), after: null };
  }
}

module.exports = { ManagementStore };
