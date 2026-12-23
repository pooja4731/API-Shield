'use strict';

const fs = require('fs');

class AdminUserStore {
  constructor({ file, pool, ready = Promise.resolve() } = {}) {
    this.file = file;
    this.pool = pool;
    this.cachedUsers = this.readFile();
    this.ready = Promise.resolve(ready)
      .then(() => this.refreshFromPostgres())
      .catch((error) => {
        console.error('[admin-users] PostgreSQL cache load failed:', error.message);
      });
  }

  readFile() {
    if (!this.file) return [];
    try {
      const users = JSON.parse(fs.readFileSync(this.file, 'utf8'));
      return Array.isArray(users) ? users.map((user) => ({
        id: user.id,
        email: user.email,
        name: user.name,
        active: user.active !== false,
        createdAt: user.createdAt || user.created_at || null,
      })) : [];
    } catch (error) {
      if (error.code === 'ENOENT') return [];
      throw error;
    }
  }

  async refreshFromPostgres() {
    if (!this.pool) return;
    const { rows } = await this.pool.query(
      `SELECT id, email, name, active, created_at AS "createdAt" FROM admin_users`
    );
    this.cachedUsers = rows;
  }

  async getById(id) {
    await this.ready;
    if (this.pool) {
      try {
        const { rows } = await this.pool.query(
          `SELECT id, email, name, active, created_at AS "createdAt"
           FROM admin_users WHERE id::text = $1`,
          [String(id)]
        );
        return rows[0] || null;
      } catch (error) {
        console.error('[admin-users] cached user lookup used:', error.message);
      }
    }
    const user = this.cachedUsers.find((record) => String(record.id) === String(id));
    if (!user) return null;
    return {
      id: String(user.id),
      email: user.email,
      name: user.name,
      active: user.active !== false,
      createdAt: user.createdAt || null,
    };
  }
}

module.exports = { AdminUserStore };
