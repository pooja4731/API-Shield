'use strict';

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

function safeEqual(left, right) {
  const a = Buffer.from(String(left || ''), 'hex');
  const b = Buffer.from(String(right || ''), 'hex');
  return a.length === b.length && a.length > 0 && crypto.timingSafeEqual(a, b);
}

function userFromRow(row) {
  if (!row) return null;
  return {
    id: String(row.id),
    email: row.email,
    name: row.name,
    passwordHash: row.passwordHash ?? row.password_hash ?? null,
    role: row.role,
    active: row.active === true,
    verified: row.verified === true,
    sessionVersion: Number(row.sessionVersion ?? row.session_version ?? 0),
    invitedBy: row.invitedBy ?? row.invited_by ?? null,
    createdAt: row.createdAt ?? row.created_at ?? null,
  };
}

class DashboardAccountStore {
  constructor({ file, pool, ready = Promise.resolve() } = {}) {
    this.file = file;
    this.pool = pool || null;
    this.ready = Promise.resolve(ready);
    this.serial = Promise.resolve();
  }

  normalizeEmail(email) {
    return String(email || '').trim().toLowerCase();
  }

  readFile() {
    try {
      const data = JSON.parse(fs.readFileSync(this.file, 'utf8'));
      if (data?.version !== 2) return { version: 2, users: [], otps: [] };
      return {
        version: 2,
        users: Array.isArray(data.users) ? data.users : [],
        otps: Array.isArray(data.otps) ? data.otps : [],
      };
    } catch (error) {
      if (error.code === 'ENOENT') return { version: 2, users: [], otps: [] };
      throw error;
    }
  }

  writeFile(data) {
    fs.mkdirSync(path.dirname(this.file), { recursive: true });
    const temporaryFile = `${this.file}.${process.pid}.${crypto.randomUUID()}.tmp`;
    fs.writeFileSync(temporaryFile, `${JSON.stringify(data, null, 2)}\n`, { mode: 0o600 });
    fs.renameSync(temporaryFile, this.file);
  }

  mutateFile(operation) {
    const result = this.serial.then(async () => {
      await this.ready;
      const data = this.readFile();
      const value = await operation(data);
      this.writeFile(data);
      return value;
    });
    this.serial = result.catch(() => {});
    return result;
  }

  async withTransaction(operation) {
    await this.ready;
    const client = await this.pool.connect();
    try {
      await client.query('BEGIN');
      const value = await operation(client);
      await client.query('COMMIT');
      return value;
    } catch (error) {
      await client.query('ROLLBACK');
      throw error;
    } finally {
      client.release();
    }
  }

  async getById(id) {
    await this.ready;
    if (this.pool) {
      const { rows } = await this.pool.query(
        `SELECT id, email, name, password_hash AS "passwordHash", role, active, verified,
                session_version AS "sessionVersion", invited_by AS "invitedBy",
                created_at AS "createdAt"
         FROM users WHERE id = $1`,
        [String(id)]
      );
      return userFromRow(rows[0]);
    }
    const account = this.readFile().users.find((user) => String(user.id) === String(id));
    return userFromRow(account);
  }

  async getByEmail(email) {
    await this.ready;
    const normalizedEmail = this.normalizeEmail(email);
    if (this.pool) {
      const { rows } = await this.pool.query(
        `SELECT id, email, name, password_hash AS "passwordHash", role, active, verified,
                session_version AS "sessionVersion", invited_by AS "invitedBy",
                created_at AS "createdAt"
         FROM users WHERE email = $1`,
        [normalizedEmail]
      );
      return userFromRow(rows[0]);
    }
    const account = this.readFile().users.find((user) => user.email === normalizedEmail);
    return userFromRow(account);
  }

  async hasVerifiedOwner() {
    await this.ready;
    if (this.pool) {
      const { rows } = await this.pool.query(
        `SELECT 1 FROM users WHERE role = 'owner' AND verified = TRUE AND active = TRUE LIMIT 1`
      );
      return rows.length > 0;
    }
    return this.readFile().users.some((user) => user.role === 'owner'
      && user.verified === true && user.active !== false);
  }

  async getSignupRetryStatus(email) {
    const account = await this.getByEmail(email);
    if (!account || account.verified || !account.active) return { error: 'account_unavailable' };
    if (this.pool) {
      const { rows } = await this.pool.query(
        `SELECT COUNT(*)::int AS count FROM email_otps
         WHERE user_id = $1 AND purpose = 'verify' AND is_resend = TRUE
           AND created_at >= NOW() - INTERVAL '1 hour'`,
        [account.id]
      );
      return rows[0].count >= 5 ? { error: 'resend_limit' } : { account };
    }
    const resends = this.readFile().otps.filter((entry) => entry.userId === account.id
      && entry.purpose === 'verify' && entry.isResend
      && Date.now() - Date.parse(entry.createdAt) < 60 * 60_000);
    return resends.length >= 5 ? { error: 'resend_limit' } : { account };
  }

  async createPendingAccount({ email, name, passwordHash, otp }) {
    const normalizedEmail = this.normalizeEmail(email);
    const createdAt = new Date().toISOString();
    if (this.pool) {
      return this.withTransaction(async (client) => {
        await client.query('LOCK TABLE users IN EXCLUSIVE MODE');
        const { rows: existing } = await client.query(
          `SELECT id, verified, active FROM users WHERE email = $1 FOR UPDATE`,
          [normalizedEmail]
        );
        let id;
        if (existing.length) {
          if (existing[0].verified || !existing[0].active) return { error: 'email_in_use' };
          const { rows: resends } = await client.query(
            `SELECT COUNT(*)::int AS count FROM email_otps
             WHERE user_id = $1 AND purpose = 'verify' AND is_resend = TRUE
               AND created_at >= NOW() - INTERVAL '1 hour'`,
            [existing[0].id]
          );
          if (resends[0].count >= 5) return { error: 'resend_limit' };
          id = existing[0].id;
          await client.query(
            `UPDATE users SET name = $2, password_hash = $3, role = 'owner',
                 invited_by = NULL, updated_at = NOW()
             WHERE id = $1`,
            [id, String(name || '').trim().slice(0, 200), passwordHash || null]
          );
          await client.query(
            `UPDATE email_otps SET consumed_at = NOW()
             WHERE user_id = $1 AND purpose = 'verify' AND consumed_at IS NULL`,
            [id]
          );
        } else {
          id = crypto.randomUUID();
          await client.query(
            `INSERT INTO users (id, email, name, password_hash, role, active, verified, invited_by)
             VALUES ($1,$2,$3,$4,'owner',TRUE,FALSE,NULL)`,
            [id, normalizedEmail, String(name || '').trim().slice(0, 200), passwordHash || null]
          );
        }
        const { rows } = await client.query(
          `SELECT id, email, name, password_hash AS "passwordHash", role, active, verified,
                  session_version AS "sessionVersion", invited_by AS "invitedBy",
                  created_at AS "createdAt"
           FROM users WHERE id = $1`,
          [id]
        );
        await client.query(
          `INSERT INTO email_otps (id, user_id, purpose, otp_hash, expires_at, is_resend, created_at)
           VALUES ($1,$2,'verify',$3,$4,$5,$6)`,
          [crypto.randomUUID(), id, otp.hash, otp.expiresAt, existing.length > 0, createdAt]
        );
        return { user: userFromRow(rows[0]), refreshed: existing.length > 0 };
      });
    }

    return this.mutateFile((data) => {
      let user = data.users.find((entry) => entry.email === normalizedEmail);
      const refreshed = Boolean(user);
      if (user && (user.verified || user.active === false)) return { error: 'email_in_use' };
      if (user) {
        const resends = data.otps.filter((entry) => entry.userId === user.id
          && entry.purpose === 'verify' && entry.isResend
          && Date.now() - Date.parse(entry.createdAt) < 60 * 60_000);
        if (resends.length >= 5) return { error: 'resend_limit' };
        Object.assign(user, {
          name: String(name || '').trim().slice(0, 200),
          passwordHash: passwordHash || null,
          role: 'owner',
          invitedBy: null,
          updatedAt: createdAt,
        });
        for (const entry of data.otps) {
          if (entry.userId === user.id && entry.purpose === 'verify' && !entry.consumedAt) {
            entry.consumedAt = createdAt;
          }
        }
      } else {
        user = {
          id: crypto.randomUUID(),
          email: normalizedEmail,
          name: String(name || '').trim().slice(0, 200),
          passwordHash: passwordHash || null,
          role: 'owner',
          active: true,
          verified: false,
          sessionVersion: 0,
          invitedBy: null,
          createdAt,
        };
        data.users.push(user);
      }
      data.otps.push({
        id: crypto.randomUUID(),
        userId: user.id,
        purpose: otp.purpose || 'verify',
        hash: otp.hash,
        expiresAt: otp.expiresAt,
        attempts: 0,
        isResend: refreshed,
        createdAt,
        consumedAt: null,
      });
      return { user: userFromRow(user), refreshed };
    });
  }

  async getResendStatus(email, now = Date.now()) {
    const account = await this.getByEmail(email);
    if (!account || account.verified || !account.active) return { error: 'account_unavailable' };
    if (this.pool) {
      const { rows } = await this.pool.query(
        `SELECT created_at AS "createdAt" FROM email_otps
         WHERE user_id = $1 AND purpose = 'verify' ORDER BY created_at DESC LIMIT 1`,
        [account.id]
      );
      const latestAt = rows[0] ? new Date(rows[0].createdAt).getTime() : 0;
      const { rows: counts } = await this.pool.query(
        `SELECT COUNT(*)::int AS count FROM email_otps
         WHERE user_id = $1 AND purpose = 'verify' AND is_resend = TRUE
           AND created_at >= NOW() - INTERVAL '1 hour'`,
        [account.id]
      );
      if (now - latestAt < 60_000) return { error: 'cooldown' };
      if (counts[0].count >= 5) return { error: 'resend_limit' };
      return { account };
    }
    const otps = this.readFile().otps.filter((otp) => otp.userId === account.id && otp.purpose === 'verify');
    const latest = otps.sort((a, b) => Date.parse(b.createdAt) - Date.parse(a.createdAt))[0];
    if (latest && now - Date.parse(latest.createdAt) < 60_000) return { error: 'cooldown' };
    const resends = otps.filter((otp) => otp.isResend && now - Date.parse(otp.createdAt) < 60 * 60_000);
    if (resends.length >= 5) return { error: 'resend_limit' };
    return { account };
  }

  async replaceVerificationOtp(email, otp, now = Date.now()) {
    const status = await this.getResendStatus(email, now);
    if (!status.account) return status;
    const createdAt = new Date(now).toISOString();
    if (this.pool) {
      return this.withTransaction(async (client) => {
        await client.query('SELECT id FROM users WHERE id = $1 FOR UPDATE', [status.account.id]);
        const { rows: latestRows } = await client.query(
          `SELECT created_at AS "createdAt" FROM email_otps
           WHERE user_id = $1 AND purpose = 'verify' ORDER BY created_at DESC LIMIT 1`,
          [status.account.id]
        );
        if (latestRows[0] && now - new Date(latestRows[0].createdAt).getTime() < 60_000) return { error: 'cooldown' };
        const { rows: countRows } = await client.query(
          `SELECT COUNT(*)::int AS count FROM email_otps
           WHERE user_id = $1 AND purpose = 'verify' AND is_resend = TRUE
             AND created_at >= NOW() - INTERVAL '1 hour'`,
          [status.account.id]
        );
        if (countRows[0].count >= 5) return { error: 'resend_limit' };
        await client.query(
          `UPDATE email_otps SET consumed_at = NOW()
           WHERE user_id = $1 AND purpose = 'verify' AND consumed_at IS NULL`,
          [status.account.id]
        );
        await client.query(
          `INSERT INTO email_otps (id, user_id, purpose, otp_hash, expires_at, is_resend, created_at)
           VALUES ($1,$2,'verify',$3,$4,TRUE,$5)`,
          [crypto.randomUUID(), status.account.id, otp.hash, otp.expiresAt, createdAt]
        );
        return { account: status.account };
      });
    }
    return this.mutateFile((data) => {
      const account = data.users.find((user) => user.id === status.account.id);
      if (!account || account.verified || !account.active) return { error: 'account_unavailable' };
      const previous = data.otps.filter((entry) => entry.userId === account.id && entry.purpose === 'verify');
      const latest = previous.sort((a, b) => Date.parse(b.createdAt) - Date.parse(a.createdAt))[0];
      if (latest && now - Date.parse(latest.createdAt) < 60_000) return { error: 'cooldown' };
      if (previous.filter((entry) => entry.isResend && now - Date.parse(entry.createdAt) < 60 * 60_000).length >= 5) {
        return { error: 'resend_limit' };
      }
      for (const entry of data.otps) {
        if (entry.userId === account.id && entry.purpose === 'verify' && !entry.consumedAt) entry.consumedAt = createdAt;
      }
      data.otps.push({
        id: crypto.randomUUID(),
        userId: account.id,
        purpose: 'verify',
        hash: otp.hash,
        expiresAt: otp.expiresAt,
        attempts: 0,
        isResend: true,
        createdAt,
        consumedAt: null,
      });
      return { account: userFromRow(account) };
    });
  }

  async createPasswordResetOtp(email, otp) {
    const account = await this.getByEmail(email);
    if (!account || !account.verified || !account.active) return null;
    const createdAt = new Date().toISOString();
    if (this.pool) {
      await this.withTransaction(async (client) => {
        await client.query('SELECT id FROM users WHERE id = $1 FOR UPDATE', [account.id]);
        await client.query(
          `UPDATE email_otps SET consumed_at = NOW()
           WHERE user_id = $1 AND purpose = 'reset' AND consumed_at IS NULL`,
          [account.id]
        );
        await client.query(
          `INSERT INTO email_otps (id, user_id, purpose, otp_hash, expires_at, is_resend, created_at)
           VALUES ($1,$2,'reset',$3,$4,FALSE,$5)`,
          [crypto.randomUUID(), account.id, otp.hash, otp.expiresAt, createdAt]
        );
      });
      return account;
    }
    return this.mutateFile((data) => {
      const user = data.users.find((entry) => entry.id === account.id && entry.verified && entry.active);
      if (!user) return null;
      for (const entry of data.otps) {
        if (entry.userId === user.id && entry.purpose === 'reset' && !entry.consumedAt) entry.consumedAt = createdAt;
      }
      data.otps.push({
        id: crypto.randomUUID(), userId: user.id, purpose: 'reset', hash: otp.hash,
        expiresAt: otp.expiresAt, attempts: 0, isResend: false, createdAt, consumedAt: null,
      });
      return userFromRow(user);
    });
  }

  async verifyOtp({ email, purpose, hash, newPasswordHash = null, name = null }) {
    const normalizedEmail = this.normalizeEmail(email);
    const applyFile = (data) => {
      const user = data.users.find((entry) => entry.email === normalizedEmail);
      if (!user || !user.active) return { error: 'otp_invalid' };
      const otp = data.otps
        .filter((entry) => entry.userId === user.id && entry.purpose === purpose && !entry.consumedAt)
        .sort((a, b) => Date.parse(b.createdAt) - Date.parse(a.createdAt))[0];
      if (!otp) return { error: 'otp_invalid' };
      if (Date.parse(otp.expiresAt) <= Date.now()) {
        otp.consumedAt = new Date().toISOString();
        return { error: 'otp_expired' };
      }
      if (!safeEqual(otp.hash, hash)) {
        otp.attempts = Number(otp.attempts || 0) + 1;
        if (otp.attempts >= 5) {
          otp.consumedAt = new Date().toISOString();
          return { error: 'attempts_exceeded' };
        }
        return { error: 'otp_invalid' };
      }
      const now = new Date().toISOString();
      otp.consumedAt = now;
      if (purpose === 'reset') {
        user.passwordHash = newPasswordHash;
        user.sessionVersion = Number(user.sessionVersion || 0) + 1;
        user.updatedAt = now;
        return { user: userFromRow(user), reset: true };
      }
      if (purpose !== 'verify') return { error: 'otp_invalid' };
      if (!user.passwordHash && !newPasswordHash) return { error: 'password_required' };
      if (!user.passwordHash) user.passwordHash = newPasswordHash;
      if (name) user.name = String(name).trim().slice(0, 200);
      user.role = 'owner';
      user.invitedBy = null;
      user.verified = true;
      user.updatedAt = now;
      return { user: userFromRow(user) };
    };

    if (!this.pool) return this.mutateFile(applyFile);
    return this.withTransaction(async (client) => {
      await client.query('LOCK TABLE users IN EXCLUSIVE MODE');
      const { rows: users } = await client.query(
        `SELECT id, email, name, password_hash AS "passwordHash", role, active, verified,
                session_version AS "sessionVersion", invited_by AS "invitedBy",
                created_at AS "createdAt"
         FROM users WHERE email = $1 FOR UPDATE`,
        [normalizedEmail]
      );
      const user = userFromRow(users[0]);
      if (!user || !user.active) return { error: 'otp_invalid' };
      const { rows: otps } = await client.query(
        `SELECT id, otp_hash AS hash, expires_at AS "expiresAt", attempts, consumed_at AS "consumedAt"
         FROM email_otps WHERE user_id = $1 AND purpose = $2 AND consumed_at IS NULL
         ORDER BY created_at DESC LIMIT 1 FOR UPDATE`,
        [user.id, purpose]
      );
      const otp = otps[0];
      if (!otp) return { error: 'otp_invalid' };
      if (new Date(otp.expiresAt).getTime() <= Date.now()) {
        await client.query('UPDATE email_otps SET consumed_at = NOW() WHERE id = $1', [otp.id]);
        return { error: 'otp_expired' };
      }
      if (!safeEqual(otp.hash, hash)) {
        const attempts = Number(otp.attempts || 0) + 1;
        await client.query(
          `UPDATE email_otps SET attempts = $2,
             consumed_at = CASE WHEN $2 >= 5 THEN NOW() ELSE NULL END WHERE id = $1`,
          [otp.id, attempts]
        );
        return { error: attempts >= 5 ? 'attempts_exceeded' : 'otp_invalid' };
      }
      await client.query('UPDATE email_otps SET consumed_at = NOW() WHERE id = $1', [otp.id]);
      if (purpose === 'reset') {
        if (!newPasswordHash) return { error: 'password_required' };
        const { rows } = await client.query(
          `UPDATE users SET password_hash = $2, session_version = session_version + 1, updated_at = NOW()
           WHERE id = $1
           RETURNING id, email, name, password_hash AS "passwordHash", role, active, verified,
                     session_version AS "sessionVersion", invited_by AS "invitedBy",
                     created_at AS "createdAt"`,
          [user.id, newPasswordHash]
        );
        return { user: userFromRow(rows[0]), reset: true };
      }
      if (purpose !== 'verify') return { error: 'otp_invalid' };
      if (!user.passwordHash && !newPasswordHash) return { error: 'password_required' };
      const passwordHash = user.passwordHash || newPasswordHash;
      const { rows } = await client.query(
        `UPDATE users SET password_hash = $2, name = COALESCE($3, name), role = 'owner',
             invited_by = NULL,
             verified = TRUE, updated_at = NOW()
         WHERE id = $1
         RETURNING id, email, name, password_hash AS "passwordHash", role, active, verified,
                   session_version AS "sessionVersion", invited_by AS "invitedBy",
                   created_at AS "createdAt"`,
        [user.id, passwordHash, name ? String(name).trim().slice(0, 200) : null]
      );
      return { user: userFromRow(rows[0]) };
    });
  }

  async createInvite({ email, inviterId, otp }) {
    const normalizedEmail = this.normalizeEmail(email);
    const name = normalizedEmail.slice(0, normalizedEmail.indexOf('@'));
    const createdAt = new Date().toISOString();
    if (this.pool) {
      return this.withTransaction(async (client) => {
        await client.query('LOCK TABLE users IN EXCLUSIVE MODE');
        const { rows: owners } = await client.query(
          `SELECT id FROM users WHERE id = $1 AND role = 'owner' AND verified = TRUE AND active = TRUE`,
          [String(inviterId)]
        );
        if (!owners.length) return { error: 'owner_required' };
        const { rows: existing } = await client.query(
          `SELECT id, email, name, password_hash AS "passwordHash", role, active, verified,
                  session_version AS "sessionVersion", invited_by AS "invitedBy",
                  created_at AS "createdAt"
           FROM users WHERE email = $1 FOR UPDATE`,
          [normalizedEmail]
        );
        let user;
        if (existing.length) {
          user = userFromRow(existing[0]);
          if (user.verified || !user.active || user.invitedBy) return { error: 'email_in_use' };
          const { rows } = await client.query(
            `UPDATE users SET name = $2, password_hash = NULL, role = 'owner',
                 invited_by = $3, updated_at = NOW()
             WHERE id = $1
             RETURNING id, email, name, password_hash AS "passwordHash", role, active, verified,
                       session_version AS "sessionVersion", invited_by AS "invitedBy",
                       created_at AS "createdAt"`,
            [user.id, name, String(inviterId)]
          );
          user = userFromRow(rows[0]);
          await client.query(
            `UPDATE email_otps SET consumed_at = NOW()
             WHERE user_id = $1 AND purpose = 'verify' AND consumed_at IS NULL`,
            [user.id]
          );
        } else {
          const id = crypto.randomUUID();
          const { rows } = await client.query(
            `INSERT INTO users (id, email, name, password_hash, role, active, verified, invited_by)
             VALUES ($1,$2,$3,NULL,'owner',TRUE,FALSE,$4)
             RETURNING id, email, name, password_hash AS "passwordHash", role, active, verified,
                       session_version AS "sessionVersion", invited_by AS "invitedBy",
                       created_at AS "createdAt"`,
            [id, normalizedEmail, name, String(inviterId)]
          );
          user = userFromRow(rows[0]);
        }
        await client.query(
          `INSERT INTO email_otps (id, user_id, purpose, otp_hash, expires_at, is_resend, created_at)
           VALUES ($1,$2,'verify',$3,$4,FALSE,$5)`,
          [crypto.randomUUID(), user.id, otp.hash, otp.expiresAt, createdAt]
        );
        return { user };
      });
    }

    return this.mutateFile((data) => {
      const owner = data.users.find((entry) => String(entry.id) === String(inviterId)
        && entry.role === 'owner' && entry.verified && entry.active !== false);
      if (!owner) return { error: 'owner_required' };
      let user = data.users.find((entry) => entry.email === normalizedEmail);
      if (user) {
        if (user.verified || user.active === false || user.invitedBy) return { error: 'email_in_use' };
        Object.assign(user, {
          name,
          passwordHash: null,
          role: 'owner',
          invitedBy: String(inviterId),
          updatedAt: createdAt,
        });
        for (const entry of data.otps) {
          if (entry.userId === user.id && entry.purpose === 'verify' && !entry.consumedAt) entry.consumedAt = createdAt;
        }
      } else {
        user = {
          id: crypto.randomUUID(), email: normalizedEmail, name, passwordHash: null,
          role: 'owner', active: true, verified: false, sessionVersion: 0,
          invitedBy: String(inviterId), createdAt,
        };
        data.users.push(user);
      }
      data.otps.push({
        id: crypto.randomUUID(), userId: user.id, purpose: 'verify', hash: otp.hash,
        expiresAt: otp.expiresAt, attempts: 0, isResend: false, createdAt, consumedAt: null,
      });
      return { user: userFromRow(user) };
    });
  }

  async list() {
    await this.ready;
    const safeUser = (account) => ({
      id: account.id,
      email: account.email,
      name: account.name,
      role: account.role,
      active: account.active === true,
      verified: account.verified === true,
      sessionVersion: account.sessionVersion,
      invitedBy: account.invitedBy || null,
      createdAt: account.createdAt || null,
    });
    if (this.pool) {
      const { rows } = await this.pool.query(
        `SELECT id, email, name, role, active, verified,
                created_at AS "createdAt", invited_by AS "invitedBy"
         FROM users ORDER BY created_at DESC`
      );
      return rows.map(userFromRow).map(safeUser);
    }
    return this.readFile().users.map(userFromRow).map(safeUser)
      .sort((a, b) => Date.parse(b.createdAt) - Date.parse(a.createdAt));
  }

  async getAllowedById(id) {
    return this.getById(id);
  }

  async setActive(id, active) {
    await this.ready;
    if (this.pool) {
      const { rows } = await this.pool.query(
        `UPDATE users SET active = $2,
           session_version = CASE WHEN $2 = FALSE THEN session_version + 1 ELSE session_version END,
           updated_at = NOW()
         WHERE id = $1 AND role <> 'owner'
         RETURNING id, email, name, role, active, verified,
                   session_version AS "sessionVersion", invited_by AS "invitedBy",
                   created_at AS "createdAt"`,
        [String(id), active]
      );
      return userFromRow(rows[0]);
    }
    return this.mutateFile((data) => {
      const user = data.users.find((entry) => String(entry.id) === String(id));
      if (!user || user.role === 'owner') return null;
      user.active = active;
      if (!active) user.sessionVersion = Number(user.sessionVersion || 0) + 1;
      user.updatedAt = new Date().toISOString();
      return userFromRow(user);
    });
  }

  async deleteById(id) {
    await this.ready;
    const before = await this.getById(id);
    if (!before || before.role === 'owner') return null;
    if (this.pool) {
      const { rows } = await this.pool.query(
        `UPDATE users SET active = FALSE, session_version = session_version + 1, updated_at = NOW()
         WHERE id = $1 AND role <> 'owner'
         RETURNING id`,
        [String(id)]
      );
      return rows.length ? { before } : null;
    }
    const deleted = await this.mutateFile((data) => {
      const user = data.users.find((entry) => String(entry.id) === String(id));
      if (!user || user.role === 'owner') return false;
      user.active = false;
      user.sessionVersion = Number(user.sessionVersion || 0) + 1;
      user.updatedAt = new Date().toISOString();
      return true;
    });
    return deleted ? { before } : null;
  }

  async updatePassword(id, passwordHash) {
    await this.ready;
    if (this.pool) {
      const { rows } = await this.pool.query(
        `UPDATE users SET password_hash = $2, session_version = session_version + 1,
             updated_at = NOW()
         WHERE id = $1 AND verified = TRUE AND active = TRUE
         RETURNING id, email, name, password_hash AS "passwordHash", role, active, verified,
                   session_version AS "sessionVersion", invited_by AS "invitedBy",
                   created_at AS "createdAt"`,
        [String(id), passwordHash]
      );
      return userFromRow(rows[0]);
    }
    return this.mutateFile((data) => {
      const user = data.users.find((entry) => String(entry.id) === String(id)
        && entry.verified && entry.active !== false);
      if (!user) return null;
      user.passwordHash = passwordHash;
      user.sessionVersion = Number(user.sessionVersion || 0) + 1;
      user.updatedAt = new Date().toISOString();
      return userFromRow(user);
    });
  }

  async cleanupUnverified(now = Date.now()) {
    await this.ready;
    if (this.pool) {
      const { rowCount } = await this.pool.query(
        `DELETE FROM users WHERE verified = FALSE AND created_at < $1`,
        [new Date(now - 24 * 60 * 60_000).toISOString()]
      );
      return rowCount;
    }
    return this.mutateFile((data) => {
      const cutoff = now - 24 * 60 * 60_000;
      const expiredIds = new Set(data.users
        .filter((user) => !user.verified && Date.parse(user.createdAt) < cutoff)
        .map((user) => user.id));
      data.users = data.users.filter((user) => !expiredIds.has(user.id));
      data.otps = data.otps.filter((otp) => !expiredIds.has(otp.userId));
      return expiredIds.size;
    });
  }

  close() {}
}

module.exports = { DashboardAccountStore };
