'use strict';

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const ACTIVE_SCAN_STATUSES = new Set(['queued', 'running']);
const SCAN_WINDOW_MS = 15 * 60 * 1000;
const SCAN_WINDOW_LIMIT = 5;

function asJson(value, fallback) {
  if (Array.isArray(value)) return value;
  if (typeof value === 'string') {
    try {
      const parsed = JSON.parse(value);
      return Array.isArray(parsed) ? parsed : fallback;
    } catch {
      return fallback;
    }
  }
  return fallback;
}

function scanFromRow(row) {
  if (!row) return null;
  return {
    id: String(row.id),
    userId: String(row.userId ?? row.user_id),
    targetUrl: row.targetUrl ?? row.target_url,
    status: row.status,
    score: row.score === null || row.score === undefined ? null : Number(row.score),
    findings: asJson(row.findings, []),
    error: row.error ?? row.error_message ?? null,
    createdAt: row.createdAt ?? row.created_at,
    startedAt: row.startedAt ?? row.started_at ?? null,
    completedAt: row.completedAt ?? row.completed_at ?? null,
    testResults: Array.isArray(row.testResults) ? row.testResults : [],
  };
}

function resultFromRow(row) {
  if (!row) return null;
  let evidence = row.evidence;
  if (typeof evidence === 'string') {
    try { evidence = JSON.parse(evidence); } catch { evidence = {}; }
  }
  return {
    id: String(row.id),
    scanId: String(row.scanId ?? row.scan_id),
    caseId: row.caseId ?? row.case_id,
    name: row.name,
    status: row.status,
    severity: row.severity ?? null,
    summary: row.summary,
    evidence: evidence && typeof evidence === 'object' ? evidence : {},
    durationMs: row.durationMs === null || row.durationMs === undefined
      ? null : Number(row.durationMs),
    createdAt: row.createdAt ?? row.created_at,
    updatedAt: row.updatedAt ?? row.updated_at,
  };
}

function scanResult(scan, results) {
  return { ...scanFromRow(scan), testResults: results.map(resultFromRow) };
}

class ScanStore {
  constructor({ file, pool, db, ready = Promise.resolve() } = {}) {
    this.file = file;
    this.pool = pool || null;
    this.db = db || null;
    this.ready = Promise.resolve(ready);
    this.serial = Promise.resolve();
    if (this.db) this.importLegacyFile();
  }

  importLegacyFile() {
    if (!this.file || !fs.existsSync(this.file)) return;
    const data = this.readFile();
    const insertScan = this.db.db.prepare(`
      INSERT OR IGNORE INTO security_scans
        (id, user_id, target_url, status, score, findings, error_message, created_at, started_at, completed_at)
      VALUES
        (@id, @userId, @targetUrl, @status, @score, @findings, @error, @createdAt, @startedAt, @completedAt)
    `);
    const insertResult = this.db.db.prepare(`
      INSERT OR IGNORE INTO security_scan_results
        (id, scan_id, case_id, name, status, severity, summary, evidence, duration_ms, created_at, updated_at)
      VALUES
        (@id, @scanId, @caseId, @name, @status, @severity, @summary, @evidence, @durationMs, @createdAt, @updatedAt)
    `);
    const migrate = this.db.db.transaction(() => {
      for (const scan of data.scans) {
        insertScan.run({
          id: String(scan.id),
          userId: String(scan.userId),
          targetUrl: scan.targetUrl,
          status: scan.status,
          score: scan.score ?? null,
          findings: JSON.stringify(scan.findings || []),
          error: scan.error || null,
          createdAt: scan.createdAt,
          startedAt: scan.startedAt || null,
          completedAt: scan.completedAt || null,
        });
      }
      for (const result of data.results) {
        insertResult.run({
          id: String(result.id),
          scanId: String(result.scanId),
          caseId: result.caseId,
          name: result.name,
          status: result.status,
          severity: result.severity || null,
          summary: result.summary,
          evidence: JSON.stringify(result.evidence || {}),
          durationMs: result.durationMs ?? null,
          createdAt: result.createdAt,
          updatedAt: result.updatedAt,
        });
      }
    });
    migrate();
  }

  readFile() {
    try {
      const data = JSON.parse(fs.readFileSync(this.file, 'utf8'));
      return {
        version: 1,
        scans: Array.isArray(data.scans) ? data.scans : [],
        results: Array.isArray(data.results) ? data.results : [],
      };
    } catch (error) {
      if (error.code === 'ENOENT') return { version: 1, scans: [], results: [] };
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

  async transaction(operation) {
    await this.ready;
    const client = await this.pool.connect();
    try {
      await client.query('BEGIN');
      const result = await operation(client);
      await client.query('COMMIT');
      return result;
    } catch (error) {
      await client.query('ROLLBACK');
      throw error;
    } finally {
      client.release();
    }
  }

  async create({ userId, targetUrl, testCases, now = new Date() }) {
    const id = crypto.randomUUID();
    const createdAt = new Date(now).toISOString();
    if (this.pool) {
      return this.transaction(async (client) => {
        const { rows: users } = await client.query(
          `SELECT id FROM users WHERE id = $1 AND active = TRUE AND verified = TRUE FOR UPDATE`,
          [String(userId)]
        );
        if (!users.length) return { error: 'account_unavailable' };
        const { rows: active } = await client.query(
          `SELECT 1 FROM security_scans WHERE user_id = $1 AND status IN ('queued','running') LIMIT 1`,
          [String(userId)]
        );
        if (active.length) return { error: 'scan_already_running' };
        const { rows: recent } = await client.query(
          `SELECT COUNT(*)::int AS count FROM security_scans
           WHERE user_id = $1 AND created_at >= $2::timestamptz - INTERVAL '15 minutes'`,
          [String(userId), createdAt]
        );
        if (recent[0].count >= SCAN_WINDOW_LIMIT) return { error: 'scan_rate_limited' };

        const { rows } = await client.query(
          `INSERT INTO security_scans (id, user_id, target_url, status, findings, created_at)
           VALUES ($1,$2,$3,'queued','[]'::jsonb,$4)
           RETURNING id, user_id AS "userId", target_url AS "targetUrl", status, score,
                     findings, error_message AS error, created_at AS "createdAt",
                     started_at AS "startedAt", completed_at AS "completedAt"`,
          [id, String(userId), targetUrl, createdAt]
        );
        for (const testCase of testCases) {
          await client.query(
            `INSERT INTO security_scan_results
               (id, scan_id, case_id, name, status, summary, evidence, created_at, updated_at)
             VALUES ($1,$2,$3,$4,'Not Tested','The assessment check has not run yet.','{}'::jsonb,$5,$5)`,
            [crypto.randomUUID(), id, testCase.id, testCase.name, createdAt]
          );
        }
        return { scan: scanFromRow(rows[0]) };
      });
    }

    if (this.db) {
      const createScan = this.db.db.transaction(() => {
        const active = this.db.db.prepare(
          "SELECT 1 FROM security_scans WHERE user_id = ? AND status IN ('queued','running') LIMIT 1"
        ).get(String(userId));
        if (active) return { error: 'scan_already_running' };
        const recent = this.db.db.prepare(`
          SELECT COUNT(*) AS count FROM security_scans
          WHERE user_id = ? AND created_at >= ?
        `).get(String(userId), new Date(Date.parse(createdAt) - SCAN_WINDOW_MS).toISOString());
        if (recent.count >= SCAN_WINDOW_LIMIT) return { error: 'scan_rate_limited' };
        const scan = {
          id,
          userId: String(userId),
          targetUrl,
          status: 'queued',
          score: null,
          findings: [],
          error: null,
          createdAt,
          startedAt: null,
          completedAt: null,
        };
        this.db.db.prepare(`
          INSERT INTO security_scans (id, user_id, target_url, status, score, findings, created_at)
          VALUES (?, ?, ?, 'queued', NULL, '[]', ?)
        `).run(id, String(userId), targetUrl, createdAt);
        const addResult = this.db.db.prepare(`
          INSERT INTO security_scan_results
            (id, scan_id, case_id, name, status, summary, evidence, created_at, updated_at)
          VALUES (?, ?, ?, ?, 'Not Tested', 'The assessment check has not run yet.', '{}', ?, ?)
        `);
        for (const testCase of testCases) {
          addResult.run(crypto.randomUUID(), id, testCase.id, testCase.name, createdAt, createdAt);
        }
        return { scan: scanFromRow(scan) };
      });
      return createScan();
    }

    return this.mutateFile((data) => {
      if (data.scans.some((scan) => scan.userId === String(userId) && ACTIVE_SCAN_STATUSES.has(scan.status))) {
        return { error: 'scan_already_running' };
      }
      const recent = data.scans.filter((scan) => scan.userId === String(userId)
        && Date.parse(scan.createdAt) >= Date.parse(createdAt) - SCAN_WINDOW_MS);
      if (recent.length >= SCAN_WINDOW_LIMIT) return { error: 'scan_rate_limited' };
      const scan = {
        id,
        userId: String(userId),
        targetUrl,
        status: 'queued',
        score: null,
        findings: [],
        error: null,
        createdAt,
        startedAt: null,
        completedAt: null,
        testResults: [],
      };
      data.scans.push(scan);
      for (const testCase of testCases) {
        data.results.push({
          id: crypto.randomUUID(),
          scanId: id,
          caseId: testCase.id,
          name: testCase.name,
          status: 'Not Tested',
          severity: null,
          summary: 'The assessment check has not run yet.',
          evidence: {},
          durationMs: null,
          createdAt,
          updatedAt: createdAt,
        });
      }
      return { scan: scanFromRow(scan) };
    });
  }

  async start(scanId, userId) {
    const startedAt = new Date().toISOString();
    if (this.pool) {
      const { rows } = await this.pool.query(
        `UPDATE security_scans SET status = 'running', started_at = $3
         WHERE id = $1 AND user_id = $2 AND status = 'queued'
         RETURNING id`,
        [String(scanId), String(userId), startedAt]
      );
      return rows.length > 0;
    }
    if (this.db) {
      const result = this.db.db.prepare(`
        UPDATE security_scans SET status = 'running', started_at = ?
        WHERE id = ? AND user_id = ? AND status = 'queued'
      `).run(startedAt, String(scanId), String(userId));
      return result.changes > 0;
    }
    return this.mutateFile((data) => {
      const scan = data.scans.find((entry) => entry.id === String(scanId)
        && entry.userId === String(userId) && entry.status === 'queued');
      if (!scan) return false;
      scan.status = 'running';
      scan.startedAt = startedAt;
      return true;
    });
  }

  async saveResult(scanId, userId, result) {
    const updatedAt = new Date().toISOString();
    if (this.pool) {
      const { rows } = await this.pool.query(
        `UPDATE security_scan_results AS r
         SET status = $3, severity = $4, summary = $5, evidence = $6::jsonb,
             duration_ms = $7, updated_at = $8
         FROM security_scans AS s
         WHERE r.scan_id = s.id AND s.user_id = $1 AND r.scan_id = $2 AND r.case_id = $9
         RETURNING r.id`,
        [
          String(userId), String(scanId), result.status, result.severity || null,
          result.summary, JSON.stringify(result.evidence || {}), result.durationMs ?? null,
          updatedAt, result.caseId,
        ]
      );
      return rows.length > 0;
    }
    if (this.db) {
      const updated = this.db.db.prepare(`
        UPDATE security_scan_results
        SET status = ?, severity = ?, summary = ?, evidence = ?, duration_ms = ?, updated_at = ?
        WHERE scan_id = ? AND case_id = ?
          AND EXISTS (SELECT 1 FROM security_scans WHERE id = ? AND user_id = ?)
      `).run(
        result.status, result.severity || null, result.summary, JSON.stringify(result.evidence || {}),
        result.durationMs ?? null, updatedAt, String(scanId), result.caseId, String(scanId), String(userId)
      );
      return updated.changes > 0;
    }
    return this.mutateFile((data) => {
      const scan = data.scans.find((entry) => entry.id === String(scanId)
        && entry.userId === String(userId));
      const resultRow = data.results.find((entry) => entry.scanId === String(scanId)
        && entry.caseId === result.caseId);
      if (!scan || !resultRow) return false;
      Object.assign(resultRow, {
        status: result.status,
        severity: result.severity || null,
        summary: result.summary,
        evidence: result.evidence || {},
        durationMs: result.durationMs ?? null,
        updatedAt,
      });
      return true;
    });
  }

  async finish(scanId, userId, { status, score = null, findings = [], error = null }) {
    const completedAt = new Date().toISOString();
    if (this.pool) {
      const { rows } = await this.pool.query(
        `UPDATE security_scans
         SET status = $3, score = $4, findings = $5::jsonb, error_message = $6,
             completed_at = $7
         WHERE id = $1 AND user_id = $2 AND status IN ('queued', 'running')
         RETURNING id`,
        [String(scanId), String(userId), status, score, JSON.stringify(findings), error, completedAt]
      );
      return rows.length > 0;
    }
    if (this.db) {
      const updated = this.db.db.prepare(`
        UPDATE security_scans
        SET status = ?, score = ?, findings = ?, error_message = ?, completed_at = ?
        WHERE id = ? AND user_id = ? AND status IN ('queued', 'running')
      `).run(
        status, score, JSON.stringify(findings), error, completedAt, String(scanId), String(userId)
      );
      return updated.changes > 0;
    }
    return this.mutateFile((data) => {
      const scan = data.scans.find((entry) => entry.id === String(scanId)
        && entry.userId === String(userId) && ACTIVE_SCAN_STATUSES.has(entry.status));
      if (!scan) return false;
      Object.assign(scan, { status, score, findings, error, completedAt });
      return true;
    });
  }

  async getById(userId, scanId) {
    await this.ready;
    if (this.pool) {
      const { rows } = await this.pool.query(
        `SELECT id, user_id AS "userId", target_url AS "targetUrl", status, score,
                findings, error_message AS error, created_at AS "createdAt",
                started_at AS "startedAt", completed_at AS "completedAt"
         FROM security_scans WHERE id = $1 AND user_id = $2`,
        [String(scanId), String(userId)]
      );
      if (!rows.length) return null;
      const { rows: results } = await this.pool.query(
        `SELECT id, scan_id AS "scanId", case_id AS "caseId", name, status, severity,
                summary, evidence, duration_ms AS "durationMs", created_at AS "createdAt",
                updated_at AS "updatedAt"
         FROM security_scan_results WHERE scan_id = $1 ORDER BY case_id`,
        [String(scanId)]
      );
      return scanResult(rows[0], results);
    }
    if (this.db) {
      const scan = this.db.db.prepare(`
        SELECT id, user_id AS userId, target_url AS targetUrl, status, score,
          findings, error_message AS error, created_at AS createdAt,
          started_at AS startedAt, completed_at AS completedAt
        FROM security_scans WHERE id = ? AND user_id = ?
      `).get(String(scanId), String(userId));
      if (!scan) return null;
      const results = this.db.db.prepare(`
        SELECT id, scan_id AS scanId, case_id AS caseId, name, status, severity,
          summary, evidence, duration_ms AS durationMs, created_at AS createdAt,
          updated_at AS updatedAt
        FROM security_scan_results WHERE scan_id = ? ORDER BY case_id
      `).all(String(scanId));
      return scanResult(scan, results);
    }
    const data = this.readFile();
    const scan = data.scans.find((entry) => entry.id === String(scanId)
      && entry.userId === String(userId));
    if (!scan) return null;
    return scanResult(scan, data.results.filter((entry) => entry.scanId === scan.id));
  }

  async list(userId, { limit = 20, offset = 0 } = {}) {
    await this.ready;
    if (this.pool) {
      const [{ rows: count }, { rows }] = await Promise.all([
        this.pool.query('SELECT COUNT(*)::int AS total FROM security_scans WHERE user_id = $1', [String(userId)]),
        this.pool.query(
          `SELECT id, user_id AS "userId", target_url AS "targetUrl", status, score,
                  findings, error_message AS error, created_at AS "createdAt",
                  started_at AS "startedAt", completed_at AS "completedAt"
           FROM security_scans WHERE user_id = $1
           ORDER BY created_at DESC, id DESC LIMIT $2 OFFSET $3`,
          [String(userId), limit, offset]
        ),
      ]);
      return {
        data: rows.map((row) => ({
          ...scanFromRow(row),
          threatCount: scanFromRow(row).findings.length,
        })),
        meta: { total: count[0].total, limit, offset },
      };
    }
    if (this.db) {
      const total = this.db.db.prepare(
        'SELECT COUNT(*) AS total FROM security_scans WHERE user_id = ?'
      ).get(String(userId)).total;
      const rows = this.db.db.prepare(`
        SELECT id, user_id AS userId, target_url AS targetUrl, status, score,
          findings, error_message AS error, created_at AS createdAt,
          started_at AS startedAt, completed_at AS completedAt
        FROM security_scans WHERE user_id = ?
        ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?
      `).all(String(userId), limit, offset);
      return {
        data: rows.map((row) => ({
          ...scanFromRow(row),
          threatCount: scanFromRow(row).findings.length,
        })),
        meta: { total: Number(total), limit, offset },
      };
    }
    const scans = this.readFile().scans
      .filter((scan) => scan.userId === String(userId))
      .sort((left, right) => Date.parse(right.createdAt) - Date.parse(left.createdAt));
    return {
      data: scans.slice(offset, offset + limit).map((scan) => ({
        ...scanFromRow(scan),
        threatCount: scan.findings.length,
      })),
      meta: { total: scans.length, limit, offset },
    };
  }

  async summary(userId) {
    await this.ready;
    if (this.pool) {
      const { rows } = await this.pool.query(
        `WITH latest_targets AS (
           SELECT DISTINCT ON (target_url) target_url, findings, status
           FROM security_scans WHERE user_id = $1 AND status = 'completed'
           ORDER BY target_url, completed_at DESC
         ),
         scan_totals AS (
           SELECT COUNT(*)::int AS total_scans,
                  COALESCE(AVG(score) FILTER (WHERE status = 'completed'), 0)::float AS security_score
           FROM security_scans WHERE user_id = $1
         ),
         finding_totals AS (
           SELECT COUNT(*)::int AS threats_detected
           FROM security_scan_results r JOIN security_scans s ON s.id = r.scan_id
           WHERE s.user_id = $1 AND r.status = 'Vulnerability Detected'
         )
         SELECT scan_totals.total_scans, finding_totals.threats_detected,
                scan_totals.security_score,
                (SELECT COUNT(*)::int FROM latest_targets
                 WHERE jsonb_array_length(findings) = 0) AS secure_apis
         FROM scan_totals CROSS JOIN finding_totals`,
        [String(userId)]
      );
      return rows[0];
    }
    if (this.db) {
      const scanTotals = this.db.db.prepare(`
        SELECT COUNT(*) AS total_scans,
          COALESCE(AVG(score) FILTER (WHERE status = 'completed'), 0) AS security_score
        FROM security_scans WHERE user_id = ?
      `).get(String(userId));
      const threatsDetected = this.db.db.prepare(`
        SELECT COUNT(*) AS count
        FROM security_scan_results r
        JOIN security_scans s ON s.id = r.scan_id
        WHERE s.user_id = ? AND r.status = 'Vulnerability Detected'
      `).get(String(userId)).count;
      const latestTargets = this.db.db.prepare(`
        SELECT findings FROM (
          SELECT findings,
            ROW_NUMBER() OVER (PARTITION BY target_url ORDER BY completed_at DESC) AS target_rank
          FROM security_scans WHERE user_id = ? AND status = 'completed'
        ) WHERE target_rank = 1
      `).all(String(userId));
      return {
        total_scans: Number(scanTotals.total_scans),
        secure_apis: latestTargets.filter((scan) => asJson(scan.findings, []).length === 0).length,
        threats_detected: Number(threatsDetected),
        security_score: Number(scanTotals.security_score),
      };
    }
    const scans = this.readFile().scans.filter((scan) => scan.userId === String(userId));
    const latestByTarget = new Map();
    for (const scan of scans.filter((entry) => entry.status === 'completed')
      .sort((left, right) => Date.parse(left.completedAt) - Date.parse(right.completedAt))) {
      latestByTarget.set(scan.targetUrl, scan);
    }
    const completed = scans.filter((scan) => scan.status === 'completed');
    return {
      total_scans: scans.length,
      secure_apis: [...latestByTarget.values()].filter((scan) => scan.findings.length === 0).length,
      threats_detected: this.readFile().results.filter((result) =>
        scans.some((scan) => scan.id === result.scanId)
        && result.status === 'Vulnerability Detected').length,
      security_score: completed.length
        ? completed.reduce((total, scan) => total + Number(scan.score || 0), 0) / completed.length
        : 0,
    };
  }
}

module.exports = {
  SCAN_WINDOW_LIMIT,
  SCAN_WINDOW_MS,
  ScanStore,
};
