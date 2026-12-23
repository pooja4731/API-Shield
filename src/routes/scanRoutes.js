'use strict';

const express = require('express');
const { SCAN_CASES, runScan } = require('../services/scanEngine');
const { validateTargetUrl } = require('../security/scanTarget');

function installScanRoutes(app, { config, dashboardAuth, scanStore, resolveAll }) {
  const router = express.Router();
  router.use(express.json({ limit: '16kb' }));
  router.use(async (req, res, next) => {
    try {
      const user = await dashboardAuth.getSession(req);
      if (!user) {
        return res.status(401).json({
          error: 'unauthorized',
          message: 'A verified workspace session is required.',
        });
      }
      req.workspaceUser = user;
      res.set('Cache-Control', 'no-store');
      return next();
    } catch (error) {
      console.error('[scan] session validation failed:', error.code || error.name || 'unknown');
      return res.status(503).json({
        error: 'authentication_unavailable',
        message: 'The workspace session could not be validated.',
      });
    }
  });

  router.get('/summary', async (req, res) => {
    try {
      const summary = await scanStore.summary(req.workspaceUser.id);
      return res.json({
        success: true,
        data: {
          totalScans: Number(summary.total_scans) || 0,
          secureApis: Number(summary.secure_apis) || 0,
          threatsDetected: Number(summary.threats_detected) || 0,
          securityScore: Math.round(Number(summary.security_score) || 0),
        },
      });
    } catch (error) {
      console.error('[scan] summary unavailable:', error.code || error.name || 'unknown');
      return res.status(503).json({ error: 'scan_data_unavailable', message: 'Scan statistics are unavailable.' });
    }
  });

  router.get('/', async (req, res) => {
    const page = req.query.page === undefined ? 1 : Number(req.query.page);
    const limit = req.query.limit === undefined ? 20 : Number(req.query.limit);
    if (!Number.isInteger(page) || page < 1 || !Number.isInteger(limit) || limit < 1 || limit > 50) {
      return res.status(400).json({
        error: 'invalid_pagination',
        message: 'Page must be positive and limit must be between 1 and 50.',
      });
    }
    try {
      const result = await scanStore.list(req.workspaceUser.id, {
        limit,
        offset: (page - 1) * limit,
      });
      return res.json({
        success: true,
        data: result.data,
        meta: { page, limit, total: result.meta.total },
      });
    } catch (error) {
      console.error('[scan] history unavailable:', error.code || error.name || 'unknown');
      return res.status(503).json({ error: 'scan_data_unavailable', message: 'Scan history is unavailable.' });
    }
  });

  router.post('/', async (req, res) => {
    if (req.body?.permissionConfirmed !== true) {
      return res.status(400).json({
        error: 'permission_required',
        message: 'Confirm that you own this API or have permission to test it.',
      });
    }
    let target;
    try {
      target = await validateTargetUrl(req.body?.targetUrl, {
        allowPrivate: config.allowPrivateScanTargets,
        resolveAll,
      });
    } catch (error) {
      const status = error.code === 'dns_timeout' ? 503 : 400;
      return res.status(status).json({
        error: error.code || 'invalid_url',
        message: error.message || 'The target URL is invalid or unsafe.',
      });
    }

    try {
      const created = await scanStore.create({
        userId: req.workspaceUser.id,
        targetUrl: target.storedUrl,
        testCases: SCAN_CASES,
      });
      if (created.error === 'scan_already_running') {
        return res.status(409).json({
          error: created.error,
          message: 'Wait for your current scan to finish before starting another.',
        });
      }
      if (created.error === 'scan_rate_limited') {
        res.set('Retry-After', '900');
        return res.status(429).json({
          error: created.error,
          message: 'You can start up to five scans per 15 minutes. Try again later.',
        });
      }
      if (created.error) {
        return res.status(401).json({ error: 'account_unavailable', message: 'Your workspace is not available.' });
      }

      const scan = created.scan;
      if (!await scanStore.start(scan.id, req.workspaceUser.id)) {
        await scanStore.finish(scan.id, req.workspaceUser.id, {
          status: 'failed',
          error: 'The assessment could not be started. Refresh your scan history and try again.',
        });
        return res.status(409).json({
          error: 'scan_already_running',
          message: 'The scan could not be started. Refresh your scan history and try again.',
        });
      }
      res.status(202).json({
        success: true,
        data: { ...scan, status: 'running' },
      });

      void runScan(target, {
        allowPrivate: config.allowPrivateScanTargets,
        resolveAll,
        onResult: (result) => scanStore.saveResult(scan.id, req.workspaceUser.id, result),
      }).then((result) => scanStore.finish(scan.id, req.workspaceUser.id, {
        status: 'completed',
        score: result.securityScore,
        findings: result.findings,
      })).catch(async (error) => {
        console.error('[scan] execution failed:', error.code || error.name || 'unknown');
        try {
          await scanStore.finish(scan.id, req.workspaceUser.id, {
            status: 'failed',
            error: 'The assessment could not be completed. Review the target and try again.',
          });
        } catch (storeError) {
          console.error('[scan] failed to persist execution error:', storeError.code || storeError.name || 'unknown');
        }
      });
      return undefined;
    } catch (error) {
      console.error('[scan] could not start scan:', error.code || error.name || 'unknown');
      return res.status(503).json({ error: 'scan_unavailable', message: 'The scan could not be started.' });
    }
  });

  router.get('/:scanId', async (req, res) => {
    try {
      const scan = await scanStore.getById(req.workspaceUser.id, req.params.scanId);
      if (!scan) return res.status(404).json({ error: 'scan_not_found', message: 'Scan not found.' });
      return res.json({ success: true, data: scan });
    } catch (error) {
      console.error('[scan] detail unavailable:', error.code || error.name || 'unknown');
      return res.status(503).json({ error: 'scan_data_unavailable', message: 'Scan details are unavailable.' });
    }
  });

  app.use('/shield/api/scans', router);
}

module.exports = { installScanRoutes };
