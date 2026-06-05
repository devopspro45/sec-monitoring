const express = require('express');
const { v4: uuidv4 } = require('uuid');
const { runAssetDiscovery } = require('../modules/assetDiscovery');
const { runDNSAssessment } = require('../modules/dnsAssessment');
const { runPortScan } = require('../modules/portScan');
const { runServiceFingerprint } = require('../modules/serviceFingerprint');
const { runWebTechFingerprint } = require('../modules/webTechFingerprint');
const { runVulnAssessment } = require('../modules/vulnAssessment');
const { calculateRiskScore } = require('../utils/riskScoring');

module.exports = (scans, broadcast) => {
  const router = express.Router();

  // Start a new scan
  router.post('/start', async (req, res) => {
    const { domain, modules = ['all'] } = req.body;

    if (!domain) {
      return res.status(400).json({ error: 'Domain is required' });
    }

    // Basic domain validation
    const domainRegex = /^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$/;
    if (!domainRegex.test(domain)) {
      return res.status(400).json({ error: 'Invalid domain format' });
    }

    const scanId = uuidv4();
    const scan = {
      id: scanId,
      domain,
      status: 'running',
      progress: 0,
      startedAt: new Date().toISOString(),
      completedAt: null,
      modules: {
        assetDiscovery: { status: 'pending', data: null },
        dnsAssessment: { status: 'pending', data: null },
        portScan: { status: 'pending', data: null },
        serviceFingerprint: { status: 'pending', data: null },
        webTechFingerprint: { status: 'pending', data: null },
        vulnAssessment: { status: 'pending', data: null },
      },
      findings: [],
      riskScore: null,
      summary: null,
    };

    scans.set(scanId, scan);
    res.json({ scanId, status: 'started' });

    // Run modules asynchronously
    runScanPipeline(scanId, domain, scan, scans, broadcast);
  });

  // Get scan status and results
  router.get('/:scanId', (req, res) => {
    const scan = scans.get(req.params.scanId);
    if (!scan) return res.status(404).json({ error: 'Scan not found' });
    res.json(scan);
  });

  // List all scans
  router.get('/', (req, res) => {
    const list = Array.from(scans.values()).map(s => ({
      id: s.id,
      domain: s.domain,
      status: s.status,
      progress: s.progress,
      startedAt: s.startedAt,
      completedAt: s.completedAt,
      riskScore: s.riskScore,
    }));
    res.json(list.sort((a, b) => new Date(b.startedAt) - new Date(a.startedAt)));
  });

  // Cancel a scan
  router.delete('/:scanId', (req, res) => {
    const scan = scans.get(req.params.scanId);
    if (!scan) return res.status(404).json({ error: 'Scan not found' });
    scan.status = 'cancelled';
    scans.set(req.params.scanId, scan);
    res.json({ status: 'cancelled' });
  });

  return router;
};

/**
 * Wraps a promise with a timeout. If the promise doesn't resolve within
 * the given timeMs, it rejects with a timeout error.
 */
function withTimeout(promise, timeMs, label) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      reject(new Error(`${label} timed out after ${Math.round(timeMs / 1000)}s`));
    }, timeMs);
    promise.then(
      (val) => { clearTimeout(timer); resolve(val); },
      (err) => { clearTimeout(timer); reject(err); }
    );
  });
}

const MODULE_TIMEOUT = 90000;  // 90 seconds per module
const GLOBAL_TIMEOUT = 300000; // 5 minutes for the entire scan

async function runScanPipeline(scanId, domain, scan, scans, broadcast) {
  const emit = (event, data) => {
    broadcast(scanId, { event, ...data });
  };

  const updateModule = (moduleName, status, data = null) => {
    scan.modules[moduleName] = { status, data };
    scans.set(scanId, scan);
  };

  const moduleList = [
    { key: 'assetDiscovery',    label: 'Asset Discovery',          runner: runAssetDiscovery,      weight: 16 },
    { key: 'dnsAssessment',     label: 'DNS Assessment',           runner: runDNSAssessment,        weight: 16 },
    { key: 'portScan',          label: 'Port Scanning',            runner: runPortScan,             weight: 17 },
    { key: 'serviceFingerprint',label: 'Service Fingerprinting',   runner: runServiceFingerprint,   weight: 17 },
    { key: 'webTechFingerprint',label: 'Web Tech Fingerprinting',  runner: runWebTechFingerprint,   weight: 17 },
    { key: 'vulnAssessment',    label: 'Vulnerability Assessment', runner: runVulnAssessment,       weight: 17 },
  ];

  // Global scan timeout — ensures scan ALWAYS finishes
  const globalTimer = setTimeout(() => {
    if (scan.status === 'running') {
      console.error(`[SCAN ${scanId}] Global timeout reached (${GLOBAL_TIMEOUT / 1000}s). Forcing completion.`);
      scan.riskScore = calculateRiskScore(scan);
      scan.summary = buildSummary(scan);
      scan.status = 'complete';
      scan.completedAt = new Date().toISOString();
      scans.set(scanId, scan);
      emit('scan_complete', { riskScore: scan.riskScore, summary: scan.summary, timedOut: true });
    }
  }, GLOBAL_TIMEOUT);

  let completedWeight = 0;

  try {
    for (const mod of moduleList) {
      if (scan.status === 'cancelled' || scan.status === 'complete') break;

      emit('module_start', { module: mod.key, label: mod.label });
      updateModule(mod.key, 'running');

      try {
        // Per-module timeout wrapper
        const result = await withTimeout(
          mod.runner(domain, (msg) => {
            emit('module_progress', { module: mod.key, message: msg });
          }),
          MODULE_TIMEOUT,
          mod.label
        );

        updateModule(mod.key, 'complete', result);
        completedWeight += mod.weight;
        scan.progress = completedWeight;

        // Collect findings
        if (result && result.findings) {
          scan.findings.push(...result.findings);
        }

        emit('module_complete', { module: mod.key, progress: scan.progress });
      } catch (err) {
        console.error(`[SCAN ${scanId}] Module ${mod.key} error: ${err.message}`);
        updateModule(mod.key, 'error', { error: err.message });
        completedWeight += mod.weight;
        scan.progress = completedWeight;
        emit('module_error', { module: mod.key, error: err.message });
        // Continue to next module — don't stall the pipeline
      }
    }

    // Final risk scoring and summary
    if (scan.status !== 'cancelled' && scan.status !== 'complete') {
      scan.riskScore = calculateRiskScore(scan);
      scan.summary = buildSummary(scan);
      scan.status = 'complete';
      scan.completedAt = new Date().toISOString();
      scans.set(scanId, scan);
      emit('scan_complete', { riskScore: scan.riskScore, summary: scan.summary });
    }
  } finally {
    clearTimeout(globalTimer);
  }
}

function buildSummary(scan) {
  const { modules } = scan;
  const assets = modules.assetDiscovery?.data;
  const dns = modules.dnsAssessment?.data;
  const ports = modules.portScan?.data;
  const services = modules.serviceFingerprint?.data;
  const web = modules.webTechFingerprint?.data;
  const vuln = modules.vulnAssessment?.data;

  return {
    totalAssets: assets?.subdomains?.length || 0,
    liveHosts: assets?.liveHosts?.length || 0,
    openPorts: ports?.openPorts?.length || 0,
    exposedServices: services?.services?.length || 0,
    criticalFindings: scan.findings.filter(f => f.severity === 'critical').length,
    highFindings: scan.findings.filter(f => f.severity === 'high').length,
    mediumFindings: scan.findings.filter(f => f.severity === 'medium').length,
    lowFindings: scan.findings.filter(f => f.severity === 'low').length,
    technologies: web?.technologies?.length || 0,
    dnsIssues: dns?.issues?.length || 0,
    vulnChecks: vuln?.checks?.length || 0,
    vulnPassed: vuln?.summary?.pass || 0,
    vulnFailed: vuln?.summary?.fail || 0,
  };
}
