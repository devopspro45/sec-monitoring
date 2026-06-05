const express = require('express');

module.exports = (scans) => {
  const router = express.Router();

  // Get JSON report for a scan
  router.get('/:scanId/json', (req, res) => {
    const scan = scans.get(req.params.scanId);
    if (!scan) return res.status(404).json({ error: 'Scan not found' });
    if (scan.status !== 'complete') return res.status(400).json({ error: 'Scan not complete yet' });
    res.json(scan);
  });

  // Get executive summary
  router.get('/:scanId/executive', (req, res) => {
    const scan = scans.get(req.params.scanId);
    if (!scan) return res.status(404).json({ error: 'Scan not found' });

    const execReport = {
      domain: scan.domain,
      scanDate: scan.completedAt,
      riskScore: scan.riskScore,
      summary: scan.summary,
      topFindings: scan.findings
        .sort((a, b) => severityOrder(b.severity) - severityOrder(a.severity))
        .slice(0, 10)
        .map(f => ({
          title: f.title,
          severity: f.severity,
          remediation: f.remediation,
        })),
      recommendations: generateExecutiveRecommendations(scan),
    };

    res.json(execReport);
  });

  return router;
};

function severityOrder(s) {
  return { critical: 4, high: 3, medium: 2, low: 1, info: 0 }[s] || 0;
}

function generateExecutiveRecommendations(scan) {
  const recs = [];
  const { riskScore, findings } = scan;

  if (findings.some(f => f.severity === 'critical')) {
    recs.push({
      priority: 'Immediate (24-48h)',
      action: 'Address all critical severity findings immediately',
      items: findings.filter(f => f.severity === 'critical').map(f => f.title),
    });
  }

  if (findings.some(f => f.severity === 'high')) {
    recs.push({
      priority: 'Short-term (1-2 weeks)',
      action: 'Remediate high severity vulnerabilities',
      items: findings.filter(f => f.severity === 'high').map(f => f.title).slice(0, 5),
    });
  }

  if (riskScore?.score > 50) {
    recs.push({
      priority: 'Strategic',
      action: 'Engage security team for comprehensive assessment',
      items: ['Penetration testing', 'Security architecture review', 'Incident response planning'],
    });
  }

  return recs;
}
