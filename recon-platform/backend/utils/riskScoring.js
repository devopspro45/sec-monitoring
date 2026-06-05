/**
 * Risk Scoring Engine
 * Produces a 0-100 risk score and letter grade from aggregated scan findings
 */

const SEVERITY_WEIGHTS = {
  critical: 25,
  high: 15,
  medium: 7,
  low: 2,
  info: 0,
};

const MAX_SCORE = 100;

function calculateRiskScore(scan) {
  const findings = scan.findings || [];
  
  if (findings.length === 0) {
    return { score: 5, grade: 'A', label: 'Very Low', breakdown: {} };
  }

  // Count by severity
  const breakdown = {
    critical: findings.filter(f => f.severity === 'critical').length,
    high: findings.filter(f => f.severity === 'high').length,
    medium: findings.filter(f => f.severity === 'medium').length,
    low: findings.filter(f => f.severity === 'low').length,
    info: findings.filter(f => f.severity === 'info').length,
  };

  // Weighted score calculation with diminishing returns
  let rawScore = 0;
  rawScore += Math.min(breakdown.critical * SEVERITY_WEIGHTS.critical, 60);
  rawScore += Math.min(breakdown.high * SEVERITY_WEIGHTS.high, 40);
  rawScore += Math.min(breakdown.medium * SEVERITY_WEIGHTS.medium, 25);
  rawScore += Math.min(breakdown.low * SEVERITY_WEIGHTS.low, 10);

  // Bonus for specific critical combos
  if (breakdown.critical > 0 && breakdown.high > 2) rawScore += 10;
  if (scan.modules?.portScan?.data?.exposedDangerousPorts?.length > 3) rawScore += 10;
  if (!scan.modules?.dnsAssessment?.data?.spf?.present) rawScore += 5;
  if (!scan.modules?.dnsAssessment?.data?.dmarc?.present) rawScore += 5;

  const score = Math.min(Math.round(rawScore), MAX_SCORE);

  return {
    score,
    grade: scoreToGrade(score),
    label: scoreToLabel(score),
    breakdown,
    riskLevel: scoreToLevel(score),
    color: scoreToColor(score),
  };
}

function scoreToGrade(score) {
  if (score <= 10) return 'A+';
  if (score <= 20) return 'A';
  if (score <= 30) return 'B';
  if (score <= 45) return 'C';
  if (score <= 60) return 'D';
  if (score <= 75) return 'E';
  return 'F';
}

function scoreToLabel(score) {
  if (score <= 10) return 'Excellent';
  if (score <= 20) return 'Good';
  if (score <= 35) return 'Moderate';
  if (score <= 55) return 'High Risk';
  if (score <= 75) return 'Critical';
  return 'Severe';
}

function scoreToLevel(score) {
  if (score <= 20) return 'low';
  if (score <= 45) return 'medium';
  if (score <= 70) return 'high';
  return 'critical';
}

function scoreToColor(score) {
  if (score <= 20) return '#22c55e';  // green
  if (score <= 45) return '#f59e0b';  // amber
  if (score <= 70) return '#ef4444';  // red
  return '#7f1d1d';                   // dark red
}

module.exports = { calculateRiskScore };
