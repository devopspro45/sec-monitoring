const tls = require('tls');
const https = require('https');

async function runVulnAssessment(domain, onProgress) {
  const results = { domain, checks: [], findings: [], summary: { pass: 0, fail: 0, warn: 0, info: 0 } };
  const baseUrls = [`https://${domain}`, `http://${domain}`];
  let html = '', headers = {}, baseUrl = '', cookies = '';

  onProgress('Fetching target for vulnerability assessment...');
  for (const url of baseUrls) {
    try {
      const r = await fetch(url, { redirect: 'follow', signal: AbortSignal.timeout(12000),
        headers: { 'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0.0.0' } });
      html = await r.text(); headers = Object.fromEntries(r.headers.entries());
      cookies = headers['set-cookie'] || ''; baseUrl = url; break;
    } catch (_) {}
  }
  if (!baseUrl) { onProgress('Target unreachable'); return results; }

  // 1. Security Headers
  onProgress('Checking HTTP security headers...');
  const secHeaders = [
    { name: 'Strict-Transport-Security', sev: 'high', desc: 'HSTS not set — browsers can be tricked into HTTP connections',
      fix: 'Add header: Strict-Transport-Security: max-age=63072000; includeSubDomains; preload' },
    { name: 'X-Frame-Options', sev: 'medium', desc: 'Clickjacking protection missing',
      fix: 'Add header: X-Frame-Options: DENY or SAMEORIGIN' },
    { name: 'X-Content-Type-Options', sev: 'medium', desc: 'MIME-sniffing protection missing',
      fix: 'Add header: X-Content-Type-Options: nosniff' },
    { name: 'Referrer-Policy', sev: 'low', desc: 'Referrer policy not configured',
      fix: 'Add header: Referrer-Policy: strict-origin-when-cross-origin' },
    { name: 'Permissions-Policy', sev: 'low', desc: 'Permissions policy not set',
      fix: 'Add Permissions-Policy header to restrict browser features' },
    { name: 'X-XSS-Protection', sev: 'info', desc: 'Legacy XSS protection header missing (modern CSP preferred)',
      fix: 'Add X-XSS-Protection: 0 (rely on CSP instead)' },
  ];
  for (const h of secHeaders) {
    const present = !!headers[h.name.toLowerCase()];
    const val = headers[h.name.toLowerCase()] || null;
    results.checks.push({ category: 'Security Headers', name: h.name, status: present ? 'pass' : 'fail', value: val });
    if (!present) {
      results.findings.push({ id: `VULN-HDR-${h.name}`, severity: h.sev, title: `Missing ${h.name} Header`,
        description: h.desc, module: 'vulnAssessment', remediation: h.fix });
    }
  }

  // 2. Cookie Flags
  onProgress('Checking cookie security flags...');
  const cookieStr = Array.isArray(cookies) ? cookies.join('|||') : cookies;
  if (cookieStr) {
    const parts = cookieStr.split(/,(?=\s*\w+=)|(\|\|\|)/g).filter(Boolean).filter(c => c !== '|||');
    for (const c of parts) {
      const nameMatch = c.match(/^\s*([^=]+)=/);
      if (!nameMatch) continue;
      const cName = nameMatch[1].trim();
      const hasSecure = /;\s*secure/i.test(c), hasHttp = /;\s*httponly/i.test(c), hasSame = /;\s*samesite/i.test(c);
      results.checks.push({ category: 'Cookie Flags', name: cName,
        status: hasSecure && hasHttp && hasSame ? 'pass' : 'fail',
        value: `Secure:${hasSecure} HttpOnly:${hasHttp} SameSite:${hasSame}` });
      if (!hasSecure) results.findings.push({ id: `VULN-COOKIE-SEC-${cName}`, severity: 'medium',
        title: `Cookie "${cName}" missing Secure flag`, description: 'Cookie can be sent over unencrypted HTTP.',
        module: 'vulnAssessment', remediation: 'Add the Secure flag to this cookie.' });
      if (!hasHttp) results.findings.push({ id: `VULN-COOKIE-HTTP-${cName}`, severity: 'medium',
        title: `Cookie "${cName}" missing HttpOnly flag`, description: 'Cookie accessible via JavaScript (XSS risk).',
        module: 'vulnAssessment', remediation: 'Add the HttpOnly flag to this cookie.' });
      if (!hasSame) results.findings.push({ id: `VULN-COOKIE-SAME-${cName}`, severity: 'low',
        title: `Cookie "${cName}" missing SameSite flag`, description: 'Cookie may be sent in cross-site requests.',
        module: 'vulnAssessment', remediation: 'Add SameSite=Lax or SameSite=Strict.' });
    }
  } else {
    results.checks.push({ category: 'Cookie Flags', name: 'No cookies', status: 'info', value: 'No Set-Cookie headers found' });
  }

  // 3. CSP Evaluation
  onProgress('Evaluating Content Security Policy...');
  const csp = headers['content-security-policy'] || '';
  if (!csp) {
    results.checks.push({ category: 'CSP', name: 'Content-Security-Policy', status: 'fail', value: 'Not set' });
    results.findings.push({ id: 'VULN-CSP-MISSING', severity: 'high', title: 'No Content Security Policy',
      description: 'CSP header is missing, no protection against XSS and data injection.',
      module: 'vulnAssessment', remediation: "Add a Content-Security-Policy header. Start with: default-src 'self'" });
  } else {
    const issues = [];
    if (csp.includes("'unsafe-inline'")) issues.push("allows 'unsafe-inline'");
    if (csp.includes("'unsafe-eval'")) issues.push("allows 'unsafe-eval'");
    if (csp.includes('*')) issues.push('uses wildcard (*)');
    if (!csp.includes('default-src')) issues.push('missing default-src directive');
    const status = issues.length === 0 ? 'pass' : issues.length <= 1 ? 'warn' : 'fail';
    results.checks.push({ category: 'CSP', name: 'Content-Security-Policy', status, value: issues.length ? issues.join(', ') : 'Well configured' });
    if (issues.length) results.findings.push({ id: 'VULN-CSP-WEAK', severity: issues.length > 1 ? 'high' : 'medium',
      title: 'Weak Content Security Policy', description: `CSP issues: ${issues.join('; ')}.`,
      module: 'vulnAssessment', remediation: "Remove unsafe-inline/unsafe-eval, avoid wildcards, add default-src 'self'." });
  }

  // 4. CORS
  onProgress('Checking CORS configuration...');
  try {
    const r = await fetch(baseUrl, { signal: AbortSignal.timeout(8000),
      headers: { Origin: 'https://evil-test.com', 'User-Agent': 'Mozilla/5.0' } });
    const acao = r.headers.get('access-control-allow-origin') || '';
    const acac = r.headers.get('access-control-allow-credentials') || '';
    if (acao === '*') {
      results.checks.push({ category: 'CORS', name: 'Access-Control-Allow-Origin', status: 'fail', value: '*' });
      results.findings.push({ id: 'VULN-CORS-WILD', severity: acac ? 'critical' : 'medium',
        title: 'Wildcard CORS Policy', description: 'Server allows requests from any origin.',
        module: 'vulnAssessment', remediation: 'Restrict CORS to specific trusted origins.' });
    } else if (acao.includes('evil-test.com')) {
      results.checks.push({ category: 'CORS', name: 'Access-Control-Allow-Origin', status: 'fail', value: acao });
      results.findings.push({ id: 'VULN-CORS-REFLECT', severity: 'critical',
        title: 'CORS Origin Reflection', description: 'Server reflects arbitrary Origin header — full CORS bypass.',
        module: 'vulnAssessment', remediation: 'Whitelist specific trusted origins instead of reflecting.' });
    } else {
      results.checks.push({ category: 'CORS', name: 'CORS Policy', status: 'pass', value: acao || 'Not set (restrictive)' });
    }
  } catch (_) { results.checks.push({ category: 'CORS', name: 'CORS Policy', status: 'info', value: 'Could not test' }); }

  // 5. HTTPS Redirect
  onProgress('Checking HTTPS redirect...');
  try {
    const r = await fetch(`http://${domain}`, { redirect: 'manual', signal: AbortSignal.timeout(8000) });
    const loc = r.headers.get('location') || '';
    if (r.status >= 300 && r.status < 400 && loc.startsWith('https://')) {
      results.checks.push({ category: 'HTTPS', name: 'HTTP→HTTPS Redirect', status: 'pass', value: `${r.status} → ${loc}` });
    } else {
      results.checks.push({ category: 'HTTPS', name: 'HTTP→HTTPS Redirect', status: 'fail', value: `Status ${r.status}` });
      results.findings.push({ id: 'VULN-NO-HTTPS-REDIR', severity: 'high', title: 'No HTTPS Redirect',
        description: 'HTTP requests are not redirected to HTTPS.', module: 'vulnAssessment',
        remediation: 'Configure server to redirect all HTTP traffic to HTTPS (301).' });
    }
  } catch (_) { results.checks.push({ category: 'HTTPS', name: 'HTTP→HTTPS Redirect', status: 'info', value: 'Could not test' }); }

  // 6. HTTP Methods
  onProgress('Testing HTTP methods...');
  const dangerous = ['PUT', 'DELETE', 'TRACE', 'PATCH'];
  for (const method of dangerous) {
    try {
      const r = await fetch(baseUrl, { method, signal: AbortSignal.timeout(5000) });
      const allowed = r.status !== 405 && r.status !== 501 && r.status !== 403;
      results.checks.push({ category: 'HTTP Methods', name: method, status: allowed ? 'warn' : 'pass', value: `HTTP ${r.status}` });
      if (allowed) results.findings.push({ id: `VULN-METHOD-${method}`, severity: method === 'TRACE' ? 'high' : 'medium',
        title: `${method} Method Allowed`, description: `The ${method} HTTP method returned ${r.status}. This may be dangerous.`,
        module: 'vulnAssessment', remediation: `Disable the ${method} method if not required.` });
    } catch (_) {}
  }

  // 7. Sensitive Files
  onProgress('Probing for sensitive files...');
  const sensitiveFiles = [
    { path: '/.env', name: 'Environment File', sev: 'critical' },
    { path: '/.git/config', name: 'Git Config', sev: 'critical' },
    { path: '/backup.zip', name: 'Backup Archive', sev: 'critical' },
    { path: '/backup.sql', name: 'SQL Backup', sev: 'critical' },
    { path: '/debug.log', name: 'Debug Log', sev: 'high' },
    { path: '/error.log', name: 'Error Log', sev: 'high' },
    { path: '/phpinfo.php', name: 'PHP Info', sev: 'high' },
    { path: '/server-status', name: 'Apache Status', sev: 'medium' },
    { path: '/elmah.axd', name: 'ELMAH Error Log', sev: 'high' },
    { path: '/web.config', name: 'IIS Config', sev: 'high' },
    { path: '/.htaccess', name: 'htaccess File', sev: 'medium' },
    { path: '/.htpasswd', name: 'htpasswd File', sev: 'critical' },
    { path: '/crossdomain.xml', name: 'Flash Crossdomain', sev: 'low' },
    { path: '/clientaccesspolicy.xml', name: 'Silverlight Policy', sev: 'low' },
    { path: '/wp-config.php.bak', name: 'WordPress Config Backup', sev: 'critical' },
    { path: '/config.php.bak', name: 'Config Backup', sev: 'critical' },
  ];
  const fileChecks = sensitiveFiles.map(async (f) => {
    try {
      const r = await fetch(baseUrl + f.path, { method: 'HEAD', signal: AbortSignal.timeout(4000), redirect: 'manual' });
      const found = r.status >= 200 && r.status < 400;
      if (found) {
        results.checks.push({ category: 'Sensitive Files', name: f.name, status: 'fail', value: `${f.path} → ${r.status}` });
        results.findings.push({ id: `VULN-FILE-${f.name.replace(/\s+/g, '-').toUpperCase()}`, severity: f.sev,
          title: `Exposed: ${f.name}`, description: `${f.path} is publicly accessible (HTTP ${r.status}).`,
          module: 'vulnAssessment', affected: baseUrl + f.path,
          remediation: `Remove ${f.path} from web root or block access at server level.` });
      }
    } catch (_) {}
  });
  await Promise.allSettled(fileChecks);

  // 8. SSL/TLS
  onProgress('Analyzing SSL/TLS certificate...');
  try {
    const certInfo = await getCertInfo(domain);
    if (certInfo) {
      const daysLeft = Math.floor((new Date(certInfo.validTo) - Date.now()) / 86400000);
      const expired = daysLeft < 0;
      results.checks.push({ category: 'SSL/TLS', name: 'Certificate Validity', status: expired ? 'fail' : daysLeft < 30 ? 'warn' : 'pass',
        value: expired ? `Expired ${-daysLeft} days ago` : `${daysLeft} days remaining` });
      results.checks.push({ category: 'SSL/TLS', name: 'Issuer', status: 'info', value: certInfo.issuer });
      results.checks.push({ category: 'SSL/TLS', name: 'Subject', status: 'info', value: certInfo.subject });
      if (expired) results.findings.push({ id: 'VULN-SSL-EXPIRED', severity: 'critical', title: 'SSL Certificate Expired',
        description: `Certificate expired ${-daysLeft} days ago.`, module: 'vulnAssessment', remediation: 'Renew the SSL certificate immediately.' });
      else if (daysLeft < 30) results.findings.push({ id: 'VULN-SSL-EXPIRING', severity: 'medium', title: 'SSL Certificate Expiring Soon',
        description: `Certificate expires in ${daysLeft} days.`, module: 'vulnAssessment', remediation: 'Renew the SSL certificate before it expires.' });
    }
  } catch (_) { results.checks.push({ category: 'SSL/TLS', name: 'Certificate', status: 'info', value: 'Could not retrieve' }); }

  // 9. Known CVE Matching
  onProgress('Matching detected software against known CVEs...');
  const serverHeader = headers['server'] || '';
  const poweredBy = headers['x-powered-by'] || '';
  const cveDB = [
    { pattern: /Apache\/2\.4\.49/i, cve: 'CVE-2021-41773', sev: 'critical', title: 'Apache Path Traversal', fix: 'Upgrade Apache to 2.4.51+' },
    { pattern: /Apache\/2\.4\.50/i, cve: 'CVE-2021-42013', sev: 'critical', title: 'Apache Path Traversal (Incomplete Fix)', fix: 'Upgrade Apache to 2.4.51+' },
    { pattern: /nginx\/1\.([0-9]|1[0-7])\./i, cve: 'CVE-2021-23017', sev: 'high', title: 'Nginx DNS Resolver Vulnerability', fix: 'Upgrade Nginx to 1.21.0+' },
    { pattern: /PHP\/[5-7]\.[0-3]/i, cve: 'CVE-2019-11043', sev: 'critical', title: 'PHP-FPM Remote Code Execution', fix: 'Upgrade PHP to latest stable version' },
    { pattern: /PHP\/8\.0\./i, cve: 'CVE-2023-3247', sev: 'medium', title: 'PHP 8.0 Information Disclosure', fix: 'Upgrade to PHP 8.1+' },
    { pattern: /Microsoft-IIS\/([6-8])\./i, cve: 'CVE-2017-7269', sev: 'critical', title: 'IIS WebDAV Buffer Overflow', fix: 'Upgrade IIS and disable WebDAV' },
    { pattern: /Express/i, cve: 'INFO', sev: 'low', title: 'Express.js Version Disclosed', fix: 'Disable X-Powered-By: app.disable("x-powered-by")' },
    { pattern: /openresty\/1\.1[0-5]/i, cve: 'CVE-2019-9511', sev: 'high', title: 'OpenResty HTTP/2 DoS', fix: 'Upgrade OpenResty' },
  ];
  const combined = `${serverHeader} ${poweredBy}`;
  for (const entry of cveDB) {
    if (entry.pattern.test(combined)) {
      results.checks.push({ category: 'Known CVEs', name: entry.cve, status: 'fail', value: entry.title });
      results.findings.push({ id: `VULN-CVE-${entry.cve}`, severity: entry.sev, title: `${entry.cve}: ${entry.title}`,
        description: `Detected vulnerable software version. Server: "${combined.trim()}"`,
        module: 'vulnAssessment', remediation: entry.fix });
    }
  }
  if (!results.checks.some(c => c.category === 'Known CVEs'))
    results.checks.push({ category: 'Known CVEs', name: 'Version Check', status: 'pass', value: 'No known CVEs matched' });

  // 10. CSRF Detection
  onProgress('Checking for CSRF protection...');
  const formRegex = /<form[^>]*method\s*=\s*["']?post["']?[^>]*>([\s\S]*?)<\/form>/gi;
  let formMatch, formCount = 0, unprotected = 0;
  while ((formMatch = formRegex.exec(html)) !== null) {
    formCount++;
    const body = formMatch[1];
    const hasToken = /csrf|_token|authenticity_token|__RequestVerificationToken/i.test(body);
    if (!hasToken) unprotected++;
  }
  if (formCount > 0) {
    results.checks.push({ category: 'CSRF', name: 'Form Protection', status: unprotected > 0 ? 'fail' : 'pass',
      value: `${formCount - unprotected}/${formCount} forms protected` });
    if (unprotected > 0) results.findings.push({ id: 'VULN-CSRF', severity: 'medium',
      title: `${unprotected} Form(s) Without CSRF Protection`,
      description: `Found ${unprotected} POST form(s) without visible CSRF tokens.`,
      module: 'vulnAssessment', remediation: 'Add CSRF tokens to all state-changing forms.' });
  } else {
    results.checks.push({ category: 'CSRF', name: 'Form Protection', status: 'info', value: 'No POST forms found' });
  }

  // 11. Open Redirect
  onProgress('Testing for open redirect indicators...');
  const redirectParams = ['url', 'redirect', 'next', 'return', 'returnUrl', 'goto', 'redirect_uri', 'continue'];
  let redirectVuln = false;
  for (const param of redirectParams.slice(0, 4)) {
    try {
      const testUrl = `${baseUrl}/?${param}=https://evil.com`;
      const r = await fetch(testUrl, { redirect: 'manual', signal: AbortSignal.timeout(4000) });
      const loc = (r.headers.get('location') || '').toLowerCase();
      if (loc.includes('evil.com')) {
        redirectVuln = true;
        results.findings.push({ id: `VULN-REDIR-${param}`, severity: 'medium', title: `Open Redirect via "${param}" Parameter`,
          description: `The "${param}" parameter redirects to arbitrary URLs.`,
          module: 'vulnAssessment', remediation: 'Validate redirect URLs against a whitelist of allowed domains.' });
        break;
      }
    } catch (_) {}
  }
  results.checks.push({ category: 'Open Redirect', name: 'Redirect Parameters', status: redirectVuln ? 'fail' : 'pass',
    value: redirectVuln ? 'Vulnerable' : 'No open redirects detected' });

  // 12. Directory Listing
  onProgress('Checking for directory listing...');
  const dirs = ['/images/', '/css/', '/js/', '/assets/', '/uploads/', '/static/', '/media/'];
  let dirListing = false;
  for (const dir of dirs) {
    try {
      const r = await fetch(baseUrl + dir, { signal: AbortSignal.timeout(4000) });
      if (r.status === 200) {
        const body = await r.text();
        if (/Index of|Directory listing|Parent Directory|\[To Parent Directory\]/i.test(body)) {
          dirListing = true;
          results.findings.push({ id: `VULN-DIRLIST-${dir.replace(/\//g, '')}`, severity: 'medium',
            title: `Directory Listing Enabled: ${dir}`, description: `Directory index is visible at ${dir}.`,
            module: 'vulnAssessment', affected: baseUrl + dir, remediation: 'Disable directory listing in web server config.' });
          break;
        }
      }
    } catch (_) {}
  }
  results.checks.push({ category: 'Directory Listing', name: 'Index Pages', status: dirListing ? 'fail' : 'pass',
    value: dirListing ? 'Enabled on some directories' : 'Not detected' });

  // Build summary
  for (const c of results.checks) {
    if (c.status === 'pass') results.summary.pass++;
    else if (c.status === 'fail') results.summary.fail++;
    else if (c.status === 'warn') results.summary.warn++;
    else results.summary.info++;
  }

  onProgress(`Vulnerability assessment complete — ${results.findings.length} issues found`);
  return results;
}

function getCertInfo(domain) {
  return new Promise((resolve, reject) => {
    const timeout = setTimeout(() => { reject(new Error('SSL timeout')); }, 8000);
    try {
      const sock = tls.connect(443, domain, { servername: domain, rejectUnauthorized: false }, () => {
        clearTimeout(timeout);
        try {
          const cert = sock.getPeerCertificate();
          sock.destroy();
          if (!cert || !cert.valid_from) return resolve(null);
          resolve({ subject: cert.subject?.CN || '', issuer: cert.issuer?.O || cert.issuer?.CN || '',
            validFrom: cert.valid_from, validTo: cert.valid_to, protocol: sock.getProtocol() });
        } catch (e) { sock.destroy(); resolve(null); }
      });
      sock.on('error', () => { clearTimeout(timeout); reject(new Error('TLS error')); });
    } catch (e) { clearTimeout(timeout); reject(e); }
  });
}

module.exports = { runVulnAssessment };
