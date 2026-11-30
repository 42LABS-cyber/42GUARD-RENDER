import tls from 'node:tls';
import { parsePublicUrl, assertPublicHost } from './net.js';
import { httpError } from './errors.js';
import { runUrlIntegrations } from './integrations.js';

const MAX_REDIRECTS = 5;
const SHOWN_HEADERS = [
  'server',
  'x-powered-by',
  'content-type',
  'strict-transport-security',
  'content-security-policy',
  'x-frame-options',
  'x-content-type-options',
  'referrer-policy',
  'permissions-policy',
];

// Follows redirects manually so every hop is checked against the private-address rules.
export async function fetchChain(startUrl) {
  let current = startUrl;
  const chain = [];
  for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
    await assertPublicHost(current.hostname);
    const res = await fetch(current, {
      redirect: 'manual',
      signal: AbortSignal.timeout(10000),
      headers: { 'user-agent': '42GUARD-Scanner/1.0' },
    });
    await res.body?.cancel().catch(() => {});
    chain.push({ url: current.href, status: res.status });

    const location = res.headers.get('location');
    if (res.status >= 300 && res.status < 400 && location) {
      current = parsePublicUrl(new URL(location, current).href);
      continue;
    }
    return { response: res, finalUrl: current, chain };
  }
  throw httpError(400, 'Too many redirects');
}

export function checkCertificate(host) {
  return new Promise((resolve) => {
    const socket = tls.connect(
      { host, port: 443, servername: host, rejectUnauthorized: false, timeout: 8000 },
      () => {
        const cert = socket.getPeerCertificate();
        const authorized = Boolean(socket.authorized);
        const authorizationError = socket.authorizationError ? String(socket.authorizationError) : null;
        socket.end();
        const validTo = cert?.valid_to ? new Date(cert.valid_to) : null;
        resolve({
          authorized,
          authorizationError,
          issuer: cert?.issuer?.O || cert?.issuer?.CN || null,
          subject: cert?.subject?.CN || null,
          validTo: validTo ? validTo.toISOString() : null,
          daysRemaining: validTo ? Math.floor((validTo - Date.now()) / 86400000) : null,
        });
      },
    );
    socket.on('timeout', () => {
      socket.destroy();
      resolve({ error: 'Connection timed out' });
    });
    socket.on('error', (err) => resolve({ error: err.message }));
  });
}

function gradeFor(score) {
  if (score >= 90) return 'A';
  if (score >= 80) return 'B';
  if (score >= 70) return 'C';
  if (score >= 60) return 'D';
  return 'F';
}

function analyseSecurity(headers, finalUrl, ssl) {
  const h = (name) => headers.get(name) || '';
  const csp = h('content-security-policy');
  const isHttps = finalUrl.protocol === 'https:';
  const tlsOk = Boolean(ssl && ssl.authorized && ssl.daysRemaining !== null && ssl.daysRemaining > 14);

  const checks = [
    {
      key: 'https', label: 'Served over HTTPS', max: 10, passed: isHttps, severity: 'critical',
      fail: 'Site is not served over HTTPS',
      detail: 'Traffic can be read or altered in transit without HTTPS.',
    },
    {
      key: 'tls', label: 'Valid TLS certificate with over 14 days left', max: 15, passed: isHttps && tlsOk, severity: 'high',
      fail: 'TLS certificate problem',
      detail: !isHttps
        ? 'No certificate was checked because the site does not use HTTPS.'
        : ssl?.error
          ? `Certificate check failed: ${ssl.error}`
          : !ssl?.authorized
            ? `Certificate is not trusted: ${ssl?.authorizationError || 'unknown reason'}`
            : `Certificate expires in ${ssl.daysRemaining} day(s).`,
    },
    {
      key: 'hsts', label: 'Strict-Transport-Security', max: 15, passed: Boolean(h('strict-transport-security')), severity: 'high',
      fail: 'HSTS header is not set',
      detail: 'HSTS tells browsers to use HTTPS only for this site.',
    },
    {
      key: 'csp', label: 'Content-Security-Policy', max: 20, passed: Boolean(csp), severity: 'high',
      fail: 'Content-Security-Policy is not set',
      detail: 'A CSP limits which scripts and resources can run, reducing XSS risk.',
    },
    {
      key: 'frame', label: 'Clickjacking protection', max: 10,
      passed: Boolean(h('x-frame-options')) || /frame-ancestors/i.test(csp), severity: 'medium',
      fail: 'No clickjacking protection',
      detail: 'Without X-Frame-Options or frame-ancestors, other sites can embed this page.',
    },
    {
      key: 'nosniff', label: 'X-Content-Type-Options: nosniff', max: 10,
      passed: /nosniff/i.test(h('x-content-type-options')), severity: 'medium',
      fail: 'X-Content-Type-Options is not set',
      detail: 'Without nosniff, browsers may guess content types and misinterpret files.',
    },
    {
      key: 'referrer', label: 'Referrer-Policy', max: 10, passed: Boolean(h('referrer-policy')), severity: 'low',
      fail: 'Referrer-Policy is not set',
      detail: 'Controls how much URL information is sent to other sites.',
    },
    {
      key: 'permissions', label: 'Permissions-Policy', max: 10, passed: Boolean(h('permissions-policy')), severity: 'low',
      fail: 'Permissions-Policy is not set',
      detail: 'Restricts access to browser features such as camera and geolocation.',
    },
  ];

  const score = checks.reduce((sum, c) => sum + (c.passed ? c.max : 0), 0);
  const findings = checks
    .filter((c) => !c.passed)
    .map((c) => ({ severity: c.severity, title: c.fail, detail: c.detail }));

  const disclosed = h('server') || h('x-powered-by');
  if (/\d/.test(disclosed)) {
    findings.push({ severity: 'low', title: 'Server version disclosed', detail: `Response header reveals: ${disclosed}` });
  }

  return {
    score,
    checks: checks.map(({ key, label, max, passed }) => ({ key, label, max, points: passed ? max : 0, passed })),
    findings,
  };
}

export async function scanWebsite(inputUrl) {
  const start = parsePublicUrl(inputUrl);
  const { response, finalUrl, chain } = await fetchChain(start);

  const ssl = finalUrl.protocol === 'https:' ? await checkCertificate(finalUrl.hostname) : null;
  const security = analyseSecurity(response.headers, finalUrl, ssl);
  const intel = await runUrlIntegrations(finalUrl.href);

  let score = security.score;
  if (intel.flagged) score = Math.min(score, 20);

  const headers = {};
  for (const name of SHOWN_HEADERS) {
    const value = response.headers.get(name);
    if (value) headers[name] = value.slice(0, 300);
  }

  return {
    url: start.href,
    finalUrl: finalUrl.href,
    status: response.status,
    redirects: chain,
    score,
    grade: gradeFor(score),
    checks: security.checks,
    headers,
    ssl,
    findings: [...security.findings, ...intel.findings],
    integrations: intel.details,
    scannedAt: new Date().toISOString(),
  };
}
