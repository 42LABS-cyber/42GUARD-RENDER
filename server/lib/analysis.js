import net from 'node:net';
import dns from 'node:dns/promises';
import { parsePublicUrl } from './net.js';
import { httpError } from './errors.js';

const SUSPICIOUS_TLDS = new Set(['zip', 'mov', 'tk', 'ml', 'ga', 'cf', 'gq', 'top', 'xyz', 'click']);
const LURE_WORDS = /(login|verify|secure|account|update|bank|password|wallet|signin|confirm)/i;
const WEIGHTS = { critical: 40, high: 25, medium: 12, low: 5 };
const DOMAIN_RE = /^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;

// Pure heuristics on the URL text. No network access.
export function analyseUrlHeuristics(input) {
  const url = parsePublicUrl(input);
  const host = url.hostname;
  const labels = host.split('.');
  const tld = labels[labels.length - 1];
  const flags = [];

  if (net.isIP(host)) flags.push({ severity: 'medium', message: 'Address uses a raw IP instead of a domain name' });
  if (url.protocol === 'http:') flags.push({ severity: 'medium', message: 'Connection is not encrypted (http)' });
  if (host.includes('xn--')) flags.push({ severity: 'high', message: 'Punycode domain, possible lookalike of a real brand' });
  if (labels.length > 4) flags.push({ severity: 'medium', message: 'Unusually many subdomains' });
  if (SUSPICIOUS_TLDS.has(tld)) flags.push({ severity: 'medium', message: `The .${tld} domain ending is often abused` });
  if (LURE_WORDS.test(url.href)) flags.push({ severity: 'low', message: 'Contains words often used on phishing pages' });
  if (url.href.length > 150) flags.push({ severity: 'low', message: 'Very long URL' });

  const score = Math.min(100, flags.reduce((sum, f) => sum + WEIGHTS[f.severity], 0));
  const risk = score >= 40 ? 'high' : score >= 15 ? 'medium' : 'low';
  return { url: url.href, risk, score, flags };
}

export function normaliseDomain(input) {
  let domain = String(input || '').trim().toLowerCase();
  domain = domain.replace(/^[a-z]+:\/\//, '').split('/')[0].split(':')[0];
  if (!DOMAIN_RE.test(domain)) {
    throw httpError(400, 'Enter a valid domain name, for example example.com');
  }
  return domain;
}

const safe = async (fn) => {
  try {
    return await fn();
  } catch {
    return [];
  }
};

export async function analyseDomain(input) {
  const domain = normaliseDomain(input);
  const [addresses, mx, ns, txt, dmarc] = await Promise.all([
    safe(() => dns.resolve4(domain)),
    safe(() => dns.resolveMx(domain)),
    safe(() => dns.resolveNs(domain)),
    safe(() => dns.resolveTxt(domain)),
    safe(() => dns.resolveTxt(`_dmarc.${domain}`)),
  ]);

  const txtRecords = txt.map((r) => r.join(''));
  const spf = txtRecords.find((t) => t.toLowerCase().startsWith('v=spf1')) || null;
  const dmarcRecord = dmarc.map((r) => r.join('')).find((t) => t.toLowerCase().startsWith('v=dmarc1')) || null;

  const findings = [];
  if (!addresses.length) {
    findings.push({ severity: 'medium', title: 'No IPv4 address record', detail: 'The domain does not resolve to an IPv4 address.' });
  }
  if (!spf) {
    findings.push({ severity: 'medium', title: 'No SPF record', detail: 'Anyone can send email claiming to come from this domain.' });
  }
  if (!dmarcRecord) {
    findings.push({ severity: 'medium', title: 'No DMARC policy', detail: 'Spoofed email from this domain is not blocked or reported.' });
  } else if (/p=none/i.test(dmarcRecord)) {
    findings.push({ severity: 'low', title: 'DMARC is in monitor-only mode', detail: 'Spoofed mail is not rejected yet (p=none).' });
  }
  if (!ns.length) {
    findings.push({ severity: 'high', title: 'No nameservers found', detail: 'The domain may be unregistered or misconfigured.' });
  }

  const penalty = findings.reduce((sum, f) => sum + WEIGHTS[f.severity] * 0.6, 0);
  const score = Math.max(0, Math.round(100 - penalty));

  return {
    domain,
    score,
    addresses,
    mailServers: mx.map((m) => m.exchange),
    nameServers: ns,
    spf,
    dmarc: dmarcRecord,
    findings,
  };
}
