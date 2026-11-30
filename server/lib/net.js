import dns from 'node:dns/promises';
import net from 'node:net';
import { httpError } from './errors.js';

// Blocks loopback, private, link-local and reserved ranges to prevent SSRF.
export function isPrivateAddress(ip) {
  if (net.isIPv4(ip)) {
    const [a, b] = ip.split('.').map(Number);
    return (
      a === 0 ||
      a === 10 ||
      a === 127 ||
      (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) ||
      (a === 100 && b >= 64 && b <= 127) ||
      (a === 198 && (b === 18 || b === 19)) ||
      a >= 224
    );
  }
  if (net.isIPv6(ip)) {
    const lower = ip.toLowerCase();
    if (lower.startsWith('::ffff:')) return isPrivateAddress(lower.slice(7));
    return (
      lower === '::' ||
      lower === '::1' ||
      lower.startsWith('fc') ||
      lower.startsWith('fd') ||
      lower.startsWith('fe8') ||
      lower.startsWith('fe9') ||
      lower.startsWith('fea') ||
      lower.startsWith('feb') ||
      lower.startsWith('ff')
    );
  }
  return true;
}

export function parsePublicUrl(input) {
  let raw = String(input || '').trim();
  if (!raw) throw httpError(400, 'URL is required');
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(raw)) raw = `https://${raw}`;
  let url;
  try {
    url = new URL(raw);
  } catch {
    throw httpError(400, 'Invalid URL');
  }
  if (!['http:', 'https:'].includes(url.protocol)) {
    throw httpError(400, 'Only http and https URLs are allowed');
  }
  if (url.username || url.password) {
    throw httpError(400, 'Credentials in URLs are not allowed');
  }
  return url;
}

export async function assertPublicHost(hostname) {
  const host = hostname.replace(/^\[|\]$/g, '');
  if (net.isIP(host)) {
    if (isPrivateAddress(host)) throw httpError(400, 'Target address is not allowed');
    return;
  }
  let records;
  try {
    records = await dns.lookup(host, { all: true });
  } catch {
    throw httpError(400, 'Host could not be resolved');
  }
  if (records.some((r) => isPrivateAddress(r.address))) {
    throw httpError(400, 'Target resolves to a private or reserved address');
  }
}
