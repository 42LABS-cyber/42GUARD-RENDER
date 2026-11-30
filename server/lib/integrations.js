import { config } from '../config.js';
import { fetchWithTimeout } from './fetch.js';

const keys = config.integrations;

// Each integration is optional. Without a key it is reported as "skipped", never as an error.

export async function checkSafeBrowsing(url) {
  if (!keys.safeBrowsingKey) {
    return { status: 'skipped', reason: 'GOOGLE_SAFE_BROWSING_API_KEY is not configured', flagged: false, threats: [] };
  }
  try {
    const res = await fetchWithTimeout(
      `https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${encodeURIComponent(keys.safeBrowsingKey)}`,
      {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          client: { clientId: '42guard', clientVersion: '1.0.0' },
          threatInfo: {
            threatTypes: ['MALWARE', 'SOCIAL_ENGINEERING', 'UNWANTED_SOFTWARE', 'POTENTIALLY_HARMFUL_APPLICATION'],
            platformTypes: ['ANY_PLATFORM'],
            threatEntryTypes: ['URL'],
            threatEntries: [{ url }],
          },
        }),
      },
    );
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();
    const threats = (data.matches || []).map((m) => m.threatType);
    return { status: 'ok', flagged: threats.length > 0, threats };
  } catch (err) {
    return { status: 'error', reason: err.message, flagged: false, threats: [] };
  }
}

export async function checkVirusTotal(url) {
  if (!keys.virusTotalKey) {
    return { status: 'skipped', reason: 'VIRUSTOTAL_API_KEY is not configured', flagged: false, malicious: 0, suspicious: 0 };
  }
  try {
    const id = Buffer.from(url).toString('base64').replace(/=+$/, '').replace(/\+/g, '-').replace(/\//g, '_');
    const res = await fetchWithTimeout(`https://www.virustotal.com/api/v3/urls/${id}`, {
      headers: { 'x-apikey': keys.virusTotalKey },
    });
    if (res.status === 404) {
      return { status: 'ok', flagged: false, malicious: 0, suspicious: 0, note: 'URL not yet analysed by VirusTotal' };
    }
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();
    const stats = data?.data?.attributes?.last_analysis_stats || {};
    const malicious = stats.malicious || 0;
    const suspicious = stats.suspicious || 0;
    return { status: 'ok', flagged: malicious > 0, malicious, suspicious };
  } catch (err) {
    return { status: 'error', reason: err.message, flagged: false, malicious: 0, suspicious: 0 };
  }
}

export async function checkEmailBreaches(email) {
  if (!keys.hibpKey) {
    return { status: 'skipped', reason: 'HIBP_API_KEY is not configured', breaches: [] };
  }
  try {
    const res = await fetchWithTimeout(
      `https://haveibeenpwned.com/api/v3/breachedaccount/${encodeURIComponent(email)}?truncateResponse=true`,
      { headers: { 'hibp-api-key': keys.hibpKey, 'user-agent': '42GUARD' } },
    );
    if (res.status === 404) return { status: 'ok', breaches: [] };
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();
    return { status: 'ok', breaches: data.map((b) => b.Name) };
  } catch (err) {
    return { status: 'error', reason: err.message, breaches: [] };
  }
}

export async function runUrlIntegrations(url) {
  const [safeBrowsing, virusTotal] = await Promise.all([checkSafeBrowsing(url), checkVirusTotal(url)]);
  const findings = [];
  if (safeBrowsing.flagged) {
    findings.push({ severity: 'critical', title: 'Flagged by Google Safe Browsing', detail: safeBrowsing.threats.join(', ') });
  }
  if (virusTotal.flagged) {
    findings.push({
      severity: 'high',
      title: 'Flagged by VirusTotal',
      detail: `${virusTotal.malicious} engine(s) report malicious, ${virusTotal.suspicious} report suspicious`,
    });
  }
  return {
    details: {
      safeBrowsing,
      virusTotal,
      clamav: { status: 'unavailable', reason: 'ClamAV needs a persistent server and cannot run on serverless functions' },
    },
    findings,
    flagged: safeBrowsing.flagged || virusTotal.flagged,
  };
}
