import { useState } from 'react';
import { api } from '../api.js';

export default function Scanner() {
  const [url, setUrl] = useState('');
  const [result, setResult] = useState(null);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  async function run(e) {
    e.preventDefault();
    setError('');
    setResult(null);
    setBusy(true);
    try {
      setResult(await api('/scans', { method: 'POST', body: { url } }));
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <h1>Website scanner</h1>
      <section className="card">
        <p className="muted">Checks HTTPS, the TLS certificate and security headers. Private and internal addresses are blocked.</p>
        <form className="row" onSubmit={run}>
          <input value={url} onChange={(e) => setUrl(e.target.value)} placeholder="example.com" required />
          <button className="btn" disabled={busy}>{busy ? 'Scanning…' : 'Scan'}</button>
        </form>
        {error && <p className="error">{error}</p>}
      </section>

      {result && (
        <>
          <section className="card score-row">
            <div className={`grade grade-${result.grade}`}>{result.grade}</div>
            <div>
              <h2>{result.score}/100</h2>
              <p className="muted truncate">{result.finalUrl}</p>
              <p className="muted">
                HTTP {result.status} · {result.redirects.length - 1} redirect(s)
              </p>
            </div>
          </section>

          <section className="card">
            <h3>Checks</h3>
            <table>
              <thead>
                <tr><th>Check</th><th>Points</th><th>Result</th></tr>
              </thead>
              <tbody>
                {result.checks.map((c) => (
                  <tr key={c.key}>
                    <td>{c.label}</td>
                    <td>{c.points}/{c.max}</td>
                    <td>{c.passed ? <span className="ok">Pass</span> : <span className="error">Fail</span>}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </section>

          {result.ssl && (
            <section className="card">
              <h3>Certificate</h3>
              {result.ssl.error ? (
                <p className="error">{result.ssl.error}</p>
              ) : (
                <ul className="plain">
                  <li>Trusted: {result.ssl.authorized ? 'yes' : `no (${result.ssl.authorizationError})`}</li>
                  <li>Issuer: {result.ssl.issuer || 'unknown'}</li>
                  <li>Expires: {result.ssl.validTo ? new Date(result.ssl.validTo).toLocaleDateString() : 'unknown'} ({result.ssl.daysRemaining} days)</li>
                </ul>
              )}
            </section>
          )}

          <section className="card">
            <h3>Findings</h3>
            {result.findings.length === 0 ? (
              <p className="ok">No issues found.</p>
            ) : (
              <ul className="plain">
                {result.findings.map((f, i) => (
                  <li key={i}>
                    <span className={`badge sev-${f.severity}`}>{f.severity}</span> <strong>{f.title}</strong>
                    <div className="muted small">{f.detail}</div>
                  </li>
                ))}
              </ul>
            )}
          </section>

          <section className="card">
            <h3>Integrations</h3>
            <ul className="plain">
              {['safeBrowsing', 'virusTotal'].map((key) => {
                const v = result.integrations[key];
                const text =
                  v.status === 'skipped' ? `Not configured (${v.reason})`
                  : v.status === 'error' ? `Error: ${v.reason}`
                  : v.flagged ? 'Flagged'
                  : 'No threats reported';
                return <li key={key}><strong>{key}</strong>: {text}</li>;
              })}
              <li><strong>clamav</strong>: {result.integrations.clamav.reason}</li>
            </ul>
          </section>
        </>
      )}
    </>
  );
}
