import { useState } from 'react';
import { api } from '../api.js';

function Form({ label, placeholder, type = 'text', field, endpoint, render }) {
  const [value, setValue] = useState('');
  const [result, setResult] = useState(null);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  async function run(e) {
    e.preventDefault();
    setError('');
    setResult(null);
    setBusy(true);
    try {
      setResult(await api(endpoint, { method: 'POST', body: { [field]: value } }));
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="card">
      <h3>{label}</h3>
      <form className="row" onSubmit={run}>
        <input type={type} value={value} onChange={(e) => setValue(e.target.value)} placeholder={placeholder} required />
        <button className="btn" disabled={busy}>{busy ? 'Checking…' : 'Check'}</button>
      </form>
      {error && <p className="error">{error}</p>}
      {result && render(result)}
    </section>
  );
}

const badge = (sev) => <span className={`badge sev-${sev}`}>{sev}</span>;

export default function Analysis() {
  return (
    <>
      <h1>Analysis</h1>

      <Form
        label="Suspicious URL"
        placeholder="https://example.com/login"
        field="url"
        endpoint="/analysis/url"
        render={(r) => (
          <>
            <p>Risk: <strong className={`risk-${r.risk}`}>{r.risk}</strong> (score {r.score})</p>
            {r.flagged && <p className="error">Flagged by a configured reputation service.</p>}
            {r.flags.length === 0 ? <p className="ok">No heuristic warnings.</p> : (
              <ul className="plain">
                {r.flags.map((f, i) => <li key={i}>{badge(f.severity)} {f.message}</li>)}
              </ul>
            )}
          </>
        )}
      />

      <Form
        label="Domain security"
        placeholder="example.com"
        field="domain"
        endpoint="/analysis/domain"
        render={(r) => (
          <>
            <p>Score: <strong>{r.score}/100</strong></p>
            <ul className="plain">
              <li>SPF: {r.spf || 'not found'}</li>
              <li>DMARC: {r.dmarc || 'not found'}</li>
              <li>Mail servers: {r.mailServers.length ? r.mailServers.join(', ') : 'none'}</li>
              <li>Name servers: {r.nameServers.length ? r.nameServers.join(', ') : 'none'}</li>
            </ul>
            {r.findings.length === 0 ? <p className="ok">No issues found.</p> : (
              <ul className="plain">
                {r.findings.map((f, i) => (
                  <li key={i}>{badge(f.severity)} <strong>{f.title}</strong><div className="muted small">{f.detail}</div></li>
                ))}
              </ul>
            )}
          </>
        )}
      />

      <Form
        label="Email breach lookup"
        placeholder="name@example.com"
        type="email"
        field="email"
        endpoint="/analysis/email"
        render={(r) =>
          r.status === 'skipped' ? <p className="muted">Not configured: {r.reason}</p>
          : r.status === 'error' ? <p className="error">Lookup failed: {r.reason}</p>
          : r.breaches.length === 0 ? <p className="ok">No known breaches for this address.</p>
          : <p>Found in: {r.breaches.join(', ')}</p>
        }
      />
    </>
  );
}
