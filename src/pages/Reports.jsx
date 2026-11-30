import { useEffect, useState } from 'react';
import { api } from '../api.js';

export default function Reports() {
  const [scans, setScans] = useState([]);
  const [error, setError] = useState('');

  useEffect(() => {
    api('/scans?limit=200').then((d) => setScans(d.scans)).catch((e) => setError(e.message));
  }, []);

  return (
    <>
      <h1>Reports</h1>

      <section className="card">
        <h3>Export</h3>
        <p className="muted">Download your records. Exports include up to 1,000 of the most recent rows.</p>
        <div className="row gap">
          <a className="btn" href="/api/reports/export?type=scans&format=csv">Scans (CSV)</a>
          <a className="btn" href="/api/reports/export?type=threats&format=csv">Threats (CSV)</a>
          <a className="btn ghost" href="/api/reports/export?type=scans&format=json">Scans (JSON)</a>
          <a className="btn ghost" href="/api/reports/export?type=threats&format=json">Threats (JSON)</a>
        </div>
      </section>

      <section className="card">
        <h3>Scan history</h3>
        {error && <p className="error">{error}</p>}
        {scans.length === 0 ? <p className="muted">No scans yet.</p> : (
          <table>
            <thead>
              <tr><th>Scanned</th><th>Site</th><th>Grade</th><th>Score</th></tr>
            </thead>
            <tbody>
              {scans.map((s) => (
                <tr key={s.id}>
                  <td>{new Date(s.createdAt).toLocaleString()}</td>
                  <td className="truncate">{s.finalUrl || s.url}</td>
                  <td>{s.grade}</td>
                  <td>{s.score}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>
    </>
  );
}
