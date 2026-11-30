import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { api } from '../api.js';

const SEVERITIES = ['critical', 'high', 'medium', 'low'];

export default function Dashboard() {
  const [data, setData] = useState(null);
  const [error, setError] = useState('');

  useEffect(() => {
    api('/dashboard/summary').then(setData).catch((e) => setError(e.message));
  }, []);

  if (error) return <div className="card error">{error}</div>;
  if (!data) return <p>Loading dashboard…</p>;

  const severityCount = Object.fromEntries(SEVERITIES.map((s) => [s, 0]));
  data.bySeverity.forEach((r) => {
    severityCount[r.severity] = r.count;
  });

  return (
    <>
      <h1>Security overview</h1>

      <div className="stats">
        <div className="card stat">
          <span className="muted">Website scans</span>
          <strong>{data.totals.scans}</strong>
        </div>
        <div className="card stat">
          <span className="muted">Average scan score</span>
          <strong>{data.totals.avgScore}/100</strong>
        </div>
        <div className="card stat">
          <span className="muted">Open threats</span>
          <strong>{data.totals.openThreats}</strong>
        </div>
        <div className="card stat">
          <span className="muted">Open critical</span>
          <strong className="error">{severityCount.critical}</strong>
        </div>
      </div>

      <div className="grid-2">
        <section className="card">
          <h3>Recent scans</h3>
          {data.recentScans.length === 0 ? (
            <p className="muted">No scans yet. <Link to="/scanner">Scan a website</Link>.</p>
          ) : (
            <table>
              <thead>
                <tr><th>Site</th><th>Grade</th><th>Score</th></tr>
              </thead>
              <tbody>
                {data.recentScans.map((s) => (
                  <tr key={s.id}>
                    <td className="truncate">{s.finalUrl || s.url}</td>
                    <td>{s.grade}</td>
                    <td>{s.score}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </section>

        <section className="card">
          <h3>Open threats by severity</h3>
          <ul className="plain">
            {SEVERITIES.map((s) => (
              <li key={s}>
                <span className={`badge sev-${s}`}>{s}</span> {severityCount[s]}
              </li>
            ))}
          </ul>
          <h3>Recent threats</h3>
          {data.recentThreats.length === 0 ? (
            <p className="muted">No threats recorded.</p>
          ) : (
            <ul className="plain">
              {data.recentThreats.map((t) => (
                <li key={t.id}>
                  <Link to={`/threats/${t.id}`}>{t.title}</Link>{' '}
                  <span className={`badge sev-${t.severity}`}>{t.severity}</span>
                </li>
              ))}
            </ul>
          )}
        </section>
      </div>
    </>
  );
}
