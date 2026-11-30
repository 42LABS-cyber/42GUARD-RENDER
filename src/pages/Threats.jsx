import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { api } from '../api.js';

const SEVERITIES = ['low', 'medium', 'high', 'critical'];
const STATUSES = ['open', 'investigating', 'mitigated', 'closed'];
const emptyForm = { title: '', severity: 'medium', target: '', description: '' };

export default function Threats() {
  const [filter, setFilter] = useState({ status: '', severity: '' });
  const [threats, setThreats] = useState([]);
  const [form, setForm] = useState(emptyForm);
  const [error, setError] = useState('');
  const [reload, setReload] = useState(0);

  useEffect(() => {
    const q = new URLSearchParams(Object.entries(filter).filter(([, v]) => v)).toString();
    api(`/threats${q ? `?${q}` : ''}`)
      .then((d) => setThreats(d.threats))
      .catch((e) => setError(e.message));
  }, [filter, reload]);

  async function create(e) {
    e.preventDefault();
    setError('');
    try {
      await api('/threats', { method: 'POST', body: form });
      setForm(emptyForm);
      setReload((n) => n + 1);
    } catch (err) {
      setError(err.message);
    }
  }

  return (
    <>
      <h1>Threats</h1>

      <section className="card">
        <h3>Log a threat</h3>
        <form className="stack" onSubmit={create}>
          <input placeholder="Title" value={form.title} required onChange={(e) => setForm({ ...form, title: e.target.value })} />
          <div className="row">
            <select value={form.severity} onChange={(e) => setForm({ ...form, severity: e.target.value })}>
              {SEVERITIES.map((s) => <option key={s}>{s}</option>)}
            </select>
            <input placeholder="Affected target (URL, domain or system)" value={form.target} onChange={(e) => setForm({ ...form, target: e.target.value })} />
          </div>
          <textarea rows={3} placeholder="Details" value={form.description} onChange={(e) => setForm({ ...form, description: e.target.value })} />
          <button className="btn">Add threat</button>
        </form>
      </section>

      <section className="card">
        <div className="row between">
          <h3>Records</h3>
          <div className="row">
            <select value={filter.status} onChange={(e) => setFilter({ ...filter, status: e.target.value })}>
              <option value="">All statuses</option>
              {STATUSES.map((s) => <option key={s}>{s}</option>)}
            </select>
            <select value={filter.severity} onChange={(e) => setFilter({ ...filter, severity: e.target.value })}>
              <option value="">All severities</option>
              {SEVERITIES.map((s) => <option key={s}>{s}</option>)}
            </select>
          </div>
        </div>
        {error && <p className="error">{error}</p>}
        {threats.length === 0 ? <p className="muted">No threats match these filters.</p> : (
          <table>
            <thead>
              <tr><th>Title</th><th>Severity</th><th>Status</th><th>Source</th><th>Logged</th></tr>
            </thead>
            <tbody>
              {threats.map((t) => (
                <tr key={t.id}>
                  <td><Link to={`/threats/${t.id}`}>{t.title}</Link></td>
                  <td><span className={`badge sev-${t.severity}`}>{t.severity}</span></td>
                  <td>{t.status}</td>
                  <td>{t.source}</td>
                  <td>{new Date(t.createdAt).toLocaleString()}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>
    </>
  );
}
