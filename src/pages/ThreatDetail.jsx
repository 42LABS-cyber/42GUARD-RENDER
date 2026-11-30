import { useEffect, useState } from 'react';
import { Link, useNavigate, useParams } from 'react-router-dom';
import { api } from '../api.js';

const SEVERITIES = ['low', 'medium', 'high', 'critical'];
const STATUSES = ['open', 'investigating', 'mitigated', 'closed'];

export default function ThreatDetail({ user }) {
  const { id } = useParams();
  const navigate = useNavigate();
  const [threat, setThreat] = useState(null);
  const [error, setError] = useState('');
  const [saved, setSaved] = useState(false);

  useEffect(() => {
    api(`/threats/${id}`)
      .then((d) => setThreat(d.threat))
      .catch((e) => setError(e.message));
  }, [id]);

  async function save(patch) {
    setError('');
    setSaved(false);
    try {
      const d = await api(`/threats/${id}`, { method: 'PATCH', body: patch });
      setThreat(d.threat);
      setSaved(true);
    } catch (e) {
      setError(e.message);
    }
  }

  async function remove() {
    if (!window.confirm('Delete this threat record permanently?')) return;
    try {
      await api(`/threats/${id}`, { method: 'DELETE' });
      navigate('/threats');
    } catch (e) {
      setError(e.message);
    }
  }

  if (error && !threat) return <div className="card error">{error}</div>;
  if (!threat) return <p>Loading…</p>;

  return (
    <>
      <p><Link to="/threats">← All threats</Link></p>
      <h1>{threat.title}</h1>

      <section className="card">
        <div className="row">
          <label>
            Status
            <select value={threat.status} onChange={(e) => save({ status: e.target.value })}>
              {STATUSES.map((s) => <option key={s}>{s}</option>)}
            </select>
          </label>
          <label>
            Severity
            <select value={threat.severity} onChange={(e) => save({ severity: e.target.value })}>
              {SEVERITIES.map((s) => <option key={s}>{s}</option>)}
            </select>
          </label>
        </div>
        {saved && <p className="ok">Saved</p>}
        {error && <p className="error">{error}</p>}
      </section>

      <section className="card">
        <ul className="plain">
          <li><strong>Target:</strong> {threat.target || '—'}</li>
          <li><strong>Source:</strong> {threat.source}</li>
          <li><strong>Logged:</strong> {new Date(threat.createdAt).toLocaleString()}</li>
          <li><strong>Last updated:</strong> {new Date(threat.updatedAt).toLocaleString()}</li>
        </ul>
        <h3>Details</h3>
        <p className="prewrap">{threat.description || 'No details recorded.'}</p>
      </section>

      {user.role === 'owner' && (
        <button className="btn danger" onClick={remove}>Delete threat</button>
      )}
    </>
  );
}
