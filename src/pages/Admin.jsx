import { useEffect, useState } from 'react';
import { api } from '../api.js';

const ROLES = ['owner', 'admin', 'user'];

export default function Admin({ user }) {
  const [users, setUsers] = useState([]);
  const [audit, setAudit] = useState([]);
  const [error, setError] = useState('');
  const [reload, setReload] = useState(0);
  const isOwner = user.role === 'owner';

  useEffect(() => {
    Promise.all([api('/admin/users'), api('/admin/audit?limit=100')])
      .then(([u, a]) => {
        setUsers(u.users);
        setAudit(a.entries);
      })
      .catch((e) => setError(e.message));
  }, [reload]);

  async function changeRole(id, role) {
    setError('');
    try {
      await api(`/admin/users/${id}`, { method: 'PATCH', body: { role } });
      setReload((n) => n + 1);
    } catch (e) {
      setError(e.message);
    }
  }

  return (
    <>
      <h1>Administration</h1>
      {error && <p className="error">{error}</p>}

      <section className="card">
        <h3>Users</h3>
        <table>
          <thead>
            <tr><th>Name</th><th>Email</th><th>Role</th><th>Joined</th></tr>
          </thead>
          <tbody>
            {users.map((u) => (
              <tr key={u.id}>
                <td>{u.name || '—'}</td>
                <td>{u.email}</td>
                <td>
                  <select
                    value={u.role}
                    disabled={!isOwner || u.id === user.id}
                    onChange={(e) => changeRole(u.id, e.target.value)}
                  >
                    {ROLES.map((r) => <option key={r}>{r}</option>)}
                  </select>
                </td>
                <td>{new Date(u.createdAt).toLocaleDateString()}</td>
              </tr>
            ))}
          </tbody>
        </table>
        {!isOwner && <p className="muted small">Only the owner can change roles.</p>}
      </section>

      <section className="card">
        <h3>Audit trail</h3>
        {audit.length === 0 ? <p className="muted">No activity yet.</p> : (
          <table>
            <thead>
              <tr><th>When</th><th>Actor</th><th>Action</th><th>Detail</th></tr>
            </thead>
            <tbody>
              {audit.map((e) => (
                <tr key={e.id}>
                  <td>{new Date(e.createdAt).toLocaleString()}</td>
                  <td>{e.actorId ?? '—'}</td>
                  <td>{e.action}</td>
                  <td className="truncate">{e.detail}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>
    </>
  );
}
