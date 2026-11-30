import { useEffect, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { api } from '../api.js';

export default function Auth({ mode, onAuth }) {
  const navigate = useNavigate();
  const isRegister = mode === 'register';
  const [form, setForm] = useState({ name: '', email: '', password: '' });
  const [status, setStatus] = useState(null);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    api('/auth/status')
      .then(setStatus)
      .catch(() => setStatus({ hasUsers: true, registrationOpen: false }));
  }, []);

  function update(e) {
    const { name, value } = e.target;
    setForm((f) => ({ ...f, [name]: value }));
  }

  async function submit(e) {
    e.preventDefault();
    setError('');
    setBusy(true);
    try {
      const data = await api(isRegister ? '/auth/register' : '/auth/login', { method: 'POST', body: form });
      onAuth(data.user);
      navigate('/');
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  const registrationBlocked = isRegister && status && !status.registrationOpen;

  return (
    <div className="auth-wrap">
      <div className="card auth-box">
        <h1>42GUARD</h1>
        <p className="muted">{isRegister ? (status && !status.hasUsers ? 'Create the owner account' : 'Create an account') : 'Sign in to your dashboard'}</p>

        {registrationBlocked ? (
          <>
            <p className="error">Registration is closed. Ask the owner of this installation for access.</p>
            <Link to="/login">Back to sign in</Link>
          </>
        ) : (
          <form onSubmit={submit} className="stack">
            {isRegister && (
              <label>
                Name
                <input name="name" value={form.name} onChange={update} autoComplete="name" />
              </label>
            )}
            <label>
              Email
              <input name="email" type="email" value={form.email} onChange={update} required autoComplete="email" />
            </label>
            <label>
              Password {isRegister && <small className="muted">(min. 10 characters)</small>}
              <input
                name="password"
                type="password"
                value={form.password}
                onChange={update}
                required
                autoComplete={isRegister ? 'new-password' : 'current-password'}
              />
            </label>
            {error && <p className="error">{error}</p>}
            <button className="btn" disabled={busy}>
              {busy ? 'Please wait…' : isRegister ? 'Create account' : 'Sign in'}
            </button>
            <p className="muted small">
              {isRegister ? (
                <Link to="/login">Already have an account? Sign in</Link>
              ) : (
                status?.registrationOpen && <Link to="/register">Create an account</Link>
              )}
            </p>
          </form>
        )}
      </div>
    </div>
  );
}
