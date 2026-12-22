import { useEffect, useState } from 'react';
import { Routes, Route, Navigate, useNavigate } from 'react-router-dom';
import { api } from './api.js';
import Layout from './components/Layout.jsx';
import InstallApp from './components/InstallApp.jsx';
import Auth from './pages/Auth.jsx';
import Dashboard from './pages/Dashboard.jsx';
import Scanner from './pages/Scanner.jsx';
import Analysis from './pages/Analysis.jsx';
import Threats from './pages/Threats.jsx';
import ThreatDetail from './pages/ThreatDetail.jsx';
import Reports from './pages/Reports.jsx';
import Admin from './pages/Admin.jsx';

export default function App() {
  const [user, setUser] = useState(null);
  const [loading, setLoading] = useState(true);
  const navigate = useNavigate();

  useEffect(() => {
    api('/auth/me')
      .then((d) => setUser(d.user))
      .catch(() => setUser(null))
      .finally(() => setLoading(false));
  }, []);

  async function logout() {
    await api('/auth/logout', { method: 'POST' }).catch(() => {});
    setUser(null);
    navigate('/login');
  }

  if (loading) return <div className="center">Loading…</div>;

  const protectedPage = (element) =>
    user ? (
      <Layout user={user} onLogout={logout}>
        {element}
      </Layout>
    ) : (
      <Navigate to="/login" replace />
    );

  return (
    <>
      <InstallApp />
      <Routes>
        <Route path="/login" element={user ? <Navigate to="/" replace /> : <Auth mode="login" onAuth={setUser} />} />
        <Route path="/register" element={user ? <Navigate to="/" replace /> : <Auth mode="register" onAuth={setUser} />} />
        <Route path="/" element={protectedPage(<Dashboard />)} />
        <Route path="/scanner" element={protectedPage(<Scanner />)} />
        <Route path="/analysis" element={protectedPage(<Analysis />)} />
        <Route path="/threats" element={protectedPage(<Threats />)} />
        <Route path="/threats/:id" element={protectedPage(<ThreatDetail user={user} />)} />
        <Route path="/reports" element={protectedPage(<Reports />)} />
        <Route path="/admin" element={protectedPage(<Admin user={user} />)} />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </>
  );
}
