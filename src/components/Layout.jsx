import { NavLink } from 'react-router-dom';

const links = [
  { to: '/', label: 'Dashboard', end: true },
  { to: '/scanner', label: 'Website scanner' },
  { to: '/analysis', label: 'Analysis' },
  { to: '/threats', label: 'Threats' },
  { to: '/reports', label: 'Reports' },
];

export default function Layout({ user, onLogout, children }) {
  const canAdmin = user.role === 'owner' || user.role === 'admin';

  return (
    <div className="shell">
      <aside className="sidebar">
        <div className="brand">42GUARD</div>
        <nav>
          {links.map((l) => (
            <NavLink key={l.to} to={l.to} end={l.end}>
              {l.label}
            </NavLink>
          ))}
          {canAdmin && <NavLink to="/admin">Administration</NavLink>}
        </nav>
        <div className="userbox">
          <span>{user.name || user.email}</span>
          <small>{user.role}</small>
          <button className="btn ghost" onClick={onLogout}>
            Sign out
          </button>
        </div>
      </aside>
      <main className="content">{children}</main>
    </div>
  );
}
