import { NavLink, Outlet } from 'react-router-dom';
import { LayoutDashboard, Activity, ShieldBan, ShieldAlert, LogOut, Shield, Monitor, Users } from 'lucide-react';
import { useAuth } from '../context/AuthContext';

const navItems = [
  { to: '/dashboard',              label: 'Dashboard',        icon: LayoutDashboard, adminOnly: false, page: 'dashboard' },
  { to: '/dashboard/flows',        label: 'Live Traffic',     icon: Activity,        adminOnly: false, page: 'flows' },
  { to: '/dashboard/devices',      label: 'Devices',          icon: Monitor,         adminOnly: false, page: 'devices' },
  { to: '/dashboard/security',     label: 'IP Blocking',      icon: ShieldBan,       adminOnly: true,  page: null },
  { to: '/dashboard/threat-intel', label: 'Threat Intel',     icon: ShieldAlert,     adminOnly: false, page: 'threat_intel' },
  { to: '/dashboard/access',       label: 'User Access',      icon: Users,           adminOnly: true,  page: null },
];

export default function AppShell() {
  const { session, logout, isAdmin, canAccessPage } = useAuth();

  return (
    <div style={{ display: 'flex', minHeight: '100vh' }}>
      {/* ── Sidebar ───────────────────────────────────────────────────── */}
      <aside
        className="glass-strong"
        style={{
          width: 228,
          flexShrink: 0,
          margin: '1rem',
          borderRadius: 'var(--radius-lg)',
          padding: '1.25rem 0.875rem',
          display: 'flex',
          flexDirection: 'column',
          position: 'sticky',
          top: '1rem',
          height: 'calc(100vh - 2rem)',
          borderRight: '1px solid var(--glass-border-lit)',
        }}
      >
        {/* Logo */}
        <div style={{ display: 'flex', alignItems: 'center', gap: '0.6rem', padding: '0.25rem 0.5rem 1.5rem' }}>
          <div style={{
            width: 32, height: 32, borderRadius: 8,
            background: 'linear-gradient(135deg, var(--accent), var(--accent-dark))',
            display: 'flex', alignItems: 'center', justifyContent: 'center',
            boxShadow: '0 4px 14px var(--accent-glow)',
          }}>
            <Shield size={16} color="#fff" strokeWidth={2.5} />
          </div>
          <div>
            <p style={{ fontFamily: 'var(--font-display)', fontWeight: 700, fontSize: '0.95rem', lineHeight: 1 }}>
              WillSentinel
            </p>
            <p style={{ fontSize: '0.62rem', color: 'var(--text-muted)', letterSpacing: '0.06em', marginTop: 2 }}>
              NETWORK MONITOR
            </p>
          </div>
        </div>

        {/* Live indicator */}
        <div style={{
          display: 'flex', alignItems: 'center', gap: '0.4rem',
          padding: '0.4rem 0.75rem', marginBottom: '0.75rem',
          background: 'rgba(45,212,191,0.06)',
          border: '1px solid rgba(45,212,191,0.15)',
          borderRadius: 8,
        }}>
          <span style={{
            width: 6, height: 6, borderRadius: '50%',
            background: 'var(--teal)',
            boxShadow: '0 0 6px var(--teal)',
            animation: 'pulse-live 2s infinite',
          }} />
          <span style={{ fontSize: '0.72rem', color: 'var(--teal)', fontWeight: 600, letterSpacing: '0.05em' }}>
            LIVE
          </span>
          <style>{`@keyframes pulse-live { 0%,100%{opacity:1}50%{opacity:0.4} }`}</style>
        </div>

        {/* Nav */}
        <nav style={{ display: 'flex', flexDirection: 'column', gap: '0.15rem', flex: 1 }}>
          {navItems
            .filter(item => item.adminOnly ? isAdmin : canAccessPage(item.page))
            .map(({ to, label, icon: Icon }) => (
              <NavLink
                key={to}
                to={to}
                end={to === '/dashboard'}
                style={({ isActive }) => ({
                  display: 'flex',
                  alignItems: 'center',
                  gap: '0.65rem',
                  padding: '0.6rem 0.75rem',
                  borderRadius: 9,
                  textDecoration: 'none',
                  fontSize: '0.85rem',
                  fontWeight: isActive ? 600 : 500,
                  color: isActive ? 'var(--accent)' : 'var(--text-muted)',
                  background: isActive ? 'rgba(56,189,248,0.08)' : 'transparent',
                  borderLeft: isActive ? '2px solid var(--accent)' : '2px solid transparent',
                  transition: 'all 0.15s ease',
                  paddingLeft: isActive ? 'calc(0.75rem - 2px)' : '0.75rem',
                })}
                onMouseEnter={e => {
                  if (!e.currentTarget.style.color.includes('var(--accent)')) {
                    e.currentTarget.style.color = 'var(--text-secondary)';
                    e.currentTarget.style.background = 'rgba(255,255,255,0.04)';
                  }
                }}
                onMouseLeave={e => {
                  if (!e.currentTarget.style.borderLeft.includes('var(--accent)')) {
                    e.currentTarget.style.color = 'var(--text-muted)';
                    e.currentTarget.style.background = 'transparent';
                  }
                }}
              >
                <Icon size={16} strokeWidth={isAdmin ? 2 : 1.75} />
                {label}
              </NavLink>
            ))}
        </nav>

        {/* User footer */}
        <div style={{ borderTop: '1px solid var(--glass-border)', paddingTop: '1rem', marginTop: '0.5rem' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.6rem', padding: '0 0.25rem', marginBottom: '0.75rem' }}>
            <div style={{
              width: 28, height: 28, borderRadius: '50%',
              background: 'linear-gradient(135deg, rgba(56,189,248,0.3), rgba(45,212,191,0.2))',
              border: '1px solid var(--glass-border-lit)',
              display: 'flex', alignItems: 'center', justifyContent: 'center',
              fontSize: '0.7rem', fontWeight: 700, color: 'var(--accent)',
            }}>
              {session?.displayName?.[0]?.toUpperCase() || 'A'}
            </div>
            <div>
              <p style={{ fontSize: '0.8rem', fontWeight: 600, lineHeight: 1.2 }}>{session?.displayName}</p>
              <p style={{ fontSize: '0.65rem', color: 'var(--text-muted)', textTransform: 'uppercase', letterSpacing: '0.05em' }}>
                {session?.role}
              </p>
            </div>
          </div>
          <button onClick={logout} className="btn btn-glass" style={{ width: '100%', justifyContent: 'center', fontSize: '0.8rem', padding: '0.5rem 1rem' }}>
            <LogOut size={14} /> Sign out
          </button>
        </div>
      </aside>

      <main style={{ flex: 1, padding: '1.5rem 1.5rem 1.5rem 0', minWidth: 0, overflowX: 'hidden' }}>
        <Outlet />
      </main>
    </div>
  );
}
