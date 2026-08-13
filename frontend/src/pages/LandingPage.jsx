import { useNavigate } from 'react-router-dom';
import { usePageBackground } from '../hooks/usePageBackground';

const FEATURES = [
  { icon: '⚡', title: 'Real-Time Monitoring', desc: 'Every connection on every device, scored and surfaced in under a second. WebSocket-driven live updates — no page refresh needed.' },
  { icon: '🧠', title: 'Hybrid AI Detection', desc: 'Rule engine catches known threats by name. Isolation Forest ML learns your network\'s baseline and flags statistical anomalies rules haven\'t seen.' },
  { icon: '🔒', title: 'One-Click Enforcement', desc: 'Block an IP with a single click. Pushes real OS firewall rules (netsh / iptables) — not a simulated block, an actual dropped connection.' },
  { icon: '🌐', title: 'LAN-Wide Discovery', desc: 'Collector scans the entire subnet via ARP + TCP sweep. Discovers all connected devices, resolves hostnames, maps open services.' },
  { icon: '🛡', title: 'Device Isolation & Recovery', desc: 'Isolate a compromised device from the network, run automated attack diagnostics across 10 pattern detectors, then recover with a guided checklist.' },
  { icon: '🔍', title: 'Security Utilities', desc: 'SSL/TLS grade analysis, SPF/DKIM/DMARC email audit, full DNS intelligence, password breach check (HIBP), and network port exposure scan.' },
];

const STATS = [
  { value: '10', label: 'Attack Patterns', sub: 'Predefined detectors' },
  { value: '24h', label: 'Token Lifetime', sub: 'JWT with instant revoke' },
  { value: '500', label: 'Flows/Batch', sub: 'Gzip compressed' },
  { value: '0', label: 'Licences Required', sub: 'Fully open source' },
];

export default function LandingPage() {
  usePageBackground('landing');
  const nav = useNavigate();

  return (
    <div style={{ minHeight: '100vh', display: 'flex', flexDirection: 'column' }}>

      {/* Nav */}
      <nav style={{
        display: 'flex', justifyContent: 'space-between', alignItems: 'center',
        padding: '1.2rem 3rem',
        background: 'rgba(4,11,24,0.7)',
        backdropFilter: 'blur(16px)',
        borderBottom: '1px solid rgba(255,255,255,0.06)',
        position: 'sticky', top: 0, zIndex: 100,
      }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: '0.65rem' }}>
          <svg width={28} height={28} viewBox="0 0 28 28">
            <polygon points="14,2 26,8 26,20 14,26 2,20 2,8" fill="none" stroke="#38BDF8" strokeWidth={2} />
            <polygon points="14,7 21,11 21,17 14,21 7,17 7,11" fill="rgba(56,189,248,0.15)" stroke="#38BDF8" strokeWidth={1} />
            <circle cx={14} cy={14} r={3} fill="#38BDF8" />
          </svg>
          <span style={{ fontFamily: 'var(--font-display)', fontWeight: 700, fontSize: '1.1rem', color: '#EFF6FF', letterSpacing: '-0.02em' }}>
            WillSentinel
          </span>
        </div>
        <div style={{ display: 'flex', gap: '1rem' }}>
          <button onClick={() => nav('/dashboard')} style={{
            padding: '0.5rem 1.4rem', borderRadius: 999,
            background: 'rgba(56,189,248,0.1)', border: '1px solid rgba(56,189,248,0.3)',
            color: '#38BDF8', fontFamily: 'var(--font-body)', fontSize: '0.85rem',
            fontWeight: 600, cursor: 'pointer',
          }}>
            Sign In
          </button>
        </div>
      </nav>

      {/* Hero */}
      <section style={{
        flex: 1, display: 'flex', flexDirection: 'column', alignItems: 'center', justifyContent: 'center',
        textAlign: 'center', padding: '5rem 2rem 4rem',
        background: 'linear-gradient(to bottom, rgba(4,11,24,0.5) 0%, rgba(4,11,24,0.85) 100%)',
      }}>
        <div style={{
          display: 'inline-flex', alignItems: 'center', gap: '0.5rem',
          padding: '0.35rem 1rem', borderRadius: 999, marginBottom: '2rem',
          background: 'rgba(56,189,248,0.1)', border: '1px solid rgba(56,189,248,0.25)',
        }}>
          <span style={{ width: 7, height: 7, borderRadius: '50%', background: '#38BDF8', display: 'inline-block', boxShadow: '0 0 8px #38BDF8' }} />
          <span style={{ fontSize: '0.75rem', fontWeight: 600, color: '#38BDF8', letterSpacing: '0.08em', textTransform: 'uppercase' }}>
            Network Security · Open Source · No Licences
          </span>
        </div>

        <h1 style={{
          fontFamily: 'var(--font-display)', fontWeight: 800,
          fontSize: 'clamp(2.4rem, 5vw, 4rem)', lineHeight: 1.1,
          color: '#EFF6FF', marginBottom: '1.5rem', maxWidth: 800,
          letterSpacing: '-0.03em',
        }}>
          Network Security Monitoring<br />
          <span style={{ color: '#38BDF8' }}>Built for Real Organisations</span>
        </h1>

        <p style={{
          fontSize: 'clamp(1rem, 2vw, 1.2rem)', color: 'var(--text-muted)',
          maxWidth: 640, lineHeight: 1.7, marginBottom: '2.5rem',
        }}>
          Real-time threat detection, device isolation, attack diagnostics, and one-click enforcement —
          all from a single dashboard. No cloud subscriptions. No per-seat licensing. No black boxes.
        </p>

        <div style={{ display: 'flex', gap: '1rem', flexWrap: 'wrap', justifyContent: 'center' }}>
          <button onClick={() => nav('/dashboard')} style={{
            padding: '0.85rem 2.4rem', borderRadius: 999,
            background: 'linear-gradient(135deg, #0284C7, #38BDF8)',
            border: 'none', color: '#fff',
            fontFamily: 'var(--font-display)', fontWeight: 700, fontSize: '0.95rem',
            cursor: 'pointer', boxShadow: '0 0 32px rgba(56,189,248,0.35)',
            letterSpacing: '-0.01em',
          }}>
            Launch Dashboard →
          </button>
          <button onClick={() => document.getElementById('features')?.scrollIntoView({behavior:'smooth'})} style={{
            padding: '0.85rem 2.4rem', borderRadius: 999,
            background: 'rgba(255,255,255,0.05)', border: '1px solid rgba(255,255,255,0.12)',
            color: '#93C5FD', fontFamily: 'var(--font-body)', fontWeight: 600, fontSize: '0.9rem',
            cursor: 'pointer',
          }}>
            See Features
          </button>
        </div>

        {/* Stats row */}
        <div style={{ display: 'flex', gap: '2.5rem', marginTop: '4rem', flexWrap: 'wrap', justifyContent: 'center' }}>
          {STATS.map(s => (
            <div key={s.value} style={{ textAlign: 'center' }}>
              <p style={{ fontFamily: 'var(--font-display)', fontSize: '2rem', fontWeight: 800, color: '#38BDF8', lineHeight: 1 }}>{s.value}</p>
              <p style={{ fontSize: '0.78rem', fontWeight: 600, color: '#EFF6FF', marginTop: '0.2rem' }}>{s.label}</p>
              <p style={{ fontSize: '0.68rem', color: 'var(--text-muted)' }}>{s.sub}</p>
            </div>
          ))}
        </div>
      </section>

      {/* Features */}
      <section id="features" style={{ padding: '5rem 3rem', background: 'rgba(4,11,24,0.9)' }}>
        <div style={{ maxWidth: 1100, margin: '0 auto' }}>
          <h2 style={{ fontFamily: 'var(--font-display)', fontSize: '1.8rem', fontWeight: 700, color: '#EFF6FF', textAlign: 'center', marginBottom: '0.75rem' }}>
            Everything You Need. Nothing You Don't.
          </h2>
          <p style={{ color: 'var(--text-muted)', textAlign: 'center', fontSize: '0.9rem', marginBottom: '3rem' }}>
            Designed for 20–50 device organisations that need enterprise-grade monitoring without enterprise-grade complexity.
          </p>
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(300px, 1fr))', gap: '1.25rem' }}>
            {FEATURES.map(f => (
              <div key={f.title} style={{
                padding: '1.5rem',
                background: 'rgba(56,189,248,0.04)',
                border: '1px solid rgba(56,189,248,0.1)',
                borderRadius: 16,
                backdropFilter: 'blur(12px)',
                transition: 'border-color 0.2s, transform 0.2s',
              }}
                onMouseEnter={e => { e.currentTarget.style.borderColor='rgba(56,189,248,0.35)'; e.currentTarget.style.transform='translateY(-2px)'; }}
                onMouseLeave={e => { e.currentTarget.style.borderColor='rgba(56,189,248,0.1)'; e.currentTarget.style.transform='none'; }}
              >
                <span style={{ fontSize: '1.6rem', display: 'block', marginBottom: '0.75rem' }}>{f.icon}</span>
                <h3 style={{ fontFamily: 'var(--font-display)', fontWeight: 700, fontSize: '0.95rem', color: '#EFF6FF', marginBottom: '0.5rem' }}>{f.title}</h3>
                <p style={{ fontSize: '0.82rem', color: 'var(--text-muted)', lineHeight: 1.65 }}>{f.desc}</p>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* Architecture strip */}
      <section style={{ padding: '3.5rem 3rem', background: 'rgba(7,20,38,0.95)', borderTop: '1px solid rgba(255,255,255,0.05)' }}>
        <div style={{ maxWidth: 900, margin: '0 auto', textAlign: 'center' }}>
          <h2 style={{ fontFamily: 'var(--font-display)', fontSize: '1.4rem', fontWeight: 700, color: '#EFF6FF', marginBottom: '2rem' }}>
            Three Components. One Deployment.
          </h2>
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'center', gap: '0.75rem', flexWrap: 'wrap' }}>
            {[
              { label: 'Collector', tech: 'Python + psutil', desc: 'Runs on each device' },
              { arrow: true },
              { label: 'Backend', tech: 'FastAPI + ML', desc: 'Scores & stores flows' },
              { arrow: true },
              { label: 'Dashboard', tech: 'React + Vite', desc: 'Real-time UI' },
            ].map((item, i) => item.arrow ? (
              <span key={i} style={{ color: '#38BDF8', fontSize: '1.4rem', flexShrink: 0 }}>→</span>
            ) : (
              <div key={item.label} style={{
                padding: '1rem 1.5rem', borderRadius: 12,
                background: 'rgba(56,189,248,0.06)', border: '1px solid rgba(56,189,248,0.18)',
                minWidth: 160,
              }}>
                <p style={{ fontFamily: 'var(--font-display)', fontWeight: 700, fontSize: '0.9rem', color: '#38BDF8' }}>{item.label}</p>
                <p style={{ fontSize: '0.72rem', color: '#EFF6FF', fontWeight: 600, margin: '0.2rem 0' }}>{item.tech}</p>
                <p style={{ fontSize: '0.68rem', color: 'var(--text-muted)' }}>{item.desc}</p>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* CTA */}
      <section style={{ padding: '4rem 2rem', textAlign: 'center', background: 'rgba(4,11,24,0.95)' }}>
        <h2 style={{ fontFamily: 'var(--font-display)', fontSize: '1.6rem', fontWeight: 800, color: '#EFF6FF', marginBottom: '0.75rem' }}>
          Ready to see what's on your network?
        </h2>
        <p style={{ color: 'var(--text-muted)', fontSize: '0.9rem', marginBottom: '2rem' }}>
          Default login: <code style={{ color: '#38BDF8', background: 'rgba(56,189,248,0.1)', padding: '0.2rem 0.5rem', borderRadius: 6 }}>admin / change-me-now</code>
        </p>
        <button onClick={() => nav('/dashboard')} style={{
          padding: '0.9rem 2.8rem', borderRadius: 999,
          background: 'linear-gradient(135deg, #0284C7, #38BDF8)',
          border: 'none', color: '#fff',
          fontFamily: 'var(--font-display)', fontWeight: 700, fontSize: '1rem',
          cursor: 'pointer', boxShadow: '0 0 40px rgba(56,189,248,0.4)',
        }}>
          Open Dashboard →
        </button>
      </section>

      {/* Footer */}
      <footer style={{ padding: '1.5rem', textAlign: 'center', borderTop: '1px solid rgba(255,255,255,0.05)', background: 'rgba(4,11,24,1)' }}>
        <p style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>
          WillSentinel · Open Source · Version 1.0 · July 2026 · No warranties expressed or implied.
        </p>
      </footer>
    </div>
  );
}
