import { useState } from 'react';
import { api } from '../api/client';
import { usePageBackground } from '../hooks/usePageBackground';

// ─── Shared components ────────────────────────────────────────────────────────
function Panel({ title, subtitle, children }) {
  return (
    <div className="glass" style={{ padding: '1.75rem', display: 'flex', flexDirection: 'column', gap: '1.1rem' }}>
      <div>
        <h3 style={{ fontFamily: 'var(--font-display)', fontSize: '1rem', fontWeight: 700, marginBottom: '0.2rem' }}>{title}</h3>
        <p style={{ fontSize: '0.73rem', color: 'var(--text-muted)' }}>{subtitle}</p>
      </div>
      {children}
    </div>
  );
}

function Bar({ value, onChange, placeholder, type = 'text', onSubmit, loading, label }) {
  return (
    <form onSubmit={onSubmit} style={{ display: 'flex', gap: '0.6rem' }}>
      <input className="input" type={type} value={value} onChange={e => onChange(e.target.value)}
        placeholder={placeholder} required style={{ flex: 1 }} />
      <button className="btn btn-primary" disabled={loading} style={{ flexShrink: 0, minWidth: 88 }}>
        {loading ? '…' : label}
      </button>
    </form>
  );
}

function Err({ msg }) {
  return <div style={{ padding: '0.7rem 1rem', background: 'rgba(248,113,113,0.08)', border: '1px solid rgba(248,113,113,0.25)', borderRadius: 10, fontSize: '0.8rem', color: 'var(--threat-critical)' }}>{msg}</div>;
}

function Chip({ label, color = 'var(--accent)', bg }) {
  return <span style={{ display: 'inline-block', padding: '0.18rem 0.55rem', borderRadius: 999, fontSize: '0.68rem', fontWeight: 700, color, background: bg || `${color}18`, border: `1px solid ${color}33`, marginRight: 4, marginBottom: 4 }}>{label}</span>;
}

function Row({ k, v, mono, warn }) {
  return (
    <div style={{ display: 'flex', justifyContent: 'space-between', gap: '0.5rem', padding: '0.3rem 0', borderBottom: '1px solid rgba(255,255,255,0.04)' }}>
      <span style={{ fontSize: '0.75rem', color: 'var(--text-muted)', flexShrink: 0 }}>{k}</span>
      <span style={{ fontSize: '0.75rem', fontFamily: mono ? 'var(--font-mono)' : undefined, color: warn ? 'var(--threat-high)' : 'var(--text-secondary)', textAlign: 'right', wordBreak: 'break-all' }}>{v || '—'}</span>
    </div>
  );
}

function GradeArc({ grade }) {
  const map = { A: 0, B: 1, C: 2, D: 3, F: 4 };
  const colors = ['#34D399', '#86EFAC', '#FCD34D', '#FB923C', '#F87171'];
  const idx = map[grade] ?? 4;
  const pct = 1 - idx / 4;
  const r = 42, cx = 54, cy = 54, sweep = Math.PI * 1.5, sa = Math.PI * 1.25;
  const ea = sa + sweep * pct;
  const x1 = cx + r * Math.cos(sa), y1 = cy + r * Math.sin(sa);
  const x2 = cx + r * Math.cos(ea), y2 = cy + r * Math.sin(ea);
  const lg = sweep * pct > Math.PI ? 1 : 0;
  const col = colors[idx];
  return (
    <svg width={108} height={108} viewBox="0 0 108 108">
      <circle cx={cx} cy={cy} r={r} fill="none" stroke="rgba(255,255,255,0.05)" strokeWidth={8} />
      {pct > 0 && <path d={`M${x1},${y1} A${r},${r} 0 ${lg},1 ${x2},${y2}`} fill="none" stroke={col} strokeWidth={8} strokeLinecap="round" />}
      <text x={cx} y={cy + 2} textAnchor="middle" dominantBaseline="middle" fill={col} fontSize={28} fontWeight={700} fontFamily="var(--font-display)">{grade}</text>
      <text x={cx} y={cy + 20} textAnchor="middle" fill="var(--text-muted)" fontSize={10}>Grade</text>
    </svg>
  );
}

function BreachMeter({ count }) {
  const pct = Math.min(count / 10000, 1);
  const r = 38, cx = 46, cy = 46, sweep = 2 * Math.PI * 0.75, sa = Math.PI * 1.375;
  const ea = sa + sweep * pct;
  const x1 = cx + r * Math.cos(sa), y1 = cy + r * Math.sin(sa);
  const x2 = cx + r * Math.cos(ea), y2 = cy + r * Math.sin(ea);
  const lg = sweep * pct > Math.PI ? 1 : 0;
  const col = count === 0 ? '#34D399' : count < 10 ? '#FCD34D' : count < 500 ? '#FB923C' : '#F87171';
  const lbl = count === 0 ? 'Clean' : count < 10 ? 'Rare' : count < 500 ? 'Exposed' : 'Critical';
  return (
    <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', gap: '0.2rem' }}>
      <svg width={92} height={92} viewBox="0 0 92 92">
        <circle cx={cx} cy={cy} r={r} fill="none" stroke="rgba(255,255,255,0.05)" strokeWidth={7} />
        {pct > 0 && <path d={`M${x1},${y1} A${r},${r} 0 ${lg},1 ${x2},${y2}`} fill="none" stroke={col} strokeWidth={7} strokeLinecap="round" style={{ filter: `drop-shadow(0 0 6px ${col})` }} />}
        <text x={cx} y={cy} textAnchor="middle" dominantBaseline="middle" fill={col} fontSize={count > 9999 ? 11 : 15} fontWeight={700} fontFamily="var(--font-display)">{count > 9999 ? '10k+' : count.toLocaleString()}</text>
      </svg>
      <span style={{ fontSize: '0.68rem', fontWeight: 700, color: col }}>{lbl}</span>
    </div>
  );
}

function PortGrid({ openPorts }) {
  const RISKY = new Set([23, 445, 3389, 5900, 6379]);
  const all = [21,22,23,25,53,80,443,445,3306,3389,5432,5900,6379,8080,27017];
  const openSet = new Set(openPorts.map(p => p.port));
  return (
    <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.4rem' }}>
      {all.map(port => {
        const isOpen = openSet.has(port);
        const isRisky = RISKY.has(port);
        const info = openPorts.find(p => p.port === port);
        const col = isOpen ? (isRisky ? '#F87171' : '#34D399') : 'rgba(255,255,255,0.07)';
        return (
          <div key={port} title={isOpen ? `${port}: ${info?.service || 'open'}` : `${port}: closed`} style={{ width: 52, height: 44, borderRadius: 8, border: `1px solid ${col}`, background: isOpen ? `${col}18` : 'transparent', display: 'flex', flexDirection: 'column', alignItems: 'center', justifyContent: 'center', gap: 1, boxShadow: isOpen && isRisky ? `0 0 10px rgba(248,113,113,0.3)` : undefined }}>
            <span style={{ fontSize: '0.62rem', fontFamily: 'var(--font-mono)', color: isOpen ? col : 'var(--text-muted)', fontWeight: 700 }}>{port}</span>
            <span style={{ fontSize: '0.5rem', color: isOpen ? col : 'rgba(255,255,255,0.12)' }}>{isOpen ? (info?.service?.slice(0, 5) || 'open') : '—'}</span>
          </div>
        );
      })}
    </div>
  );
}

// ── 1. SSL / TLS ──────────────────────────────────────────────────────────────
function SslCheck() {
  const [host, setHost] = useState('');
  const [result, setResult] = useState(null);
  const [err, setErr] = useState('');
  const [loading, setLoading] = useState(false);

  function grade(r) {
    if (!r?.valid) return 'F';
    if (r.days_until_expiry < 0) return 'F';
    if (r.tls_version?.includes('1.3') && r.days_until_expiry > 30 && !r.cert_warnings?.length) return 'A';
    if (r.tls_version?.includes('1.2') && r.days_until_expiry > 30) return 'B';
    if (r.tls_version?.includes('1.2')) return 'C';
    if (r.cert_warnings?.length) return 'D';
    return 'C';
  }

  async function onSubmit(e) {
    e.preventDefault(); setErr(''); setResult(null); setLoading(true);
    try { setResult(await api.sslCheck(host.trim())); }
    catch (e) { setErr(e.message); } finally { setLoading(false); }
  }

  const g = result ? grade(result) : null;
  return (
    <Panel title="SSL / TLS Analysis" subtitle="OpenSSL live probe · Security headers · OWASP grade">
      <Bar value={host} onChange={setHost} placeholder="example.com" onSubmit={onSubmit} loading={loading} label="Inspect" />
      {err && <Err msg={err} />}
      {result && (result.valid === false ? <Err msg={result.error} /> : (
        <div style={{ display: 'flex', gap: '1.5rem', alignItems: 'flex-start' }}>
          <GradeArc grade={g} />
          <div style={{ flex: 1 }}>
            <div style={{ display: 'flex', flexWrap: 'wrap', marginBottom: '0.6rem' }}>
              <Chip label={result.tls_version} color="var(--accent)" />
              <Chip label={`${result.days_until_expiry}d left`} color={result.days_until_expiry < 30 ? '#FB923C' : '#34D399'} />
              <Chip label={result.cipher_suite?.split('_').slice(-1)[0]} color="var(--teal)" />
            </div>
            <Row k="Issuer" v={result.issuer} />
            <Row k="Subject" v={result.subject} mono />
            <Row k="Valid from" v={result.valid_from?.slice(0,10)} />
            <Row k="Expires" v={result.expires?.slice(0,10)} warn={result.days_until_expiry < 30} />
            {result.cert_warnings?.map((w, i) => <div key={i} style={{ fontSize: '0.75rem', color: '#FCD34D', marginTop: '0.25rem' }}>⚠ {w}</div>)}
            {result.security_headers && Object.keys(result.security_headers).length > 0 && (
              <div style={{ marginTop: '0.6rem', borderTop: '1px solid rgba(255,255,255,0.05)', paddingTop: '0.5rem' }}>
                <p style={{ fontSize: '0.68rem', color: 'var(--text-muted)', marginBottom: '0.3rem', textTransform: 'uppercase', letterSpacing: '0.06em' }}>Security Headers</p>
                {Object.keys(result.security_headers).map(h => <Chip key={h} label={h} color="#34D399" />)}
                {result.headers_missing?.map(h => <Chip key={h} label={`✕ ${h}`} color="#F87171" />)}
              </div>
            )}
          </div>
        </div>
      ))}
    </Panel>
  );
}

// ── 2. Password Breach ────────────────────────────────────────────────────────
function PasswordCheck() {
  const [pw, setPw] = useState('');
  const [result, setResult] = useState(null);
  const [err, setErr] = useState('');
  const [loading, setLoading] = useState(false);

  async function onSubmit(e) {
    e.preventDefault(); setErr(''); setResult(null); setLoading(true);
    try { setResult(await api.passwordExposureCheck(pw)); }
    catch (e) { setErr(e.message); } finally { setLoading(false); }
  }

  const s = result?.strength;
  const ratingColor = { 'very strong': '#34D399', strong: '#86EFAC', moderate: '#FCD34D', weak: '#FB923C', 'very weak': '#F87171' };

  return (
    <Panel title="Password Breach Check" subtitle="HaveIBeenPwned k-anonymity · Full password never transmitted">
      <Bar value={pw} onChange={setPw} placeholder="Enter password to check" type="password" onSubmit={onSubmit} loading={loading} label="Check" />
      {err && <Err msg={err} />}
      {result && (
        <div style={{ display: 'flex', gap: '1.5rem', alignItems: 'flex-start' }}>
          <BreachMeter count={result.times_seen} />
          <div style={{ flex: 1 }}>
            <p style={{ fontSize: '0.85rem', fontWeight: 600, marginBottom: '0.5rem', color: result.exposed ? '#F87171' : '#34D399' }}>
              {result.exposed ? `Found ${result.times_seen.toLocaleString()} times in breach databases` : 'Not found in any known breach'}
            </p>
            {s && (
              <>
                <div style={{ marginBottom: '0.4rem' }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '0.72rem', color: 'var(--text-muted)', marginBottom: '0.25rem' }}>
                    <span>Entropy</span><span style={{ color: ratingColor[s.rating] }}>{s.entropy_bits} bits</span>
                  </div>
                  <div style={{ height: 5, borderRadius: 999, background: 'rgba(255,255,255,0.06)' }}>
                    <div style={{ height: '100%', width: `${Math.min(s.entropy_bits / 100, 1) * 100}%`, borderRadius: 999, background: ratingColor[s.rating], transition: 'width 0.6s', boxShadow: `0 0 8px ${ratingColor[s.rating]}` }} />
                  </div>
                </div>
                <div style={{ display: 'flex', flexWrap: 'wrap' }}>
                  <Chip label={s.rating.toUpperCase()} color={ratingColor[s.rating]} />
                  <Chip label={`Crack: ${s.crack_time}`} color="var(--text-muted)" />
                  <Chip label={`${s.length} chars`} color="var(--accent)" />
                </div>
                {s.issues?.slice(0, 3).map((iss, i) => <p key={i} style={{ fontSize: '0.72rem', color: '#FCD34D', marginTop: '0.2rem' }}>⚠ {iss}</p>)}
              </>
            )}
            <p style={{ fontSize: '0.68rem', color: 'var(--text-muted)', marginTop: '0.4rem' }}>via {result.source}</p>
          </div>
        </div>
      )}
    </Panel>
  );
}

// ── 3. Email Security Audit (SPF/DKIM/DMARC) ─────────────────────────────────
function EmailSecurityAudit() {
  const [domain, setDomain] = useState('');
  const [result, setResult] = useState(null);
  const [err, setErr] = useState('');
  const [loading, setLoading] = useState(false);

  async function onSubmit(e) {
    e.preventDefault(); setErr(''); setResult(null); setLoading(true);
    try { setResult(await api.emailSecurityAudit(domain.trim())); }
    catch (e) { setErr(e.message); } finally { setLoading(false); }
  }

  const gradeColor = { A: '#34D399', B: '#86EFAC', C: '#FCD34D', D: '#FB923C', F: '#F87171' };

  return (
    <Panel title="Email Security Audit" subtitle="SPF · DKIM · DMARC · MX records via Google DoH — stops phishing & spoofing">
      <Bar value={domain} onChange={setDomain} placeholder="yourdomain.com" onSubmit={onSubmit} loading={loading} label="Audit" />
      {err && <Err msg={err} />}
      {result && (
        <div>
          <div style={{ display: 'flex', alignItems: 'center', gap: '1rem', padding: '0.75rem 1rem', borderRadius: 10, background: `${gradeColor[result.grade] || '#94A3B8'}10`, border: `1px solid ${gradeColor[result.grade] || '#94A3B8'}30`, marginBottom: '0.75rem' }}>
            <span style={{ fontFamily: 'var(--font-display)', fontSize: '2.2rem', fontWeight: 800, color: gradeColor[result.grade] }}>{result.grade}</span>
            <div>
              <p style={{ fontWeight: 600, fontSize: '0.85rem', color: gradeColor[result.grade] }}>{result.summary}</p>
              <p style={{ fontSize: '0.7rem', color: 'var(--text-muted)' }}>Score: {result.score}</p>
            </div>
          </div>

          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3,1fr)', gap: '0.5rem', marginBottom: '0.75rem' }}>
            {[
              { label: 'SPF', found: result.spf?.found, detail: result.spf?.records?.[0]?.policy },
              { label: 'DKIM', found: result.dkim?.found, detail: Object.keys(result.dkim?.selectors || {}).join(', ') || null },
              { label: 'DMARC', found: result.dmarc?.found, detail: result.dmarc?.records?.[0]?.policy },
            ].map(({ label, found, detail }) => (
              <div key={label} style={{ padding: '0.6rem', borderRadius: 8, textAlign: 'center', background: found ? 'rgba(52,211,153,0.08)' : 'rgba(248,113,113,0.08)', border: `1px solid ${found ? 'rgba(52,211,153,0.25)' : 'rgba(248,113,113,0.25)'}` }}>
                <p style={{ fontWeight: 700, fontSize: '0.85rem', color: found ? '#34D399' : '#F87171' }}>{label}</p>
                <p style={{ fontSize: '0.65rem', color: 'var(--text-muted)', marginTop: '0.15rem' }}>{found ? (detail || '✓ Found') : '✕ Missing'}</p>
              </div>
            ))}
          </div>

          {result.findings?.map((f, i) => (
            <div key={i} style={{ display: 'flex', gap: '0.4rem', marginBottom: '0.25rem', fontSize: '0.75rem', color: f.type === 'error' ? '#F87171' : '#FCD34D' }}>
              <span>{f.type === 'error' ? '🚨' : '⚠'}</span><span>[{f.label}] {f.msg}</span>
            </div>
          ))}

          {result.mx_records?.length > 0 && (
            <div style={{ marginTop: '0.5rem', borderTop: '1px solid rgba(255,255,255,0.05)', paddingTop: '0.5rem' }}>
              <p style={{ fontSize: '0.68rem', color: 'var(--text-muted)', marginBottom: '0.3rem', textTransform: 'uppercase', letterSpacing: '0.06em' }}>MX Records</p>
              {result.mx_records.slice(0, 4).map((mx, i) => <p key={i} style={{ fontSize: '0.72rem', fontFamily: 'var(--font-mono)', color: 'var(--text-secondary)', marginBottom: '0.15rem' }}>{mx}</p>)}
            </div>
          )}
        </div>
      )}
    </Panel>
  );
}

// ── 4. WHOIS / IP Intelligence ────────────────────────────────────────────────
function WhoisLookup() {
  const [query, setQuery] = useState('');
  const [result, setResult] = useState(null);
  const [err, setErr] = useState('');
  const [loading, setLoading] = useState(false);

  async function onSubmit(e) {
    e.preventDefault(); setErr(''); setResult(null); setLoading(true);
    try { setResult(await api.whoisLookup(query.trim())); }
    catch (e) { setErr(e.message); } finally { setLoading(false); }
  }

  return (
    <Panel title="WHOIS / IP Intelligence" subtitle="Domain registration · IP ownership · ASN · Proxy detection — for threat investigation">
      <Bar value={query} onChange={setQuery} placeholder="8.8.8.8 or suspicious-domain.com" onSubmit={onSubmit} loading={loading} label="Lookup" />
      {err && <Err msg={err} />}
      {result && (
        <div>
          <Chip label={result.type === 'ip' ? '🌐 IP Address' : '🔗 Domain'} color="var(--accent)" />
          {result.type === 'ip' ? (
            <>
              <Row k="Country" v={`${result.country} (${result.country_code})`} />
              <Row k="City / Region" v={result.city} />
              <Row k="ISP" v={result.isp} />
              <Row k="Organisation" v={result.organisation} />
              <Row k="ASN" v={result.asn} mono />
              <Row k="ASN Name" v={result.asn_name} />
              <Row k="Reverse DNS" v={result.reverse_dns} mono />
              <div style={{ marginTop: '0.5rem', display: 'flex', flexWrap: 'wrap' }}>
                {result.is_proxy && <Chip label="⚠ Proxy/VPN/Tor" color="#FB923C" />}
                {result.is_hosting && <Chip label="⚠ Datacenter/Hosting IP" color="#FCD34D" />}
                {result.is_mobile && <Chip label="Mobile network" color="var(--accent)" />}
                {!result.is_proxy && !result.is_hosting && <Chip label="✓ Residential IP" color="#34D399" />}
              </div>
            </>
          ) : (
            <>
              <Row k="Registrar" v={result.registrar} />
              <Row k="Created" v={result.created} />
              <Row k="Expires" v={result.expires} warn={result.expires <= '2026'} />
              <Row k="Last changed" v={result.last_changed} />
              {result.nameservers?.length > 0 && (
                <div style={{ marginTop: '0.4rem' }}>
                  <p style={{ fontSize: '0.68rem', color: 'var(--text-muted)', marginBottom: '0.25rem', textTransform: 'uppercase', letterSpacing: '0.06em' }}>Nameservers</p>
                  {result.nameservers.map((ns, i) => <p key={i} style={{ fontSize: '0.72rem', fontFamily: 'var(--font-mono)', color: 'var(--text-secondary)', marginBottom: '0.15rem' }}>{ns}</p>)}
                </div>
              )}
              {result.status?.length > 0 && (
                <div style={{ marginTop: '0.4rem', display: 'flex', flexWrap: 'wrap' }}>
                  {result.status.map((s, i) => <Chip key={i} label={s} color="var(--text-muted)" />)}
                </div>
              )}
            </>
          )}
          <p style={{ fontSize: '0.68rem', color: 'var(--text-muted)', marginTop: '0.4rem' }}>Source: {result.source}</p>
        </div>
      )}
    </Panel>
  );
}

// ── 5. Port Exposure Scan ─────────────────────────────────────────────────────
function PortScan() {
  const [result, setResult] = useState(null);
  const [err, setErr] = useState('');
  const [loading, setLoading] = useState(false);

  async function run() {
    setErr(''); setResult(null); setLoading(true);
    try { setResult(await api.localPortScan()); }
    catch (e) { setErr(e.message); } finally { setLoading(false); }
  }

  return (
    <Panel title="Network Port Exposure" subtitle="Backend host · 15 service ports · Raw socket probe · No external API">
      <button onClick={run} className="btn btn-primary" disabled={loading} style={{ alignSelf: 'flex-start' }}>
        {loading ? '▶ Scanning…' : '▶ Run Scan'}
      </button>
      {err && <Err msg={err} />}
      {result && (
        <div>
          <div style={{ display: 'flex', gap: '1.5rem', alignItems: 'center', marginBottom: '0.75rem' }}>
            <span style={{ fontFamily: 'var(--font-display)', fontSize: '2rem', fontWeight: 800, color: result.risky_ports_open?.length ? '#F87171' : '#34D399' }}>
              {result.open_ports?.length || 0}
            </span>
            <div>
              <p style={{ fontWeight: 600, fontSize: '0.85rem' }}>Open Ports</p>
              {result.risky_ports_open?.length > 0 && (
                <p style={{ fontSize: '0.73rem', color: '#F87171' }}>{result.risky_ports_open.length} high-risk (Telnet/SMB/RDP/VNC/Redis)</p>
              )}
            </div>
          </div>
          <PortGrid openPorts={result.open_ports || []} />
          <p style={{ fontSize: '0.68rem', color: 'var(--text-muted)', marginTop: '0.5rem' }}>Red glow = high-risk service · Green = standard service · Grey = closed</p>
        </div>
      )}
    </Panel>
  );
}

// ── Page ──────────────────────────────────────────────────────────────────────
export default function ServicesPage() {
  usePageBackground('services');
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '1.5rem', paddingTop: '0.5rem' }}>
      <div>
        <h1 style={{ fontFamily: 'var(--font-display)', fontSize: '1.5rem', fontWeight: 700 }}>Security Utilities</h1>
        <p className="text-muted" style={{ fontSize: '0.82rem', marginTop: '0.25rem' }}>
          Industry-grade security analysis tools — all free, no API keys required
        </p>
      </div>
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(380px, 1fr))', gap: '1.25rem' }}>
        <SslCheck />
        <PasswordCheck />
        <EmailSecurityAudit />
        <WhoisLookup />
        <PortScan />
      </div>
    </div>
  );
}
