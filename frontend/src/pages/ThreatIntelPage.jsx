import { useState, useEffect, useCallback } from 'react';
import { ShieldAlert, Globe, Server, Wifi, Lock, Unlock, RefreshCw, ChevronRight, X } from 'lucide-react';
import { api } from '../api/client';
import { usePageBackground } from '../hooks/usePageBackground';

const LEVEL_COLOR = {
  critical: 'var(--threat-critical)',
  high:     'var(--threat-high)',
  medium:   'var(--threat-medium)',
  low:      'var(--threat-low)',
  none:     'var(--threat-none)',
};

const FLAG_ICONS = { 'Proxy/VPN/Tor': '🔒', 'Datacenter/Hosting': '🏢' };

function LevelBadge({ level }) {
  return (
    <span style={{
      padding: '0.15rem 0.5rem', borderRadius: 999, fontSize: '0.65rem',
      fontWeight: 700, letterSpacing: '0.05em', textTransform: 'uppercase',
      color: LEVEL_COLOR[level] || 'var(--text-muted)',
      background: `${LEVEL_COLOR[level] || 'var(--text-muted)'}18`,
      border: `1px solid ${LEVEL_COLOR[level] || 'var(--text-muted)'}35`,
    }}>{level}</span>
  );
}

function Chip({ label, color = 'var(--text-muted)' }) {
  return (
    <span style={{ display: 'inline-block', padding: '0.15rem 0.45rem', borderRadius: 6, fontSize: '0.65rem', fontWeight: 600, color, background: `${color}15`, border: `1px solid ${color}30`, marginRight: 3, marginBottom: 3 }}>
      {label}
    </span>
  );
}

// ── IP Detail Drawer ──────────────────────────────────────────────────────────
function IpDrawer({ ip, onClose, onBlock, onUnblock }) {
  const [detail, setDetail] = useState(null);
  const [loading, setLoading] = useState(true);
  const [blocking, setBlocking] = useState(false);

  useEffect(() => {
    api.getThreatIpDetail(ip)
      .then(setDetail)
      .catch(() => {})
      .finally(() => setLoading(false));
  }, [ip]);

  async function handleBlock() {
    setBlocking(true);
    try {
      await api.blockIp(ip, 'Blocked via Threat Intelligence');
      onBlock(ip);
      if (detail) setDetail({ ...detail, is_blocked: true });
    } catch (e) { alert(e.message); }
    finally { setBlocking(false); }
  }

  async function handleUnblock() {
    setBlocking(true);
    try {
      await api.unblockIp(ip);
      onUnblock(ip);
      if (detail) setDetail({ ...detail, is_blocked: false });
    } catch (e) { alert(e.message); }
    finally { setBlocking(false); }
  }

  const rep = detail?.reputation || {};

  return (
    <div onClick={onClose} style={{ position: 'fixed', inset: 0, background: 'rgba(0,0,0,0.65)', backdropFilter: 'blur(4px)', display: 'flex', justifyContent: 'flex-end', zIndex: 100 }}>
      <div onClick={e => e.stopPropagation()} className="glass" style={{ width: 520, maxWidth: '94vw', height: '100%', padding: '1.75rem', borderRadius: 0, borderLeft: '1px solid var(--glass-border)', overflowY: 'auto' }}>

        {/* Header */}
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', marginBottom: '1.25rem' }}>
          <div>
            <h2 style={{ fontFamily: 'var(--font-display)', fontSize: '1.1rem', fontWeight: 700, fontFamily: 'var(--font-mono)' }}>{ip}</h2>
            <p className="text-muted" style={{ fontSize: '0.75rem', marginTop: '0.2rem' }}>Threat Intelligence Deep-Dive</p>
          </div>
          <button onClick={onClose} className="btn btn-glass" style={{ padding: '0.4rem' }}><X size={16} /></button>
        </div>

        {loading && <p className="text-muted">Loading…</p>}

        {detail && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>

            {/* Status bar */}
            <div style={{ display: 'flex', gap: '0.5rem', alignItems: 'center', flexWrap: 'wrap' }}>
              <LevelBadge level={detail.highest_level} />
              {detail.is_blocked
                ? <Chip label="🛡 BLOCKED" color="var(--threat-none)" />
                : <Chip label="Not blocked" color="var(--text-muted)" />}
              {detail.flags?.filter(Boolean).map(f => <Chip key={f} label={FLAG_ICONS[f] + ' ' + f} color="var(--threat-high)" />)}
            </div>

            {/* Stats */}
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3,1fr)', gap: '0.5rem' }}>
              {[
                { label: 'Total Flows', val: detail.total_flows },
                { label: 'Devices', val: detail.devices?.length },
                { label: 'Ports Used', val: detail.ports_used?.length },
              ].map(({ label, val }) => (
                <div key={label} style={{ textAlign: 'center', padding: '0.65rem', borderRadius: 10, background: 'rgba(255,255,255,0.03)', border: '1px solid var(--glass-border)' }}>
                  <p style={{ fontFamily: 'var(--font-display)', fontSize: '1.4rem', fontWeight: 800, color: 'var(--accent)' }}>{val}</p>
                  <p style={{ fontSize: '0.68rem', color: 'var(--text-muted)', textTransform: 'uppercase', letterSpacing: '0.05em' }}>{label}</p>
                </div>
              ))}
            </div>

            {/* Reputation */}
            <div style={{ padding: '1rem', borderRadius: 10, background: 'rgba(255,255,255,0.025)', border: '1px solid var(--glass-border)' }}>
              <p style={{ fontSize: '0.7rem', color: 'var(--accent)', letterSpacing: '0.07em', textTransform: 'uppercase', fontWeight: 600, marginBottom: '0.6rem' }}>IP Reputation</p>
              {[
                ['Country', rep.country ? `${rep.country} (${rep.countryCode})` : null],
                ['City', rep.city],
                ['ISP', rep.isp],
                ['Organisation', rep.org],
                ['ASN', rep.as],
                ['Reverse DNS', rep.reverse],
              ].map(([k, v]) => v ? (
                <div key={k} style={{ display: 'flex', justifyContent: 'space-between', fontSize: '0.75rem', padding: '0.25rem 0', borderBottom: '1px solid rgba(255,255,255,0.04)' }}>
                  <span className="text-muted">{k}</span>
                  <span style={{ fontFamily: k === 'ASN' || k === 'Reverse DNS' ? 'var(--font-mono)' : undefined, color: 'var(--text-secondary)', textAlign: 'right', maxWidth: '60%', wordBreak: 'break-all' }}>{v}</span>
                </div>
              ) : null)}
            </div>

            {/* Devices involved */}
            {detail.devices?.length > 0 && (
              <div>
                <p style={{ fontSize: '0.7rem', color: 'var(--text-muted)', textTransform: 'uppercase', letterSpacing: '0.06em', marginBottom: '0.4rem' }}>Devices That Contacted This IP</p>
                {detail.devices.map(d => <Chip key={d} label={d} color="var(--accent)" />)}
              </div>
            )}

            {/* Ports */}
            {detail.ports_used?.length > 0 && (
              <div>
                <p style={{ fontSize: '0.7rem', color: 'var(--text-muted)', textTransform: 'uppercase', letterSpacing: '0.06em', marginBottom: '0.4rem' }}>Ports Used</p>
                {detail.ports_used.map(p => <Chip key={p} label={String(p)} color="var(--teal)" />)}
              </div>
            )}

            {/* Timeline */}
            {detail.timeline?.length > 0 && (
              <div>
                <p style={{ fontSize: '0.7rem', color: 'var(--text-muted)', textTransform: 'uppercase', letterSpacing: '0.06em', marginBottom: '0.5rem' }}>Connection Timeline (last {detail.timeline.length})</p>
                <div style={{ maxHeight: 200, overflowY: 'auto', display: 'flex', flexDirection: 'column', gap: '0.3rem' }}>
                  {detail.timeline.slice(0, 30).map((t, i) => (
                    <div key={i} style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', padding: '0.3rem 0.6rem', borderRadius: 6, background: 'rgba(255,255,255,0.025)', fontSize: '0.72rem' }}>
                      <span className="text-muted">{new Date(t.ts).toLocaleTimeString()}</span>
                      <span style={{ fontFamily: 'var(--font-mono)', color: 'var(--text-secondary)' }}>{t.device} :{t.port}</span>
                      <LevelBadge level={t.threat_level} />
                    </div>
                  ))}
                </div>
              </div>
            )}

            {/* Actions */}
            <div style={{ display: 'flex', gap: '0.75rem', paddingTop: '0.5rem', borderTop: '1px solid var(--glass-border)' }}>
              {!detail.is_blocked ? (
                <button onClick={handleBlock} disabled={blocking} className="btn" style={{ flex: 1, background: 'rgba(248,113,113,0.1)', border: '1px solid rgba(248,113,113,0.3)', color: 'var(--threat-critical)', fontWeight: 600, display: 'flex', alignItems: 'center', justifyContent: 'center', gap: '0.4rem' }}>
                  <Lock size={14} />{blocking ? 'Blocking…' : 'Block IP'}
                </button>
              ) : (
                <button onClick={handleUnblock} disabled={blocking} className="btn" style={{ flex: 1, background: 'rgba(52,211,153,0.1)', border: '1px solid rgba(52,211,153,0.3)', color: 'var(--threat-none)', fontWeight: 600, display: 'flex', alignItems: 'center', justifyContent: 'center', gap: '0.4rem' }}>
                  <Unlock size={14} />{blocking ? 'Unblocking…' : 'Unblock IP'}
                </button>
              )}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}

// ── Main Page ─────────────────────────────────────────────────────────────────
export default function ThreatIntelPage() {
  usePageBackground('security');
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [hours, setHours] = useState(24);
  const [selected, setSelected] = useState(null);

  const load = useCallback(async () => {
    setLoading(true);
    try { setData(await api.getFlaggedIps(hours)); }
    catch (e) { console.error(e); }
    finally { setLoading(false); }
  }, [hours]);

  useEffect(() => { load(); }, [load]);

  function handleBlock(ip) {
    setData(prev => prev ? { ...prev, flagged_ips: prev.flagged_ips.map(e => e.ip === ip ? { ...e, is_blocked: true } : e) } : prev);
  }
  function handleUnblock(ip) {
    setData(prev => prev ? { ...prev, flagged_ips: prev.flagged_ips.map(e => e.ip === ip ? { ...e, is_blocked: false } : e) } : prev);
  }

  const ips = data?.flagged_ips || [];

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '1.25rem' }}>
      {/* Header */}
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', flexWrap: 'wrap', gap: '0.75rem' }}>
        <div>
          <h1 style={{ fontFamily: 'var(--font-display)', fontSize: '1.5rem', fontWeight: 700 }}>Threat Intelligence</h1>
          <p className="text-muted" style={{ fontSize: '0.82rem', marginTop: '0.25rem' }}>
            Flagged IPs from your live flow data — enriched with geo, ASN, and reputation
          </p>
        </div>
        <div style={{ display: 'flex', gap: '0.5rem', alignItems: 'center' }}>
          {[6, 24, 72].map(h => (
            <button key={h} onClick={() => setHours(h)} className="btn" style={{
              fontSize: '0.78rem', padding: '0.4rem 0.8rem',
              background: hours === h ? 'var(--accent)' : 'rgba(255,255,255,0.05)',
              color: hours === h ? '#000' : 'var(--text-secondary)',
              border: `1px solid ${hours === h ? 'var(--accent)' : 'rgba(255,255,255,0.1)'}`,
              fontWeight: hours === h ? 700 : 400,
            }}>{h}h</button>
          ))}
          <button onClick={load} className="btn btn-glass" style={{ padding: '0.4rem 0.6rem' }} disabled={loading}>
            <RefreshCw size={14} style={{ animation: loading ? 'spin 1s linear infinite' : 'none' }} />
            <style>{`@keyframes spin{to{transform:rotate(360deg)}}`}</style>
          </button>
        </div>
      </div>

      {/* Summary bar */}
      {data && (
        <div style={{ display: 'flex', gap: '1rem', flexWrap: 'wrap' }}>
          {[
            { label: 'Flagged IPs', val: data.total, color: 'var(--threat-high)' },
            { label: 'Critical', val: ips.filter(i => i.highest_level === 'critical').length, color: 'var(--threat-critical)' },
            { label: 'High', val: ips.filter(i => i.highest_level === 'high').length, color: 'var(--threat-high)' },
            { label: 'Already Blocked', val: ips.filter(i => i.is_blocked).length, color: 'var(--threat-none)' },
            { label: 'Proxy/VPN/Tor', val: ips.filter(i => i.is_proxy).length, color: 'var(--threat-medium)' },
          ].map(({ label, val, color }) => (
            <div key={label} className="glass" style={{ padding: '0.75rem 1.1rem', textAlign: 'center', minWidth: 100 }}>
              <p style={{ fontFamily: 'var(--font-display)', fontSize: '1.5rem', fontWeight: 800, color, lineHeight: 1 }}>{val}</p>
              <p style={{ fontSize: '0.68rem', color: 'var(--text-muted)', textTransform: 'uppercase', letterSpacing: '0.05em', marginTop: '0.2rem' }}>{label}</p>
            </div>
          ))}
        </div>
      )}

      {/* IP Table */}
      {loading && <p className="text-muted" style={{ padding: '2rem', textAlign: 'center' }}>Analysing flow data…</p>}

      {!loading && ips.length === 0 && (
        <div className="glass" style={{ padding: '3rem', textAlign: 'center' }}>
          <ShieldAlert size={32} style={{ color: 'var(--text-muted)', margin: '0 auto 1rem' }} />
          <p style={{ fontWeight: 600 }}>No flagged IPs in the last {hours} hours</p>
          <p className="text-muted" style={{ fontSize: '0.82rem', marginTop: '0.4rem' }}>
            Either your network is clean or no flows have been ingested yet.
          </p>
        </div>
      )}

      {ips.length > 0 && (
        <div className="glass" style={{ overflow: 'hidden' }}>
          {/* Table header */}
          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1.5fr 1fr 80px 80px 60px 36px', gap: '0.5rem', padding: '0.6rem 1rem', borderBottom: '1px solid var(--glass-border)', fontSize: '0.68rem', color: 'var(--text-muted)', textTransform: 'uppercase', letterSpacing: '0.06em', fontWeight: 600 }}>
            <span>IP Address</span>
            <span>Organisation / ASN</span>
            <span>Country</span>
            <span>Level</span>
            <span>Hits</span>
            <span>Status</span>
            <span />
          </div>

          {/* Rows */}
          {ips.map((entry, i) => (
            <div key={entry.ip} onClick={() => setSelected(entry.ip)} style={{
              display: 'grid', gridTemplateColumns: '1fr 1.5fr 1fr 80px 80px 60px 36px',
              gap: '0.5rem', padding: '0.75rem 1rem', cursor: 'pointer',
              borderBottom: i < ips.length - 1 ? '1px solid rgba(255,255,255,0.04)' : 'none',
              background: selected === entry.ip ? 'rgba(56,189,248,0.05)' : 'transparent',
              transition: 'background 0.15s',
            }}
              onMouseEnter={e => e.currentTarget.style.background = 'rgba(255,255,255,0.025)'}
              onMouseLeave={e => e.currentTarget.style.background = selected === entry.ip ? 'rgba(56,189,248,0.05)' : 'transparent'}
            >
              {/* IP */}
              <div style={{ display: 'flex', flexDirection: 'column', gap: '0.15rem' }}>
                <span style={{ fontFamily: 'var(--font-mono)', fontSize: '0.82rem', color: 'var(--text-primary)' }}>{entry.ip}</span>
                <div style={{ display: 'flex', gap: '0.25rem' }}>
                  {entry.is_proxy && <span style={{ fontSize: '0.6rem', color: 'var(--threat-medium)' }}>🔒 Proxy</span>}
                  {entry.is_hosting && <span style={{ fontSize: '0.6rem', color: 'var(--threat-medium)' }}>🏢 DC</span>}
                </div>
              </div>

              {/* Org */}
              <div style={{ display: 'flex', flexDirection: 'column', gap: '0.1rem', minWidth: 0 }}>
                <span style={{ fontSize: '0.78rem', color: 'var(--text-secondary)', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{entry.isp || entry.org || '—'}</span>
                <span style={{ fontSize: '0.65rem', color: 'var(--text-muted)', fontFamily: 'var(--font-mono)', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{entry.asn || ''}</span>
              </div>

              {/* Country */}
              <div style={{ display: 'flex', alignItems: 'center', gap: '0.35rem' }}>
                <Globe size={12} style={{ color: 'var(--text-muted)', flexShrink: 0 }} />
                <span style={{ fontSize: '0.78rem', color: 'var(--text-secondary)' }}>{entry.country || '—'}</span>
              </div>

              {/* Level */}
              <div style={{ display: 'flex', alignItems: 'center' }}>
                <LevelBadge level={entry.highest_level} />
              </div>

              {/* Hits */}
              <div style={{ display: 'flex', alignItems: 'center' }}>
                <span style={{ fontFamily: 'var(--font-display)', fontSize: '0.9rem', fontWeight: 700, color: LEVEL_COLOR[entry.highest_level] }}>{entry.hit_count}</span>
              </div>

              {/* Blocked */}
              <div style={{ display: 'flex', alignItems: 'center' }}>
                {entry.is_blocked
                  ? <Lock size={13} style={{ color: 'var(--threat-none)' }} />
                  : <Unlock size={13} style={{ color: 'rgba(255,255,255,0.2)' }} />}
              </div>

              <div style={{ display: 'flex', alignItems: 'center' }}>
                <ChevronRight size={14} style={{ color: 'var(--text-muted)' }} />
              </div>
            </div>
          ))}
        </div>
      )}

      {selected && (
        <IpDrawer
          ip={selected}
          onClose={() => setSelected(null)}
          onBlock={handleBlock}
          onUnblock={handleUnblock}
        />
      )}
    </div>
  );
}
