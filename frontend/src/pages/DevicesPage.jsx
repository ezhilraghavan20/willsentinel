import { useEffect, useState, useCallback } from 'react';
import { Monitor, AlertCircle, ChevronRight, X, ShieldOff, Stethoscope, RefreshCw } from 'lucide-react';
import { api } from '../api/client';
import { usePageBackground } from '../hooks/usePageBackground';
import ThreatBadge from '../components/ThreatBadge';
import ThreatTypeBadge from '../components/ThreatTypeBadge';
import FlowDetailModal from '../components/FlowDetailModal';

function formatBytes(b) {
  if (!b) return '0 B';
  const u = ['B','KB','MB','GB']; let i=0, v=b;
  while (v >= 1024 && i < u.length-1) { v /= 1024; i++; }
  return `${v.toFixed(1)} ${u[i]}`;
}
function timeAgo(iso) {
  const d = (Date.now() - new Date(iso).getTime()) / 1000;
  if (d < 60) return `${Math.floor(d)}s ago`;
  if (d < 3600) return `${Math.floor(d/60)}m ago`;
  return `${Math.floor(d/3600)}h ago`;
}

const SEV = { critical:'var(--threat-critical)', high:'var(--threat-high)', medium:'var(--threat-medium)', low:'var(--threat-low)', clean:'var(--threat-none)' };

export default function DevicesPage() {
  usePageBackground('devices');
  const [devices, setDevices] = useState([]);
  const [loading, setLoading] = useState(true);
  const [drilldown, setDrilldown] = useState(null);
  const [isolationMap, setIsolationMap] = useState({});

  const load = useCallback(async () => {
    try {
      const devs = await api.getDevices();
      setDevices(devs);
      // Check isolation status for each device
      const statuses = await Promise.all(devs.map(d => api.getIsolationStatus(d.device_id)));
      const map = {};
      devs.forEach((d, i) => { map[d.device_id] = statuses[i]?.isolated || false; });
      setIsolationMap(map);
    } finally { setLoading(false); }
  }, []);

  useEffect(() => { load(); const t = setInterval(load, 12000); return () => clearInterval(t); }, [load]);

  return (
    <div style={{ display:'flex', flexDirection:'column', gap:'1.25rem' }}>
      <div>
        <h1 style={{ fontFamily:'var(--font-display)', fontSize:'1.5rem', fontWeight:700 }}>Devices</h1>
        <p className="text-muted" style={{ fontSize:'0.82rem', marginTop:'0.25rem' }}>
          Network devices reporting to WillSentinel — click a device to drill down, isolate, or run diagnostics
        </p>
      </div>

      {loading ? (
        <p className="text-muted">Loading devices…</p>
      ) : devices.length === 0 ? (
        <div className="glass" style={{ padding:'2rem', textAlign:'center' }}>
          <Monitor size={28} style={{ color:'var(--text-muted)', margin:'0 auto 0.75rem' }} />
          <p>No devices reporting yet.</p>
          <p className="text-muted" style={{ fontSize:'0.82rem', marginTop:'0.4rem' }}>Start the collector on a machine to see it appear here.</p>
        </div>
      ) : (
        <div style={{ display:'grid', gridTemplateColumns:'repeat(auto-fill,minmax(280px,1fr))', gap:'1rem' }}>
          {devices.map(device => {
            const isolated = isolationMap[device.device_id];
            return (
              <div key={device.device_id} className="glass" style={{
                padding:'1.2rem', cursor:'pointer',
                borderColor: isolated ? 'rgba(248,113,113,0.45)' : undefined,
                background: isolated ? 'rgba(248,113,113,0.06)' : undefined,
                position:'relative',
              }}>
                {isolated && (
                  <div style={{
                    position:'absolute', top:10, right:10,
                    padding:'0.2rem 0.55rem', borderRadius:999,
                    background:'rgba(248,113,113,0.15)', border:'1px solid rgba(248,113,113,0.4)',
                    fontSize:'0.65rem', fontWeight:700, color:'var(--threat-critical)',
                    letterSpacing:'0.06em',
                  }}>ISOLATED</div>
                )}
                <div onClick={() => setDrilldown(device.device_id)}>
                  <div style={{ display:'flex', alignItems:'center', gap:'0.5rem', marginBottom:'0.8rem' }}>
                    <Monitor size={16} color={isolated ? 'var(--threat-critical)' : 'var(--accent)'} />
                    <span style={{ fontWeight:700, fontSize:'0.9rem', fontFamily:'var(--font-display)' }}>{device.device_id}</span>
                    <ChevronRight size={14} style={{ marginLeft:'auto', color:'var(--text-muted)' }} />
                  </div>
                  <div style={{ display:'flex', flexDirection:'column', gap:'0.35rem', fontSize:'0.8rem', marginBottom:'0.9rem' }}>
                    {[
                      ['Active connections', device.active_connections],
                      ['Flagged', device.flagged_connections > 0
                        ? <span style={{ color:'var(--threat-high)', display:'flex', alignItems:'center', gap:3 }}><AlertCircle size={12}/>{device.flagged_connections}</span>
                        : <span style={{ color:'var(--threat-none)' }}>0</span>],
                      ['Sent', formatBytes(device.total_bytes_sent)],
                      ['Received', formatBytes(device.total_bytes_recv)],
                      ['Last seen', timeAgo(device.last_seen)],
                    ].map(([label, val]) => (
                      <div key={label} style={{ display:'flex', justifyContent:'space-between' }}>
                        <span className="text-muted">{label}</span><span>{val}</span>
                      </div>
                    ))}
                  </div>
                </div>

                {/* Action buttons */}
                <div style={{ display:'flex', gap:'0.5rem', borderTop:'1px solid var(--glass-border)', paddingTop:'0.75rem' }}>
                  {!isolated ? (
                    <ActionBtn icon={<ShieldOff size={12}/>} label="Isolate" color="var(--threat-critical)"
                      onClick={() => handleIsolate(device.device_id)} />
                  ) : (
                    <ActionBtn icon={<RefreshCw size={12}/>} label="Recover" color="var(--threat-none)"
                      onClick={() => handleRecover(device.device_id)} />
                  )}
                  <ActionBtn icon={<Stethoscope size={12}/>} label="Diagnose" color="var(--accent)"
                    onClick={() => setDrilldown(device.device_id + '#diag')} />
                </div>
              </div>
            );
          })}
        </div>
      )}

      {drilldown && !drilldown.endsWith('#diag') && (
        <DeviceDrilldown deviceId={drilldown} onClose={() => setDrilldown(null)} />
      )}
      {drilldown && drilldown.endsWith('#diag') && (
        <DiagnosticsPanel deviceId={drilldown.replace('#diag','')} onClose={() => setDrilldown(null)} />
      )}
    </div>
  );

  async function handleIsolate(deviceId) {
    if (!confirm(`Isolate "${deviceId}" from the network? This will block its IP at the OS firewall.`)) return;
    try {
      await api.isolateDevice(deviceId);
      await load();
    } catch(e) { alert(`Isolation failed: ${e.message}`); }
  }
  async function handleRecover(deviceId) {
    if (!confirm(`Recover "${deviceId}" and re-add to network monitoring?`)) return;
    try {
      await api.recoverDevice(deviceId);
      await load();
    } catch(e) { alert(`Recovery failed: ${e.message}`); }
  }
}

function ActionBtn({ icon, label, color, onClick }) {
  return (
    <button onClick={e => { e.stopPropagation(); onClick(); }} style={{
      flex:1, display:'flex', alignItems:'center', justifyContent:'center', gap:'0.3rem',
      padding:'0.4rem 0.6rem', borderRadius:8,
      background:`${color}10`, border:`1px solid ${color}30`,
      color, fontSize:'0.72rem', fontWeight:600, cursor:'pointer',
    }}>
      {icon}{label}
    </button>
  );
}

// ── Diagnostics Panel ─────────────────────────────────────────────────────────
function DiagnosticsPanel({ deviceId, onClose }) {
  const [report, setReport] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  useEffect(() => {
    api.runDiagnostics(deviceId)
      .then(setReport)
      .catch(e => setError(e.message))
      .finally(() => setLoading(false));
  }, [deviceId]);

  return (
    <div onClick={onClose} style={{ position:'fixed', inset:0, background:'rgba(0,0,0,0.65)', backdropFilter:'blur(5px)', display:'flex', justifyContent:'flex-end', zIndex:100 }}>
      <div onClick={e=>e.stopPropagation()} className="glass-strong scrollable-y"
        style={{ width:600, maxWidth:'96vw', height:'100%', padding:'1.75rem', borderRadius:0, borderLeft:'1px solid var(--glass-border)' }}>
        <div style={{ display:'flex', justifyContent:'space-between', alignItems:'flex-start', marginBottom:'1.25rem' }}>
          <div>
            <h2 style={{ fontFamily:'var(--font-display)', fontSize:'1.15rem', fontWeight:700 }}>Diagnostics — {deviceId}</h2>
            <p className="text-muted" style={{ fontSize:'0.75rem', marginTop:'0.2rem' }}>Attack pattern analysis across recent flow history</p>
          </div>
          <button onClick={onClose} className="btn btn-glass" style={{ padding:'0.4rem' }}><X size={16}/></button>
        </div>

        {loading && <p className="text-muted">Running diagnostics…</p>}
        {error && <p style={{ color:'var(--threat-critical)', fontSize:'0.85rem' }}>Error: {error}</p>}
        {report && (
          <div style={{ display:'flex', flexDirection:'column', gap:'1rem' }}>

            {/* Summary bar */}
            <div style={{
              padding:'1rem 1.25rem', borderRadius:12,
              background: `${SEV[report.risk_level] || 'var(--text-muted)'}10`,
              border: `1px solid ${SEV[report.risk_level] || 'var(--text-muted)'}30`,
              display:'flex', gap:'1.5rem', alignItems:'center', flexWrap:'wrap',
            }}>
              <div>
                <p style={{ fontFamily:'var(--font-display)', fontSize:'2rem', fontWeight:800, color: SEV[report.risk_level], lineHeight:1 }}>{report.risk_score}</p>
                <p style={{ fontSize:'0.68rem', color:'var(--text-muted)', letterSpacing:'0.06em', textTransform:'uppercase' }}>Risk Score</p>
              </div>
              <div>
                <p style={{ fontWeight:700, fontSize:'0.9rem', color: SEV[report.risk_level], textTransform:'capitalize' }}>{report.risk_level}</p>
                <p style={{ fontSize:'0.75rem', color:'var(--text-muted)' }}>{report.summary}</p>
              </div>
            </div>

            {/* Findings */}
            {report.findings?.length > 0 && (
              <div style={{ display:'flex', flexDirection:'column', gap:'0.6rem' }}>
                <p style={{ fontSize:'0.7rem', color:'var(--text-muted)', letterSpacing:'0.07em', textTransform:'uppercase', fontWeight:600 }}>
                  {report.findings.length} Finding(s)
                </p>
                {report.findings.map((f, i) => (
                  <div key={i} style={{
                    padding:'0.9rem 1rem', borderRadius:10,
                    background:'rgba(255,255,255,0.025)', border:`1px solid ${SEV[f.severity] || 'var(--glass-border)'}30`,
                    borderLeft:`3px solid ${SEV[f.severity] || 'var(--text-muted)'}`,
                  }}>
                    <div style={{ display:'flex', justifyContent:'space-between', alignItems:'flex-start', marginBottom:'0.35rem', gap:'0.5rem' }}>
                      <span style={{ fontWeight:700, fontSize:'0.85rem', fontFamily:'var(--font-display)', color:'var(--text-primary)' }}>{f.name}</span>
                      <span style={{
                        padding:'0.15rem 0.5rem', borderRadius:999, fontSize:'0.65rem', fontWeight:700,
                        color: SEV[f.severity], background:`${SEV[f.severity]}18`, flexShrink:0,
                        textTransform:'uppercase', letterSpacing:'0.05em',
                      }}>{f.severity}</span>
                    </div>
                    <p style={{ fontSize:'0.78rem', color:'var(--text-muted)', marginBottom:'0.4rem', lineHeight:1.55 }}>{f.detail}</p>
                    {f.mitre && <p style={{ fontSize:'0.68rem', color:'var(--accent)', fontFamily:'var(--font-mono)' }}>{f.mitre}</p>}
                    {f.evidence?.length > 0 && (
                      <div style={{ marginTop:'0.4rem', display:'flex', flexWrap:'wrap', gap:'0.3rem' }}>
                        {f.evidence.slice(0,4).map((ev,j) => (
                          <span key={j} style={{ fontSize:'0.68rem', fontFamily:'var(--font-mono)', padding:'0.15rem 0.45rem', borderRadius:6, background:'rgba(255,255,255,0.05)', color:'var(--text-secondary)' }}>{ev}</span>
                        ))}
                      </div>
                    )}
                  </div>
                ))}
              </div>
            )}

            {/* Recommendations */}
            {report.recommendations?.length > 0 && (
              <div style={{ padding:'1rem', borderRadius:10, background:'rgba(56,189,248,0.05)', border:'1px solid rgba(56,189,248,0.15)' }}>
                <p style={{ fontSize:'0.7rem', color:'var(--accent)', letterSpacing:'0.07em', textTransform:'uppercase', fontWeight:600, marginBottom:'0.5rem' }}>Recommended Actions</p>
                {report.recommendations.map((r,i) => (
                  <div key={i} style={{ display:'flex', gap:'0.5rem', marginBottom:'0.4rem' }}>
                    <span style={{ color:'var(--accent)', flexShrink:0, marginTop:'0.1rem' }}>→</span>
                    <p style={{ fontSize:'0.8rem', color:'var(--text-secondary)', lineHeight:1.55 }}>{r}</p>
                  </div>
                ))}
              </div>
            )}

            <p style={{ fontSize:'0.68rem', color:'var(--text-muted)', textAlign:'center' }}>
              Analysed {report.analysed_flows} flows · {new Date(report.generated_at).toLocaleString()}
            </p>
          </div>
        )}
      </div>
    </div>
  );
}

// ── Device Drilldown (flow history) ───────────────────────────────────────────
function DeviceDrilldown({ deviceId, onClose }) {
  const [flows, setFlows] = useState([]);
  const [loading, setLoading] = useState(true);
  const [selectedFlow, setSelectedFlow] = useState(null);

  const load = useCallback(async () => {
    try { setFlows(await api.getFlows({ device_id: deviceId, limit: 100 })); }
    finally { setLoading(false); }
  }, [deviceId]);

  useEffect(() => { load(); const t = setInterval(load, 6000); return () => clearInterval(t); }, [load]);

  return (
    <div onClick={onClose} style={{ position:'fixed', inset:0, background:'rgba(0,0,0,0.6)', backdropFilter:'blur(4px)', display:'flex', justifyContent:'flex-end', zIndex:90 }}>
      <div onClick={e=>e.stopPropagation()} className="glass-strong scrollable-y"
        style={{ width:560, maxWidth:'94vw', height:'100%', padding:'1.75rem', borderRadius:0, borderLeft:'1px solid var(--glass-border)' }}>
        <div style={{ display:'flex', justifyContent:'space-between', alignItems:'flex-start', marginBottom:'1rem' }}>
          <div>
            <h2 style={{ fontFamily:'var(--font-display)', fontSize:'1.15rem', fontWeight:700 }}>{deviceId}</h2>
            <p className="text-muted" style={{ fontSize:'0.75rem' }}>Recent connection history</p>
          </div>
          <button onClick={onClose} className="btn btn-glass" style={{ padding:'0.4rem' }}><X size={16}/></button>
        </div>
        {loading ? <p className="text-muted">Loading…</p>
         : flows.length === 0 ? <p className="text-muted" style={{ fontSize:'0.82rem' }}>No flows yet.</p>
         : (
          <div style={{ display:'flex', flexDirection:'column', gap:'0.5rem' }}>
            {flows.map(flow => (
              <div key={flow.id} onClick={() => setSelectedFlow(flow)} className="glass"
                style={{ padding:'0.7rem 0.9rem', cursor:'pointer', display:'flex', justifyContent:'space-between', alignItems:'center', gap:'0.5rem' }}>
                <div style={{ minWidth:0 }}>
                  <div className="mono" style={{ fontSize:'0.8rem' }}>{flow.remote_ip}:{flow.remote_port}</div>
                  <div className="text-muted" style={{ fontSize:'0.7rem' }}>{new Date(flow.observed_at).toLocaleTimeString()} · {flow.protocol}</div>
                </div>
                <div style={{ display:'flex', gap:'0.4rem', alignItems:'center', flexShrink:0 }}>
                  <ThreatTypeBadge type={flow.threat_type} />
                  <ThreatBadge level={flow.threat_level} />
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
      {selectedFlow && (
        <FlowDetailModal flow={selectedFlow} onClose={() => setSelectedFlow(null)}
          onUpdated={u => setFlows(prev => prev.map(f => f.id===u.id ? u : f))} />
      )}
    </div>
  );
}
