import { usePageBackground } from '../hooks/usePageBackground';
import { useEffect, useState, useCallback } from 'react';
import { RefreshCw, Brain } from 'lucide-react';
import { api } from '../api/client';
import ThreatBadge from '../components/ThreatBadge';
import ThreatTypeBadge from '../components/ThreatTypeBadge';
import FlowDetailModal from '../components/FlowDetailModal';
import { useAuth } from '../context/AuthContext';

const SEVERITY_OPTIONS = ['all', 'none', 'low', 'medium', 'high', 'critical'];
const TYPE_OPTIONS = [
  { value: '', label: 'All types' },
  { value: 'risky_port', label: 'Risky Port' },
  { value: 'known_bad_ip', label: 'Known-Bad IP' },
  { value: 'port_scan', label: 'Port Scan' },
  { value: 'brute_force', label: 'Brute Force' },
  { value: 'data_exfiltration', label: 'Data Exfiltration' },
  { value: 'anomaly', label: 'Anomaly (ML)' },
];

export default function FlowsPage() {
  usePageBackground('flows');
  const [flows, setFlows] = useState([]);
  const [loading, setLoading] = useState(true);
  const [severity, setSeverity] = useState('all');
  const [threatType, setThreatType] = useState('');
  const [minConfidence, setMinConfidence] = useState(0);
  const [selectedFlow, setSelectedFlow] = useState(null);
  const [modelStatus, setModelStatus] = useState(null);
  const { isAdmin } = useAuth();
  const [blocking, setBlocking] = useState(null);

  const load = useCallback(async () => {
    try {
      const params = { limit: 150 };
      if (severity !== 'all') params.threat_level = severity;
      if (threatType) params.threat_type = threatType;
      if (minConfidence > 0) params.min_confidence = minConfidence;
      const data = await api.getFlows(params);
      setFlows(data);
    } finally {
      setLoading(false);
    }
  }, [severity, threatType, minConfidence]);

  useEffect(() => {
    load();
    const interval = setInterval(load, 6000);
    return () => clearInterval(interval);
  }, [load]);

  useEffect(() => {
    api.getAnomalyModelStatus().then(setModelStatus).catch(() => {});
    const interval = setInterval(() => {
      api.getAnomalyModelStatus().then(setModelStatus).catch(() => {});
    }, 15000);
    return () => clearInterval(interval);
  }, []);

  async function handleBlock(ip, e) {
    e.stopPropagation();
    setBlocking(ip);
    try {
      await api.blockIp(ip, 'Blocked from Live Traffic view');
      await load();
    } catch (err) {
      alert(err.message);
    } finally {
      setBlocking(null);
    }
  }

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '1.25rem' }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-end', flexWrap: 'wrap', gap: '0.5rem' }}>
        <div>
          <h1 style={{ fontSize: '1.5rem' }}>Live Traffic</h1>
          <p className="text-muted" style={{ fontSize: '0.85rem' }}>Real-time connection flows from monitored devices</p>
        </div>
        <button onClick={load} className="btn btn-glass" style={{ fontSize: '0.8rem' }}>
          <RefreshCw size={14} /> Refresh
        </button>
      </div>

      {modelStatus && (
        <div className="glass" style={{ padding: '0.85rem 1.1rem', display: 'flex', alignItems: 'center', gap: '0.6rem' }}>
          <Brain size={16} color={modelStatus.ready ? 'var(--green-400)' : 'var(--text-muted)'} />
          <span style={{ fontSize: '0.82rem' }} className={modelStatus.ready ? '' : 'text-muted'}>
            {modelStatus.status_message}
          </span>
        </div>
      )}

      <div style={{ display: 'flex', flexDirection: 'column', gap: '0.6rem' }}>
        <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap' }}>
          {SEVERITY_OPTIONS.map((level) => (
            <button
              key={level}
              onClick={() => setSeverity(level)}
              className="btn"
              style={{
                fontSize: '0.78rem',
                padding: '0.4rem 0.9rem',
                background: severity === level ? 'var(--accent)' : 'rgba(255,255,255,0.05)',
                color: severity === level ? '#000' : 'var(--text-secondary)',
                border: `1px solid ${severity === level ? 'var(--accent)' : 'rgba(255,255,255,0.1)'}`,
                fontWeight: severity === level ? 700 : 400,
                boxShadow: severity === level ? '0 0 12px rgba(56,189,248,0.3)' : 'none',
                transition: 'all 0.15s',
              }}
            >
              {level === 'all' ? 'All severities' : level.charAt(0).toUpperCase() + level.slice(1)}
            </button>
          ))}
        </div>
        <div style={{ display: 'flex', gap: '0.75rem', flexWrap: 'wrap', alignItems: 'center' }}>
          <select
            value={threatType}
            onChange={(e) => setThreatType(e.target.value)}
            className="input"
            style={{ width: 'auto', minWidth: 160, fontSize: '0.8rem', padding: '0.45rem 0.75rem' }}
          >
            {TYPE_OPTIONS.map((opt) => (
              <option key={opt.value} value={opt.value}>{opt.label}</option>
            ))}
          </select>
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
            <label className="text-muted" style={{ fontSize: '0.78rem' }}>Min confidence</label>
            <input
              type="range" min="0" max="1" step="0.1" value={minConfidence}
              onChange={(e) => setMinConfidence(Number(e.target.value))}
              style={{ accentColor: 'var(--green-400)' }}
            />
            <span className="mono text-secondary" style={{ fontSize: '0.78rem', width: 32 }}>{Math.round(minConfidence * 100)}%</span>
          </div>
        </div>
      </div>

      <div className="glass" style={{ padding: '0.5rem' }}>
        {loading ? (
          <p className="text-muted" style={{ padding: '1.5rem' }}>Loading flows…</p>
        ) : flows.length === 0 ? (
          <p className="text-muted" style={{ padding: '1.5rem' }}>No flows match this filter yet.</p>
        ) : (
          <div style={{ overflowX: 'auto' }}>
            <table style={{ width: '100%', fontSize: '0.8rem', borderCollapse: 'collapse' }}>
              <thead>
                <tr style={{ textAlign: 'left', color: 'var(--text-muted)', fontSize: '0.7rem', textTransform: 'uppercase' }}>
                  <th style={{ padding: '0.6rem' }}>Severity</th>
                  <th style={{ padding: '0.6rem' }}>Type</th>
                  <th style={{ padding: '0.6rem' }}>Device</th>
                  <th style={{ padding: '0.6rem' }}>Remote</th>
                  <th style={{ padding: '0.6rem' }}>Score</th>
                  <th style={{ padding: '0.6rem' }}>Confidence</th>
                  {isAdmin && <th style={{ padding: '0.6rem' }}></th>}
                </tr>
              </thead>
              <tbody>
                {flows.map((flow) => (
                  <tr
                    key={flow.id}
                    onClick={() => setSelectedFlow(flow)}
                    style={{ borderTop: '1px solid var(--surface-glass-border)', cursor: 'pointer' }}
                    onMouseEnter={(e) => e.currentTarget.style.background = 'rgba(255,255,255,0.02)'}
                    onMouseLeave={(e) => e.currentTarget.style.background = 'transparent'}
                  >
                    <td style={{ padding: '0.5rem 0.6rem' }}><ThreatBadge level={flow.threat_level} /></td>
                    <td style={{ padding: '0.5rem 0.6rem' }}><ThreatTypeBadge type={flow.threat_type} /></td>
                    <td style={{ padding: '0.5rem 0.6rem' }}>{flow.device_id}</td>
                    <td className="mono" style={{ padding: '0.5rem 0.6rem' }}>
                      {flow.remote_ip}:{flow.remote_port}
                      {flow.remote_country && <span className="text-muted"> · {flow.remote_country}</span>}
                      {flow.is_blocked && <span style={{ color: 'var(--threat-critical)', marginLeft: 6 }}>● blocked</span>}
                    </td>
                    <td style={{ padding: '0.5rem 0.6rem' }}>{flow.threat_score}</td>
                    <td style={{ padding: '0.5rem 0.6rem' }}>{Math.round(flow.confidence * 100)}%</td>
                    {isAdmin && (
                      <td style={{ padding: '0.5rem 0.6rem' }}>
                        {!flow.is_blocked && (
                          <button
                            onClick={(e) => handleBlock(flow.remote_ip, e)}
                            disabled={blocking === flow.remote_ip}
                            className="btn btn-danger"
                            style={{ fontSize: '0.72rem', padding: '0.3rem 0.7rem' }}
                          >
                            {blocking === flow.remote_ip ? '…' : 'Block'}
                          </button>
                        )}
                      </td>
                    )}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {selectedFlow && (
        <FlowDetailModal
          flow={selectedFlow}
          onClose={() => setSelectedFlow(null)}
          onUpdated={(updated) => {
            setFlows((prev) => prev.map((f) => (f.id === updated.id ? updated : f)));
          }}
        />
      )}
    </div>
  );
}
