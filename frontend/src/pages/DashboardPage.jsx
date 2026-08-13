import { usePageBackground } from '../hooks/usePageBackground';
import { useEffect, useState, useCallback } from 'react';
import { Activity, Monitor, ShieldBan, AlertTriangle, Wifi, WifiOff } from 'lucide-react';
import { PieChart, Pie, Cell, ResponsiveContainer, Tooltip } from 'recharts';
import { api } from '../api/client';
import StatCard from '../components/StatCard';
import ThreatBadge from '../components/ThreatBadge';

const THREAT_COLORS = {
  none: '#34d399', low: '#a3e635', medium: '#fbbf24', high: '#fb923c', critical: '#f87171',
};

export default function DashboardPage() {
  usePageBackground('dashboard');
  const [stats, setStats] = useState(null);
  const [error, setError] = useState('');
  const [liveConnected, setLiveConnected] = useState(false);
  const [lastUpdate, setLastUpdate] = useState(null);

  const loadStats = useCallback(async () => {
    try {
      const data = await api.getDashboardStats();
      setStats(data);
      setLastUpdate(new Date());
      setError('');
    } catch (err) {
      setError(err.message);
    }
  }, []);

  useEffect(() => {
    loadStats();
    const interval = setInterval(loadStats, 8000);

    let ws;
    try {
      ws = api.connectLiveSocket((msg) => {
        if (msg.type === 'flows_ingested' || msg.type === 'threat_alert') {
          loadStats();
        }
      });
      ws.onopen = () => setLiveConnected(true);
      ws.onclose = () => setLiveConnected(false);
      ws.onerror = () => setLiveConnected(false);
    } catch (_) {}

    return () => {
      clearInterval(interval);
      ws?.close();
    };
  }, [loadStats]);

  if (error) {
    return (
      <div className="glass" style={{ padding: '2rem', textAlign: 'center' }}>
        <AlertTriangle size={28} color="var(--threat-high)" style={{ marginBottom: '0.75rem' }} />
        <p>Could not reach the backend.</p>
        <p className="text-muted" style={{ fontSize: '0.85rem', marginTop: '0.4rem' }}>{error}</p>
      </div>
    );
  }

  if (!stats) {
    return <div className="text-muted">Loading dashboard…</div>;
  }

  const pieData = Object.entries(stats.threats_by_level).map(([level, count]) => ({
    name: level, value: count,
  }));

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '1.25rem' }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-end', flexWrap: 'wrap', gap: '0.5rem' }}>
        <div>
          <h1 style={{ fontSize: '1.5rem' }}>Network Overview</h1>
          <p className="text-muted" style={{ fontSize: '0.85rem', marginTop: '0.2rem' }}>
            Live connection-level monitoring across the organization
          </p>
        </div>
        <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', fontSize: '0.78rem' }}>
          {liveConnected ? <Wifi size={14} color="var(--green-400)" /> : <WifiOff size={14} color="var(--text-muted)" />}
          <span className={liveConnected ? '' : 'text-muted'} style={{ color: liveConnected ? 'var(--green-400)' : undefined }}>
            {liveConnected ? 'Live' : 'Polling'}
          </span>
          {lastUpdate && <span className="text-muted">· updated {lastUpdate.toLocaleTimeString()}</span>}
        </div>
      </div>

      <div style={{ display: 'flex', gap: '1rem', flexWrap: 'wrap' }}>
        <StatCard icon={Monitor} label="Devices Reporting" value={stats.total_devices} accent="green" />
        <StatCard icon={Activity} label="Active Connections" value={stats.active_connections} accent="blue" />
        <StatCard icon={Activity} label="Flows (last hour)" value={stats.flows_last_hour} accent="green" />
        <StatCard icon={ShieldBan} label="IPs Blocked" value={stats.blocked_ips_count} accent="red" />
      </div>

      <div style={{ display: 'flex', gap: '1.25rem', flexWrap: 'wrap', alignItems: 'flex-start' }}>
        <div className="glass" style={{ padding: '1.4rem', flex: '1 1 320px' }}>
          <h3 style={{ fontSize: '0.95rem', marginBottom: '1rem' }}>Threat Distribution (1h)</h3>
          {pieData.length === 0 ? (
            <p className="text-muted" style={{ fontSize: '0.85rem' }}>No traffic observed yet.</p>
          ) : (
            <div style={{ height: 200 }}>
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie data={pieData} dataKey="value" nameKey="name" innerRadius={50} outerRadius={80} paddingAngle={3}>
                    {pieData.map((entry) => (
                      <Cell key={entry.name} fill={THREAT_COLORS[entry.name] || '#999'} />
                    ))}
                  </Pie>
                  <Tooltip contentStyle={{ background: '#0f2a1f', border: '1px solid rgba(255,255,255,0.1)', borderRadius: 8 }} />
                </PieChart>
              </ResponsiveContainer>
            </div>
          )}
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.5rem', marginTop: '0.75rem' }}>
            {pieData.map((entry) => (
              <span key={entry.name} className={`badge badge-${entry.name}`}>{entry.name}: {entry.value}</span>
            ))}
          </div>
        </div>

        <div className="glass" style={{ padding: '1.4rem', flex: '1 1 320px' }}>
          <h3 style={{ fontSize: '0.95rem', marginBottom: '1rem' }}>Top Remote Talkers</h3>
          {stats.top_talkers.length === 0 ? (
            <p className="text-muted" style={{ fontSize: '0.85rem' }}>No traffic observed yet.</p>
          ) : (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '0.6rem' }}>
              {stats.top_talkers.map((talker) => (
                <div key={talker.ip} style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                  <span className="mono" style={{ fontSize: '0.85rem' }}>{talker.ip}</span>
                  <span className="text-secondary" style={{ fontSize: '0.8rem' }}>{talker.connections} conn.</span>
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="glass" style={{ padding: '1.4rem', flex: '1 1 280px' }}>
          <h3 style={{ fontSize: '0.95rem', marginBottom: '1rem' }}>Threat Types (1h)</h3>
          {Object.keys(stats.threats_by_type || {}).length === 0 ? (
            <p className="text-muted" style={{ fontSize: '0.85rem' }}>No threats categorized yet.</p>
          ) : (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '0.55rem' }}>
              {Object.entries(stats.threats_by_type).sort((a, b) => b[1] - a[1]).map(([type, count]) => (
                <div key={type} style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                  <span className="text-secondary" style={{ fontSize: '0.82rem', textTransform: 'capitalize' }}>
                    {type.replace(/_/g, ' ')}
                  </span>
                  <span className="mono" style={{ fontSize: '0.82rem' }}>{count}</span>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>

      <div className="glass" style={{ padding: '1.4rem' }}>
        <h3 style={{ fontSize: '0.95rem', marginBottom: '1rem' }}>Recent High-Severity Flows</h3>
        {stats.recent_critical.length === 0 ? (
          <p className="text-muted" style={{ fontSize: '0.85rem' }}>No high or critical threats in the last hour. Network looks clean.</p>
        ) : (
          <div style={{ overflowX: 'auto' }}>
            <table style={{ width: '100%', fontSize: '0.82rem', borderCollapse: 'collapse' }}>
              <thead>
                <tr style={{ textAlign: 'left', color: 'var(--text-muted)', fontSize: '0.72rem', textTransform: 'uppercase' }}>
                  <th style={{ padding: '0.4rem 0.6rem' }}>Severity</th>
                  <th style={{ padding: '0.4rem 0.6rem' }}>Remote IP</th>
                  <th style={{ padding: '0.4rem 0.6rem' }}>Port</th>
                  <th style={{ padding: '0.4rem 0.6rem' }}>Device</th>
                  <th style={{ padding: '0.4rem 0.6rem' }}>Reason</th>
                </tr>
              </thead>
              <tbody>
                {stats.recent_critical.map((flow) => (
                  <tr key={flow.id} style={{ borderTop: '1px solid var(--surface-glass-border)' }}>
                    <td style={{ padding: '0.55rem 0.6rem' }}><ThreatBadge level={flow.threat_level} /></td>
                    <td className="mono" style={{ padding: '0.55rem 0.6rem' }}>{flow.remote_ip}</td>
                    <td className="mono" style={{ padding: '0.55rem 0.6rem' }}>{flow.remote_port}</td>
                    <td style={{ padding: '0.55rem 0.6rem' }}>{flow.device_id}</td>
                    <td className="text-secondary" style={{ padding: '0.55rem 0.6rem' }}>{flow.threat_reasons.join('; ')}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
