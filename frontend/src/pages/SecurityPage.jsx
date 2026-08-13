import { usePageBackground } from '../hooks/usePageBackground';
import { useEffect, useState } from 'react';
import { ShieldBan, Plus, X } from 'lucide-react';
import { api } from '../api/client';

export default function SecurityPage() {
  usePageBackground('security');
  const [blocked, setBlocked] = useState([]);
  const [loading, setLoading] = useState(true);
  const [newIp, setNewIp] = useState('');
  const [reason, setReason] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState('');
  const [busyIp, setBusyIp] = useState(null);

  async function load() {
    try {
      setBlocked(await api.getBlockedIps());
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => { load(); }, []);

  async function handleAdd(e) {
    e.preventDefault();
    setError('');
    setSubmitting(true);
    try {
      await api.blockIp(newIp.trim(), reason.trim() || 'Manually blocked by admin');
      setNewIp('');
      setReason('');
      await load();
    } catch (err) {
      setError(err.message);
    } finally {
      setSubmitting(false);
    }
  }

  async function handleUnblock(ip) {
    setBusyIp(ip);
    try {
      await api.unblockIp(ip);
      await load();
    } catch (err) {
      alert(err.message);
    } finally {
      setBusyIp(null);
    }
  }

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '1.25rem' }}>
      <div>
        <h1 style={{ fontSize: '1.5rem' }}>IP Blocking</h1>
        <p className="text-muted" style={{ fontSize: '0.85rem' }}>
          Block malicious IPs at the firewall. Enforcement happens immediately on the host running the backend.
        </p>
      </div>

      <div className="glass" style={{ padding: '1.4rem' }}>
        <h3 style={{ fontSize: '0.9rem', marginBottom: '0.9rem' }}>Block a new IP</h3>
        <form onSubmit={handleAdd} style={{ display: 'flex', gap: '0.75rem', flexWrap: 'wrap', alignItems: 'flex-end' }}>
          <div style={{ flex: '1 1 160px' }}>
            <label style={{ fontSize: '0.72rem', color: 'var(--text-secondary)', display: 'block', marginBottom: '0.3rem' }}>IP address</label>
            <input className="input" value={newIp} onChange={(e) => setNewIp(e.target.value)} placeholder="203.0.113.42" required />
          </div>
          <div style={{ flex: '2 1 220px' }}>
            <label style={{ fontSize: '0.72rem', color: 'var(--text-secondary)', display: 'block', marginBottom: '0.3rem' }}>Reason</label>
            <input className="input" value={reason} onChange={(e) => setReason(e.target.value)} placeholder="Port scan detected" />
          </div>
          <button type="submit" className="btn btn-primary" disabled={submitting}>
            <Plus size={15} /> {submitting ? 'Blocking…' : 'Block IP'}
          </button>
        </form>
        {error && (
          <div style={{ marginTop: '0.75rem', fontSize: '0.82rem', color: 'var(--threat-critical)' }}>
            {error}
          </div>
        )}
      </div>

      <div className="glass" style={{ padding: '0.5rem' }}>
        <h3 style={{ fontSize: '0.9rem', padding: '1rem 1rem 0.5rem' }}>Currently blocked ({blocked.length})</h3>
        {loading ? (
          <p className="text-muted" style={{ padding: '1rem' }}>Loading…</p>
        ) : blocked.length === 0 ? (
          <div style={{ padding: '1.5rem', textAlign: 'center' }}>
            <ShieldBan size={26} className="text-muted" style={{ margin: '0 auto 0.6rem' }} />
            <p className="text-muted" style={{ fontSize: '0.85rem' }}>No IPs currently blocked.</p>
          </div>
        ) : (
          <div style={{ overflowX: 'auto' }}>
            <table style={{ width: '100%', fontSize: '0.82rem', borderCollapse: 'collapse' }}>
              <thead>
                <tr style={{ textAlign: 'left', color: 'var(--text-muted)', fontSize: '0.7rem', textTransform: 'uppercase' }}>
                  <th style={{ padding: '0.6rem' }}>IP</th>
                  <th style={{ padding: '0.6rem' }}>Reason</th>
                  <th style={{ padding: '0.6rem' }}>By</th>
                  <th style={{ padding: '0.6rem' }}>Enforcement</th>
                  <th style={{ padding: '0.6rem' }}></th>
                </tr>
              </thead>
              <tbody>
                {blocked.map((b) => (
                  <tr key={b.ip} style={{ borderTop: '1px solid var(--surface-glass-border)' }}>
                    <td className="mono" style={{ padding: '0.6rem' }}>{b.ip}</td>
                    <td className="text-secondary" style={{ padding: '0.6rem' }}>{b.reason}</td>
                    <td style={{ padding: '0.6rem' }}>{b.blocked_by}</td>
                    <td style={{ padding: '0.6rem' }}>
                      <span style={{ fontSize: '0.72rem', textTransform: 'uppercase', color: 'var(--green-400)' }}>{b.enforcement_backend}</span>
                    </td>
                    <td style={{ padding: '0.6rem' }}>
                      <button
                        onClick={() => handleUnblock(b.ip)}
                        disabled={busyIp === b.ip}
                        className="btn btn-glass"
                        style={{ fontSize: '0.72rem', padding: '0.3rem 0.7rem' }}
                      >
                        <X size={13} /> Unblock
                      </button>
                    </td>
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
