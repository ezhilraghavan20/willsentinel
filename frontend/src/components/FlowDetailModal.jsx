import { useState } from 'react';
import { X, MapPin, Gauge, Brain, ListChecks, Flag, ShieldOff } from 'lucide-react';
import ThreatBadge from './ThreatBadge';
import ThreatTypeBadge from './ThreatTypeBadge';
import { api } from '../api/client';
import { useAuth } from '../context/AuthContext';

const SOURCE_LABELS = {
  rule_engine: 'Rule Engine',
  anomaly_model: 'Anomaly Model (ML)',
  both: 'Rule Engine + Anomaly Model',
};

export default function FlowDetailModal({ flow, onClose, onUpdated }) {
  const { isAdmin } = useAuth();
  const [marking, setMarking] = useState(false);
  const [blocking, setBlocking] = useState(false);
  const [localFlow, setLocalFlow] = useState(flow);

  if (!flow) return null;

  async function handleMarkFalsePositive() {
    setMarking(true);
    try {
      const updated = await api.markFalsePositive(localFlow.id);
      setLocalFlow(updated);
      onUpdated?.(updated);
    } catch (err) {
      alert(err.message);
    } finally {
      setMarking(false);
    }
  }

  async function handleBlock() {
    setBlocking(true);
    try {
      await api.blockIp(localFlow.remote_ip, `Blocked from flow detail (${localFlow.threat_type})`);
      setLocalFlow({ ...localFlow, is_blocked: true });
    } catch (err) {
      alert(err.message);
    } finally {
      setBlocking(false);
    }
  }

  return (
    <div
      onClick={onClose}
      style={{
        position: 'fixed', inset: 0, background: 'rgba(0,0,0,0.6)',
        backdropFilter: 'blur(4px)', display: 'flex', justifyContent: 'flex-end',
        zIndex: 100,
      }}
    >
      <div
        onClick={(e) => e.stopPropagation()}
        className="glass-strong scrollable-y"
        style={{
          width: 440, maxWidth: '92vw', height: '100%', padding: '1.75rem',
          borderRadius: 0, borderLeft: '1px solid var(--surface-glass-border)',
        }}
      >
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', marginBottom: '1.25rem' }}>
          <div>
            <h2 style={{ fontSize: '1.15rem' }}>Flow Detail</h2>
            <p className="text-muted mono" style={{ fontSize: '0.72rem', marginTop: '0.2rem' }}>{localFlow.id}</p>
          </div>
          <button onClick={onClose} className="btn btn-glass" style={{ padding: '0.4rem' }}>
            <X size={16} />
          </button>
        </div>

        <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap', marginBottom: '1.25rem' }}>
          <ThreatBadge level={localFlow.threat_level} />
          <ThreatTypeBadge type={localFlow.threat_type} />
          {localFlow.is_blocked && <span className="badge badge-critical">Blocked</span>}
          {localFlow.marked_false_positive && <span className="badge badge-none">Marked False Positive</span>}
        </div>

        <Section title="Connection" icon={MapPin}>
          <Row label="Device" value={localFlow.device_id} />
          <Row label="Local" value={`${localFlow.local_ip}:${localFlow.local_port}`} mono />
          <Row label="Remote" value={`${localFlow.remote_ip}:${localFlow.remote_port}`} mono />
          <Row label="Protocol / State" value={`${localFlow.protocol} / ${localFlow.state}`} />
          <Row label="Process" value={localFlow.process_name || 'Unavailable'} />
          {localFlow.remote_country && <Row label="Location" value={`${localFlow.remote_country}${localFlow.remote_org ? ' · ' + localFlow.remote_org : ''}`} />}
          <Row label="Observed" value={new Date(localFlow.observed_at).toLocaleString()} />
        </Section>

        <Section title="Scoring" icon={Gauge}>
          <Row label="Threat score" value={`${localFlow.threat_score} / 100`} />
          <Row label="Confidence" value={`${Math.round(localFlow.confidence * 100)}%`} />
          <Row label="Detection source" value={SOURCE_LABELS[localFlow.detection_source] || localFlow.detection_source} />
          {localFlow.anomaly_score != null && (
            <Row label="Anomaly score" value={`${localFlow.anomaly_score} / 100`} />
          )}
        </Section>

        <Section title="Why this was flagged" icon={ListChecks}>
          {localFlow.threat_reasons.length === 0 ? (
            <p className="text-muted" style={{ fontSize: '0.82rem' }}>No threat signals triggered for this flow.</p>
          ) : (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '0.65rem' }}>
              {localFlow.threat_reasons.map((reason, i) => (
                <div key={i} style={{
                  background: 'rgba(255,255,255,0.03)', borderRadius: 8, padding: '0.6rem 0.75rem',
                  border: '1px solid var(--surface-glass-border)',
                }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: '0.25rem' }}>
                    <span style={{ fontSize: '0.78rem', fontWeight: 600 }}>
                      {reason.source === 'anomaly_model' ? <Brain size={12} style={{ display: 'inline', marginRight: 4 }} /> : null}
                      +{reason.points} pts
                    </span>
                    <span className="text-muted" style={{ fontSize: '0.68rem', textTransform: 'uppercase' }}>
                      {SOURCE_LABELS[reason.source]}
                    </span>
                  </div>
                  <p className="text-secondary" style={{ fontSize: '0.8rem' }}>{reason.description}</p>
                </div>
              ))}
            </div>
          )}
        </Section>

        {isAdmin && (
          <div style={{ display: 'flex', gap: '0.6rem', marginTop: '1.5rem', flexWrap: 'wrap' }}>
            {!localFlow.marked_false_positive && (
              <button onClick={handleMarkFalsePositive} disabled={marking} className="btn btn-glass" style={{ fontSize: '0.8rem', flex: 1 }}>
                <Flag size={14} /> {marking ? 'Marking…' : 'Mark False Positive'}
              </button>
            )}
            {!localFlow.is_blocked && (
              <button onClick={handleBlock} disabled={blocking} className="btn btn-danger" style={{ fontSize: '0.8rem', flex: 1 }}>
                <ShieldOff size={14} /> {blocking ? 'Blocking…' : 'Block IP'}
              </button>
            )}
          </div>
        )}
        {localFlow.marked_false_positive && (
          <p className="text-muted" style={{ fontSize: '0.75rem', marginTop: '1rem' }}>
            Marked false positive by {localFlow.false_positive_by} on{' '}
            {localFlow.false_positive_at && new Date(localFlow.false_positive_at).toLocaleString()}.
            Future flows matching this pattern will be scored lower automatically.
          </p>
        )}
      </div>
    </div>
  );
}

function Section({ title, icon: Icon, children }) {
  return (
    <div style={{ marginBottom: '1.25rem' }}>
      <div style={{ display: 'flex', alignItems: 'center', gap: '0.4rem', marginBottom: '0.6rem' }}>
        <Icon size={14} color="var(--green-400)" />
        <h4 style={{ fontSize: '0.82rem', textTransform: 'uppercase', letterSpacing: '0.03em', color: 'var(--text-secondary)' }}>{title}</h4>
      </div>
      {children}
    </div>
  );
}

function Row({ label, value, mono }) {
  return (
    <div style={{ display: 'flex', justifyContent: 'space-between', padding: '0.3rem 0', fontSize: '0.82rem' }}>
      <span className="text-muted">{label}</span>
      <span className={mono ? 'mono' : ''} style={{ textAlign: 'right' }}>{value}</span>
    </div>
  );
}
