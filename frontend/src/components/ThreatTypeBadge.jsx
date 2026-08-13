const TYPE_LABELS = {
  none: 'None',
  risky_port: 'Risky Port',
  known_bad_ip: 'Known-Bad IP',
  port_scan: 'Port Scan',
  brute_force: 'Brute Force',
  data_exfiltration: 'Data Exfiltration',
  anomaly: 'Anomaly (ML)',
};

export default function ThreatTypeBadge({ type }) {
  if (!type || type === 'none') return null;
  return (
    <span
      style={{
        display: 'inline-flex',
        alignItems: 'center',
        padding: '0.2rem 0.55rem',
        borderRadius: 6,
        fontSize: '0.68rem',
        fontWeight: 600,
        background: 'rgba(52, 211, 153, 0.08)',
        color: 'var(--text-secondary)',
        border: '1px solid var(--surface-glass-border)',
      }}
    >
      {TYPE_LABELS[type] || type}
    </span>
  );
}
