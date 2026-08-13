export default function ThreatBadge({ level }) {
  const labels = { none: 'Clean', low: 'Low', medium: 'Medium', high: 'High', critical: 'Critical' };
  return <span className={`badge badge-${level}`}>{labels[level] || level}</span>;
}
