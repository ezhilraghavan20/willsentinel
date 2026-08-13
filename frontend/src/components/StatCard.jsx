export default function StatCard({ icon: Icon, label, value, accent = 'green', sub }) {
  const accentColors = {
    green: 'var(--green-400)',
    amber: 'var(--threat-medium)',
    red: 'var(--threat-critical)',
    blue: '#60a5fa',
  };
  return (
    <div className="glass" style={{ padding: '1.25rem 1.4rem', flex: 1, minWidth: 180 }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start' }}>
        <div>
          <p className="text-muted" style={{ fontSize: '0.75rem', textTransform: 'uppercase', letterSpacing: '0.05em' }}>
            {label}
          </p>
          <p style={{ fontFamily: 'var(--font-display)', fontSize: '1.8rem', fontWeight: 700, marginTop: '0.3rem' }}>
            {value}
          </p>
          {sub && <p className="text-secondary" style={{ fontSize: '0.78rem', marginTop: '0.2rem' }}>{sub}</p>}
        </div>
        {Icon && (
          <div style={{
            width: 38, height: 38, borderRadius: 10,
            background: `${accentColors[accent]}1a`,
            display: 'flex', alignItems: 'center', justifyContent: 'center',
            flexShrink: 0,
          }}>
            <Icon size={18} color={accentColors[accent]} />
          </div>
        )}
      </div>
    </div>
  );
}
