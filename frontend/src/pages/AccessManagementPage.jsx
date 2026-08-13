import { usePageBackground } from '../hooks/usePageBackground';
import { useEffect, useState } from 'react';
import { Users, UserPlus, ShieldOff, ShieldCheck, Save } from 'lucide-react';
import { api } from '../api/client';

const PAGE_OPTIONS = [
  { value: 'dashboard', label: 'Dashboard' },
  { value: 'flows', label: 'Live Traffic' },
  { value: 'devices', label: 'Devices' },
  { value: 'services', label: 'Org Services' },
];

export default function AccessManagementPage() {
  usePageBackground('access');
  const [users, setUsers] = useState([]);
  const [devices, setDevices] = useState([]);
  const [loading, setLoading] = useState(true);
  const [editingUser, setEditingUser] = useState(null);
  const [showCreate, setShowCreate] = useState(false);

  async function load() {
    try {
      const [userList, deviceList] = await Promise.all([api.listUsers(), api.getDevices()]);
      setUsers(userList);
      setDevices(deviceList);
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => { load(); }, []);

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '1.25rem' }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-end', flexWrap: 'wrap', gap: '0.5rem' }}>
        <div>
          <h1 style={{ fontSize: '1.5rem' }}>User Access</h1>
          <p className="text-muted" style={{ fontSize: '0.85rem' }}>
            Tailor which pages and devices each user can see, or revoke access entirely.
          </p>
        </div>
        <button onClick={() => setShowCreate(true)} className="btn btn-primary" style={{ fontSize: '0.82rem' }}>
          <UserPlus size={15} /> New user
        </button>
      </div>

      {showCreate && <CreateUserForm onClose={() => setShowCreate(false)} onCreated={load} />}

      <div className="glass" style={{ padding: '0.5rem' }}>
        {loading ? (
          <p className="text-muted" style={{ padding: '1.5rem' }}>Loading users…</p>
        ) : (
          <div style={{ overflowX: 'auto' }}>
            <table style={{ width: '100%', fontSize: '0.82rem', borderCollapse: 'collapse' }}>
              <thead>
                <tr style={{ textAlign: 'left', color: 'var(--text-muted)', fontSize: '0.7rem', textTransform: 'uppercase' }}>
                  <th style={{ padding: '0.6rem' }}>User</th>
                  <th style={{ padding: '0.6rem' }}>Role</th>
                  <th style={{ padding: '0.6rem' }}>Pages</th>
                  <th style={{ padding: '0.6rem' }}>Devices</th>
                  <th style={{ padding: '0.6rem' }}>Status</th>
                  <th style={{ padding: '0.6rem' }}></th>
                </tr>
              </thead>
              <tbody>
                {users.map((u) => (
                  <tr key={u.username} style={{ borderTop: '1px solid var(--surface-glass-border)' }}>
                    <td style={{ padding: '0.6rem' }}>
                      <div style={{ fontWeight: 600 }}>{u.display_name}</div>
                      <div className="text-muted mono" style={{ fontSize: '0.72rem' }}>{u.username}</div>
                    </td>
                    <td style={{ padding: '0.6rem', textTransform: 'capitalize' }}>{u.role}</td>
                    <td style={{ padding: '0.6rem' }}>
                      {u.role === 'admin' ? (
                        <span className="text-muted">All (admin)</span>
                      ) : (
                        <span>{u.permissions.allowed_pages.length} / {PAGE_OPTIONS.length}</span>
                      )}
                    </td>
                    <td style={{ padding: '0.6rem' }}>
                      {u.role === 'admin' || u.permissions.allowed_devices === null
                        ? <span className="text-muted">All</span>
                        : <span>{u.permissions.allowed_devices.length} device(s)</span>}
                    </td>
                    <td style={{ padding: '0.6rem' }}>
                      {u.permissions.active
                        ? <span className="badge badge-none">Active</span>
                        : <span className="badge badge-critical">Revoked</span>}
                    </td>
                    <td style={{ padding: '0.6rem' }}>
                      {u.role !== 'admin' && (
                        <button onClick={() => setEditingUser(u)} className="btn btn-glass" style={{ fontSize: '0.74rem', padding: '0.32rem 0.7rem' }}>
                          Manage
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {editingUser && (
        <EditPermissionsModal
          user={editingUser}
          devices={devices}
          onClose={() => setEditingUser(null)}
          onSaved={() => { setEditingUser(null); load(); }}
        />
      )}
    </div>
  );
}

function CreateUserForm({ onClose, onCreated }) {
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [displayName, setDisplayName] = useState('');
  const [role, setRole] = useState('user');
  const [error, setError] = useState('');
  const [submitting, setSubmitting] = useState(false);

  async function handleSubmit(e) {
    e.preventDefault();
    setError('');
    setSubmitting(true);
    try {
      await api.createUser(username.trim(), password, displayName.trim(), role);
      onCreated();
      onClose();
    } catch (err) {
      setError(err.message);
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="glass" style={{ padding: '1.4rem' }}>
      <h3 style={{ fontSize: '0.9rem', marginBottom: '0.9rem' }}>Create new user</h3>
      <form onSubmit={handleSubmit} style={{ display: 'flex', gap: '0.75rem', flexWrap: 'wrap', alignItems: 'flex-end' }}>
        <Field label="Display name"><input className="input" value={displayName} onChange={(e) => setDisplayName(e.target.value)} required /></Field>
        <Field label="Username"><input className="input" value={username} onChange={(e) => setUsername(e.target.value)} required /></Field>
        <Field label="Password"><input className="input" type="password" value={password} onChange={(e) => setPassword(e.target.value)} required /></Field>
        <Field label="Role">
          <select className="input" value={role} onChange={(e) => setRole(e.target.value)}>
            <option value="user">User</option>
            <option value="admin">Admin</option>
          </select>
        </Field>
        <button type="submit" className="btn btn-primary" disabled={submitting}>{submitting ? 'Creating…' : 'Create'}</button>
        <button type="button" onClick={onClose} className="btn btn-glass">Cancel</button>
      </form>
      {error && <p style={{ color: 'var(--threat-critical)', fontSize: '0.8rem', marginTop: '0.7rem' }}>{error}</p>}
    </div>
  );
}

function Field({ label, children }) {
  return (
    <div style={{ flex: '1 1 140px' }}>
      <label style={{ fontSize: '0.72rem', color: 'var(--text-secondary)', display: 'block', marginBottom: '0.3rem' }}>{label}</label>
      {children}
    </div>
  );
}

function EditPermissionsModal({ user, devices, onClose, onSaved }) {
  const [allowedPages, setAllowedPages] = useState(user.permissions.allowed_pages);
  const [deviceMode, setDeviceMode] = useState(user.permissions.allowed_devices === null ? 'all' : 'specific');
  const [allowedDevices, setAllowedDevices] = useState(user.permissions.allowed_devices || []);
  const [active, setActive] = useState(user.permissions.active);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState('');

  function togglePage(page) {
    setAllowedPages((prev) => prev.includes(page) ? prev.filter((p) => p !== page) : [...prev, page]);
  }

  function toggleDevice(deviceId) {
    setAllowedDevices((prev) => prev.includes(deviceId) ? prev.filter((d) => d !== deviceId) : [...prev, deviceId]);
  }

  async function handleSave() {
    setSaving(true);
    setError('');
    try {
      await api.updateUserPermissions(user.username, {
        allowed_pages: allowedPages,
        allowed_devices: deviceMode === 'all' ? null : allowedDevices,
        active,
      });
      onSaved();
    } catch (err) {
      setError(err.message);
    } finally {
      setSaving(false);
    }
  }

  return (
    <div onClick={onClose} style={{ position: 'fixed', inset: 0, background: 'rgba(0,0,0,0.6)', backdropFilter: 'blur(4px)', display: 'flex', alignItems: 'center', justifyContent: 'center', zIndex: 100, padding: '1rem' }}>
      <div onClick={(e) => e.stopPropagation()} className="glass-strong" style={{ width: 480, maxWidth: '100%', padding: '1.75rem', maxHeight: '88vh', overflowY: 'auto' }}>
        <h2 style={{ fontSize: '1.1rem', marginBottom: '0.3rem' }}>Manage access — {user.display_name}</h2>
        <p className="text-muted mono" style={{ fontSize: '0.74rem', marginBottom: '1.25rem' }}>{user.username}</p>

        <div style={{ marginBottom: '1.4rem' }}>
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: '0.6rem' }}>
            <span style={{ fontSize: '0.85rem', fontWeight: 600 }}>Account status</span>
          </div>
          <div style={{ display: 'flex', gap: '0.5rem' }}>
            <button
              onClick={() => setActive(true)}
              className="btn"
              style={{ flex: 1, fontSize: '0.8rem', background: active ? 'var(--green-400)' : 'var(--surface-glass)', color: active ? 'var(--bg-base)' : 'var(--text-secondary)' }}
            >
              <ShieldCheck size={14} /> Active
            </button>
            <button
              onClick={() => setActive(false)}
              className="btn"
              style={{ flex: 1, fontSize: '0.8rem', background: !active ? 'var(--threat-critical)' : 'var(--surface-glass)', color: !active ? 'white' : 'var(--text-secondary)' }}
            >
              <ShieldOff size={14} /> Revoked
            </button>
          </div>
          {!active && (
            <p className="text-muted" style={{ fontSize: '0.74rem', marginTop: '0.5rem' }}>
              This user will be signed out immediately and unable to log back in until reactivated.
            </p>
          )}
        </div>

        <div style={{ marginBottom: '1.4rem' }}>
          <span style={{ fontSize: '0.85rem', fontWeight: 600, display: 'block', marginBottom: '0.6rem' }}>Page access</span>
          <div style={{ display: 'flex', flexDirection: 'column', gap: '0.4rem' }}>
            {PAGE_OPTIONS.map((p) => (
              <label key={p.value} style={{ display: 'flex', alignItems: 'center', gap: '0.6rem', fontSize: '0.84rem', cursor: 'pointer' }}>
                <input type="checkbox" checked={allowedPages.includes(p.value)} onChange={() => togglePage(p.value)} style={{ accentColor: 'var(--green-400)' }} />
                {p.label}
              </label>
            ))}
          </div>
        </div>

        <div style={{ marginBottom: '1.5rem' }}>
          <span style={{ fontSize: '0.85rem', fontWeight: 600, display: 'block', marginBottom: '0.6rem' }}>Device access</span>
          <div style={{ display: 'flex', gap: '0.5rem', marginBottom: '0.7rem' }}>
            <button onClick={() => setDeviceMode('all')} className="btn" style={{ flex: 1, fontSize: '0.78rem', background: deviceMode === 'all' ? 'var(--green-400)' : 'var(--surface-glass)', color: deviceMode === 'all' ? 'var(--bg-base)' : 'var(--text-secondary)' }}>
              All devices
            </button>
            <button onClick={() => setDeviceMode('specific')} className="btn" style={{ flex: 1, fontSize: '0.78rem', background: deviceMode === 'specific' ? 'var(--green-400)' : 'var(--surface-glass)', color: deviceMode === 'specific' ? 'var(--bg-base)' : 'var(--text-secondary)' }}>
              Specific devices
            </button>
          </div>
          {deviceMode === 'specific' && (
            devices.length === 0 ? (
              <p className="text-muted" style={{ fontSize: '0.78rem' }}>No devices reporting yet.</p>
            ) : (
              <div style={{ display: 'flex', flexDirection: 'column', gap: '0.35rem', maxHeight: 160, overflowY: 'auto' }}>
                {devices.map((d) => (
                  <label key={d.device_id} style={{ display: 'flex', alignItems: 'center', gap: '0.6rem', fontSize: '0.82rem', cursor: 'pointer' }}>
                    <input type="checkbox" checked={allowedDevices.includes(d.device_id)} onChange={() => toggleDevice(d.device_id)} style={{ accentColor: 'var(--green-400)' }} />
                    {d.device_id}
                  </label>
                ))}
              </div>
            )
          )}
        </div>

        {error && <p style={{ color: 'var(--threat-critical)', fontSize: '0.8rem', marginBottom: '1rem' }}>{error}</p>}

        <div style={{ display: 'flex', gap: '0.6rem' }}>
          <button onClick={handleSave} disabled={saving} className="btn btn-primary" style={{ flex: 1, justifyContent: 'center' }}>
            <Save size={14} /> {saving ? 'Saving…' : 'Save changes'}
          </button>
          <button onClick={onClose} className="btn btn-glass">Cancel</button>
        </div>
      </div>
    </div>
  );
}
