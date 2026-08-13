const BACKEND_URL = import.meta.env.VITE_BACKEND_URL || 'http://localhost:8000';

function getToken() {
  return localStorage.getItem('willsentinel_token');
}

async function request(path, { method = 'GET', body, params, isForm = false } = {}) {
  const token = getToken();
  let url = `${BACKEND_URL}${path}`;

  if (params) {
    const filtered = Object.fromEntries(
      Object.entries(params).filter(([_, v]) => v !== undefined && v !== null && v !== '')
    );
    const query = new URLSearchParams(filtered).toString();
    if (query) url += `?${query}`;
  }

  const headers = {};
  if (token) headers['Authorization'] = `Bearer ${token}`;
  if (body && !isForm) headers['Content-Type'] = 'application/json';

  const res = await fetch(url, {
    method,
    headers,
    body: isForm ? body : body ? JSON.stringify(body) : undefined,
  });

  if (!res.ok) {
    let detail = `Request failed (${res.status})`;
    try { const data = await res.json(); detail = data.detail || detail; } catch (_) {}
    if (res.status === 401 && !path.includes('/auth/login')) {
      api.logout();
      window.location.href = '/login';
      return;
    }
    if (res.status === 403 && detail.includes('revoked')) {
      api.logout();
      window.location.reload();
    }
    throw new Error(detail);
  }

  if (res.status === 204) return null;
  return res.json();
}

export const api = {
  // ── Auth ────────────────────────────────────────────────────────────────────
  async login(username, password) {
    const form = new URLSearchParams({ username, password });
    const data = await request('/api/auth/login', { method: 'POST', body: form, isForm: true });
    localStorage.setItem('willsentinel_token', data.access_token);
    localStorage.setItem('willsentinel_role', data.role);
    localStorage.setItem('willsentinel_display_name', data.display_name);
    localStorage.setItem('willsentinel_permissions', JSON.stringify(data.permissions));
    return data;
  },

  logout() {
    localStorage.removeItem('willsentinel_token');
    localStorage.removeItem('willsentinel_role');
    localStorage.removeItem('willsentinel_display_name');
    localStorage.removeItem('willsentinel_permissions');
  },

  getSession() {
    const token = getToken();
    if (!token) return null;
    let permissions = { allowed_pages: ['dashboard', 'flows', 'devices', 'services'], allowed_devices: null, active: true };
    try { permissions = JSON.parse(localStorage.getItem('willsentinel_permissions')) || permissions; } catch (_) {}
    return {
      token,
      role: localStorage.getItem('willsentinel_role'),
      displayName: localStorage.getItem('willsentinel_display_name'),
      permissions,
    };
  },

  // ── Dashboard ───────────────────────────────────────────────────────────────
  getDashboardStats() { return request('/api/dashboard/stats'); },
  getFlows(params = {}) {
    return request('/api/dashboard/flows', { params }).then(d => d || []);
  },
  getFlowDetail(flowId) { return request(`/api/dashboard/flows/${flowId}`); },
  markFalsePositive(flowId) { return request(`/api/dashboard/flows/${flowId}/false-positive`, { method: 'POST' }); },
  getDevices() { return request('/api/dashboard/devices'); },
  getAnomalyModelStatus() { return request('/api/dashboard/anomaly-model-status'); },

  // ── Security ────────────────────────────────────────────────────────────────
  blockIp(ip, reason) { return request('/api/security/block-ip', { method: 'POST', params: { ip, reason } }); },
  unblockIp(ip) { return request('/api/security/unblock-ip', { method: 'POST', params: { ip } }); },
  getBlockedIps() { return request('/api/security/blocked-ips'); },

  // ── Device isolation / diagnostics / recovery ───────────────────────────────
  isolateDevice(deviceId) { return request(`/api/devices/${deviceId}/isolate`, { method: 'POST' }); },
  runDiagnostics(deviceId) { return request(`/api/devices/${deviceId}/diagnostics`); },
  recoverDevice(deviceId) { return request(`/api/devices/${deviceId}/recover`, { method: 'POST' }); },
  getIsolationStatus(deviceId) { return request(`/api/devices/${deviceId}/isolation-status`); },

  // ── Org Services ────────────────────────────────────────────────────────────
  sslCheck(hostname, port = 443) { return request('/api/services/ssl-check', { params: { hostname, port } }); },
  passwordExposureCheck(password) { return request('/api/services/password-exposure-check', { params: { password } }); },
  emailSecurityAudit(domain) { return request('/api/services/email-security-audit', { params: { domain } }); },
  dnsIntelligence(domain) { return request('/api/services/dns-intelligence', { params: { domain } }); },
  whoisLookup(query) { return request('/api/services/whois', { params: { query } }); },
  getFlaggedIps(hours = 24) { return request('/api/threat-intel/flagged-ips', { params: { hours } }); },
  getThreatIpDetail(ip) { return request(`/api/threat-intel/ip/${ip}`); },
  localPortScan() { return request('/api/services/local-port-scan'); },

  // ── User management ─────────────────────────────────────────────────────────
  listUsers() { return request('/api/auth/users'); },
  createUser(username, password, displayName, role = 'user') {
    return request('/api/auth/users', { method: 'POST', params: { username, password, display_name: displayName, role } });
  },
  updateUserPermissions(username, update) {
    return request(`/api/auth/users/${username}/permissions`, { method: 'PATCH', body: update });
  },

  // ── WebSocket ────────────────────────────────────────────────────────────────
  connectLiveSocket(onMessage) {
    const wsUrl = BACKEND_URL.replace('http', 'ws') + '/ws/live';
    const ws = new WebSocket(wsUrl);
    ws.onmessage = (event) => { try { onMessage(JSON.parse(event.data)); } catch (_) {} };
    return ws;
  },
};
