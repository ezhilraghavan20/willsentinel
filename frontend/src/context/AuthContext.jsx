import { createContext, useContext, useState, useCallback } from 'react';
import { api } from '../api/client';

const AuthContext = createContext(null);

export function AuthProvider({ children }) {
  const [session, setSession] = useState(() => api.getSession());

  const login = useCallback(async (username, password) => {
    const data = await api.login(username, password);
    setSession({
      token: data.access_token,
      role: data.role,
      displayName: data.display_name,
      permissions: data.permissions,
    });
    return data;
  }, []);

  const logout = useCallback(() => {
    api.logout();
    setSession(null);
  }, []);

  const isAdmin = session?.role === 'admin';

  const canAccessPage = useCallback((page) => {
    if (isAdmin) return true;
    return session?.permissions?.allowed_pages?.includes(page) ?? true;
  }, [session, isAdmin]);

  return (
    <AuthContext.Provider value={{ session, login, logout, isAdmin, canAccessPage }}>
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth() {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error('useAuth must be used within AuthProvider');
  return ctx;
}
