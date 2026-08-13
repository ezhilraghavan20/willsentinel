import { BrowserRouter, Routes, Route, Navigate } from 'react-router-dom';
import { AuthProvider, useAuth } from './context/AuthContext';
import AppShell from './components/AppShell';
import RequireAdmin from './components/RequireAdmin';
import RequirePageAccess from './components/RequirePageAccess';
import LandingPage from './pages/LandingPage';
import LoginPage from './pages/LoginPage';
import DashboardPage from './pages/DashboardPage';
import FlowsPage from './pages/FlowsPage';
import DevicesPage from './pages/DevicesPage';
import SecurityPage from './pages/SecurityPage';
import ThreatIntelPage from './pages/ThreatIntelPage';
import AccessManagementPage from './pages/AccessManagementPage';
import './theme.css';

function AppRoutes() {
  const { session } = useAuth();

  return (
    <Routes>
      {/* Public landing page — always accessible */}
      <Route path="/" element={<LandingPage />} />

      {/* Auth */}
      <Route path="/login" element={session ? <Navigate to="/dashboard" replace /> : <LoginPage />} />

      {/* Protected dashboard routes */}
      {session ? (
        <Route path="/dashboard" element={<AppShell />}>
          <Route index element={<RequirePageAccess page="dashboard"><DashboardPage /></RequirePageAccess>} />
          <Route path="flows"    element={<RequirePageAccess page="flows"><FlowsPage /></RequirePageAccess>} />
          <Route path="devices"  element={<RequirePageAccess page="devices"><DevicesPage /></RequirePageAccess>} />
          <Route path="security"     element={<RequireAdmin><SecurityPage /></RequireAdmin>} />
          <Route path="threat-intel" element={<RequirePageAccess page="threat_intel"><ThreatIntelPage /></RequirePageAccess>} />
          <Route path="access"       element={<RequireAdmin><AccessManagementPage /></RequireAdmin>} />
        </Route>
      ) : (
        <Route path="/dashboard/*" element={<Navigate to="/login" replace />} />
      )}

      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  );
}

export default function App() {
  return (
    <AuthProvider>
      <BrowserRouter>
        <AppRoutes />
      </BrowserRouter>
    </AuthProvider>
  );
}
