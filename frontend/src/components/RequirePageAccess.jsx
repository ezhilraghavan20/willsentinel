import { Navigate } from 'react-router-dom';
import { useAuth } from '../context/AuthContext';

export default function RequirePageAccess({ page, children }) {
  const { canAccessPage } = useAuth();
  if (!canAccessPage(page)) return <Navigate to="/" replace />;
  return children;
}
