import { createContext, useContext, useState, useEffect, useCallback, useMemo } from 'react';
import {
  installAuthFetchInterceptor,
  setCSRFToken,
  clearCSRFToken,
} from '../utils/authClient';

const defaultContext = {
  loading: false,
  setupRequired: false,
  authenticated: true,
  publicMode: false,
  rpId: 'localhost',
  user: null,
  isAdmin: false,
  authError: null,
  refreshStatus: async () => {},
  completeLogin: () => {},
  logout: async () => {},
};

const AuthContext = createContext(defaultContext);

export function AuthProvider({ children }) {
  const [loading, setLoading] = useState(true);
  const [setupRequired, setSetupRequired] = useState(false);
  const [authenticated, setAuthenticated] = useState(false);
  const [publicMode, setPublicMode] = useState(false);
  const [rpId, setRpId] = useState('localhost');
  const [user, setUser] = useState(null);
  const [authError, setAuthError] = useState(null);

  const handleUnauthorized = useCallback(() => {
    clearCSRFToken();
    setAuthenticated(false);
    setUser(null);
  }, []);

  const refreshStatus = useCallback(async () => {
    setLoading(true);
    setAuthError(null);
    try {
      const res = await fetch('/api/auth/status', { credentials: 'include' });
      if (!res.ok) {
        throw new Error(`Auth status returned HTTP ${res.status}`);
      }
      const data = await res.json();
      setSetupRequired(Boolean(data.setup_required));
      setAuthenticated(Boolean(data.authenticated));
      setPublicMode(Boolean(data.public_mode));
      setRpId(data.rp_id || 'localhost');
      setUser(data.user || null);
      if (data.csrf_token) {
        setCSRFToken(data.csrf_token);
      } else if (!data.authenticated) {
        clearCSRFToken();
      }
    } catch (err) {
      setAuthError(err.message || 'Unable to reach Ars0n API');
      setAuthenticated(false);
      setUser(null);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    installAuthFetchInterceptor({ onUnauthorized: handleUnauthorized });
    refreshStatus();
  }, [handleUnauthorized, refreshStatus]);

  const completeLogin = useCallback((payload) => {
    if (payload && payload.csrf_token) {
      setCSRFToken(payload.csrf_token);
    }
    setSetupRequired(false);
    setAuthenticated(true);
    if (payload && payload.user) {
      setUser(payload.user);
    }
  }, []);

  const logout = useCallback(async () => {
    try {
      await fetch('/api/auth/logout', { method: 'POST', credentials: 'include' });
    } catch {
      // Clear local session state even if network call fails.
    } finally {
      clearCSRFToken();
      setAuthenticated(false);
      setUser(null);
    }
  }, []);

  const value = useMemo(
    () => ({
      loading,
      setupRequired,
      authenticated,
      publicMode,
      rpId,
      user,
      isAdmin: Boolean(user && user.role === 'admin'),
      authError,
      refreshStatus,
      completeLogin,
      logout,
    }),
    [loading, setupRequired, authenticated, publicMode, rpId, user, authError, refreshStatus, completeLogin, logout]
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth() {
  return useContext(AuthContext);
}
