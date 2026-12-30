import { createContext, useContext, useState, useEffect, useCallback, useMemo } from 'react';
import {
  installAuthFetchInterceptor,
  setCSRFToken,
  clearCSRFToken,
  DATABASE_DOWN_TEXT,
} from '../utils/authClient';

const DATABASE_RETRY_MS = 5000;

const defaultContext = {
  loading: false,
  setupRequired: false,
  authenticated: true,
  publicMode: false,
  customToolsEnabled: false,
  rpId: 'localhost',
  user: null,
  isAdmin: false,
  authError: null,
  databaseDown: false,
  statusKnown: true,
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
  const [customToolsEnabled, setCustomToolsEnabled] = useState(false);
  const [rpId, setRpId] = useState('localhost');
  const [user, setUser] = useState(null);
  const [authError, setAuthError] = useState(null);
  const [databaseDown, setDatabaseDown] = useState(false);
  const [statusKnown, setStatusKnown] = useState(false);

  const handleUnauthorized = useCallback(() => {
    clearCSRFToken();
    setAuthenticated(false);
    setUser(null);
  }, []);

  const readStatus = useCallback(async () => {
    try {
      const res = await fetch('/api/auth/status', { credentials: 'include' });
      if (res.status === 503) {
        const data = await res.json().catch(() => ({}));
        if (data.error === 'database_unavailable') {
          setDatabaseDown(true);
          throw new Error(DATABASE_DOWN_TEXT);
        }
      }
      if (!res.ok) {
        throw new Error(`Auth status returned HTTP ${res.status}`);
      }
      const data = await res.json();
      setSetupRequired(Boolean(data.setup_required));
      setAuthenticated(Boolean(data.authenticated));
      setPublicMode(Boolean(data.public_mode));
      setCustomToolsEnabled(Boolean(data.custom_tools_enabled));
      setRpId(data.rp_id || 'localhost');
      setUser(data.user || null);
      if (data.csrf_token) {
        setCSRFToken(data.csrf_token);
      } else if (!data.authenticated) {
        clearCSRFToken();
      }
      setAuthError(null);
      setDatabaseDown(false);
      setStatusKnown(true);
    } catch (err) {
      // No answer says nothing about the session, so a signed-in person stays signed in.
      setAuthError(err.message || 'Unable to reach Ars0n API');
    }
  }, []);

  const refreshStatus = useCallback(async () => {
    setLoading(true);
    setAuthError(null);
    await readStatus();
    setLoading(false);
  }, [readStatus]);

  useEffect(() => {
    installAuthFetchInterceptor({
      onUnauthorized: handleUnauthorized,
      onDatabaseDown: () => setDatabaseDown(true),
    });
    refreshStatus();
  }, [handleUnauthorized, refreshStatus]);

  useEffect(() => {
    if (!databaseDown) return undefined;
    const timer = setInterval(readStatus, DATABASE_RETRY_MS);
    return () => clearInterval(timer);
  }, [databaseDown, readStatus]);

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
      customToolsEnabled,
      rpId,
      user,
      isAdmin: Boolean(user && user.role === 'admin'),
      authError,
      databaseDown,
      statusKnown,
      refreshStatus,
      completeLogin,
      logout,
    }),
    [loading, setupRequired, authenticated, publicMode, customToolsEnabled, rpId, user, authError, databaseDown, statusKnown, refreshStatus, completeLogin, logout]
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth() {
  return useContext(AuthContext);
}
