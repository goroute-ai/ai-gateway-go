import React, { createContext, useContext, useState, useEffect, useCallback, ReactNode } from 'react';
import { useQueryClient } from '@tanstack/react-query';
import { adminApi, authApi } from '../api/admin';
import { setCsrfToken, setDeprecatedKeyHandler } from '../api/client';
import type { OperatorContext, User } from '../types';

export type AuthMode = 'none' | 'session' | 'master_key';

interface AuthContextType {
  adminKey: string;
  setAdminKey: (key: string) => void;
  unlockWithKey: (key: string) => Promise<void>;
  authMode: AuthMode;
  operator: OperatorContext | null;
  currentUser: User | null;
  csrfToken: string | null;
  deprecatedKeyRevokeAt: string | null;
  isBootstrapping: boolean;
  isUnlocked: boolean;
  sessionVersion: number;
  lock: () => Promise<void>;
  logout: () => Promise<void>;
  activeOrgId: string;
  setActiveOrgId: (orgId: string) => void;
  capturedVirtualKey: string | null;
  setCapturedVirtualKey: (key: string | null) => void;
  lastIssuedKey: string | null;
  setLastIssuedKey: (key: string | null) => void;
}

const AuthContext = createContext<AuthContextType | undefined>(undefined);

export const AuthProvider: React.FC<{ children: ReactNode }> = ({ children }) => {
  const queryClient = useQueryClient();
  const [adminKey, setAdminKey] = useState<string>('');
  const [authMode, setAuthMode] = useState<AuthMode>('none');
  const [operator, setOperator] = useState<OperatorContext | null>(null);
  const [currentUser, setCurrentUser] = useState<User | null>(null);
  const [csrfTokenState, setCsrfTokenState] = useState<string | null>(null);
  const [deprecatedKeyRevokeAt, setDeprecatedKeyRevokeAt] = useState<string | null>(null);
  const [isBootstrapping, setIsBootstrapping] = useState<boolean>(true);
  const [activeOrgId, setActiveOrgId] = useState<string>('');
  const [capturedVirtualKey, setCapturedVirtualKey] = useState<string | null>(null);
  const [sessionVersion, setSessionVersion] = useState<number>(0);

  const isUnlocked = authMode === 'session' || adminKey.trim().length > 0;

  const syncCsrf = useCallback((token: string | null) => {
    setCsrfTokenState(token);
    setCsrfToken(token);
  }, []);

  const applyOrgs = useCallback((list?: Array<{ id: string }>, preferred?: string) => {
    if (list && list.length > 0) {
      setActiveOrgId((prev) => {
        if (preferred && list.some((o) => o.id === preferred)) return preferred;
        if (list.some((o) => o.id === prev)) return prev;
        return list[0].id;
      });
    } else if (preferred) {
      setActiveOrgId(preferred);
    }
  }, []);

  const syncOrgSelection = useCallback(async (key: string, preferredOrgId?: string, role?: string) => {
    const canList = role === 'platform_admin' || role === 'org_admin' || role === 'org_viewer';
    if (!canList) {
      if (preferredOrgId) setActiveOrgId(preferredOrgId);
      return;
    }
    try {
      const orgs = await adminApi.listOrgs(key);
      applyOrgs(orgs?.data, preferredOrgId);
    } catch {
      if (preferredOrgId) setActiveOrgId(preferredOrgId);
    }
  }, [applyOrgs]);

  useEffect(() => {
    setDeprecatedKeyHandler((revokeAt) => {
      setDeprecatedKeyRevokeAt((prev) => revokeAt || prev || 'scheduled');
    });
    return () => setDeprecatedKeyHandler(null);
  }, []);

  // Bootstrap existing Control Plane cookie session via GET /auth/me on mount
  useEffect(() => {
    let active = true;
    (async () => {
      try {
        const me = await authApi.getMe();
        if (!active) return;
        const csrf = me.csrf_token || me.operator?.csrf_token || null;
        syncCsrf(csrf);
        setOperator(me.operator);
        setCurrentUser(me.user || null);
        setDeprecatedKeyRevokeAt(me.operator?.deprecated_key_revoke_at || null);
        setAuthMode(me.operator?.auth_method === 'session' ? 'session' : 'master_key');
        setSessionVersion((v) => v + 1);
        await syncOrgSelection('', me.operator?.org_id, me.operator?.role);
      } catch {
        if (!active) return;
        syncCsrf(null);
        setAuthMode('none');
      } finally {
        if (active) setIsBootstrapping(false);
      }
    })();
    return () => {
      active = false;
    };
  }, [syncCsrf, syncOrgSelection]);

  const unlockWithKey = async (rawKey: string): Promise<void> => {
    const trimmed = rawKey.trim();
    if (!trimmed) {
      setAdminKey('');
      throw new Error('Master Admin Key is required.');
    }
    try {
      // Authenticate via /auth/me first so scoped roles (including team_admin) are not
      // locked out by GET /admin/v1/organizations (which requires org-level scope).
      const me = await authApi.getMe(trimmed);
      const meOp: OperatorContext = me.operator || {
        actor_id: 'operator',
        role: 'org_viewer',
        auth_method: 'master_key',
      };
      setCurrentUser(me.user || null);
      if (meOp.deprecated_key_revoke_at) {
        setDeprecatedKeyRevokeAt(meOp.deprecated_key_revoke_at);
      } else {
        setDeprecatedKeyRevokeAt(null);
      }
      syncCsrf(null);
      setAdminKey(trimmed);
      setOperator(meOp);
      setAuthMode('master_key');
      setSessionVersion((v) => v + 1);
      queryClient.clear();
      await syncOrgSelection(trimmed, meOp.org_id, meOp.role);
    } catch (err) {
      setAdminKey('');
      setAuthMode('none');
      setOperator(null);
      setCurrentUser(null);
      queryClient.clear();
      throw err;
    }
  };

  const lock = async (): Promise<void> => {
    let endSessionURL: string | undefined;
    if (authMode === 'session') {
      try {
        const res = await authApi.logout();
        endSessionURL = res?.end_session_url;
      } catch {
        // Always clear local session state even if server session already expired
      }
    }
    setAdminKey('');
    setAuthMode('none');
    setOperator(null);
    setCurrentUser(null);
    syncCsrf(null);
    setDeprecatedKeyRevokeAt(null);
    setActiveOrgId('');
    setCapturedVirtualKey(null);
    setSessionVersion((v) => v + 1);
    queryClient.clear();
    if (endSessionURL) {
      try {
        const parsed = new URL(endSessionURL);
        if (parsed.protocol === 'https:' || parsed.protocol === 'http:') {
          window.location.assign(parsed.toString());
        }
      } catch {
        // Ignore malformed or non-HTTP(S) end_session_url
      }
    }
  };

  return (
    <AuthContext.Provider
      value={{
        adminKey,
        setAdminKey,
        unlockWithKey,
        authMode,
        operator,
        currentUser,
        csrfToken: csrfTokenState,
        deprecatedKeyRevokeAt,
        isBootstrapping,
        isUnlocked,
        sessionVersion,
        lock,
        logout: lock,
        activeOrgId,
        setActiveOrgId,
        capturedVirtualKey,
        setCapturedVirtualKey,
        lastIssuedKey: capturedVirtualKey,
        setLastIssuedKey: setCapturedVirtualKey,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
};

export const useAuth = (): AuthContextType => {
  const context = useContext(AuthContext);
  if (!context) {
    throw new Error('useAuth must be used within an AuthProvider');
  }
  return context;
};
