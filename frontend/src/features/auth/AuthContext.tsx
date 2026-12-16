import * as React from "react";
import { useQueryClient } from "@tanstack/react-query";
import { api, setCsrfToken, setSessionExpiredHandler } from "@/services/api";
import type { AuthConfig, MePermissionsResponse, SessionUser } from "@/types/api";

interface AuthContextValue {
  loading: boolean;
  authenticated: boolean;
  user: SessionUser | null;
  permissions: string[];
  expiresAt: number | null;
  authConfig: AuthConfig | null;
  sessionExpiredNotice: boolean;
  clearSessionExpiredNotice: () => void;
  refreshSession: () => Promise<void>;
  demoLogin: (userId: string) => Promise<void>;
  logout: () => Promise<void>;
  hasPermission: (perm: string) => boolean;
  hasRole: (role: string) => boolean;
}

const AuthContext = React.createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const queryClient = useQueryClient();
  const [loading, setLoading] = React.useState(true);
  const [user, setUser] = React.useState<SessionUser | null>(null);
  const [permissions, setPermissions] = React.useState<string[]>([]);
  const [expiresAt, setExpiresAt] = React.useState<number | null>(null);
  const [authConfig, setAuthConfig] = React.useState<AuthConfig | null>(null);
  const [sessionExpiredNotice, setSessionExpiredNotice] = React.useState(false);

  const prevIdentityRef = React.useRef<string | null>(null);

  const applyUnauthenticated = React.useCallback(
    (expired = false) => {
      setCsrfToken(null);
      setUser(null);
      setPermissions([]);
      setExpiresAt(null);
      prevIdentityRef.current = null;
      queryClient.clear();
      if (expired) {
        setSessionExpiredNotice(true);
      }
    },
    [queryClient]
  );

  const refreshSession = React.useCallback(async () => {
    try {
      const [cfgRes, sessionRes] = await Promise.all([
        api.getAuthConfig().catch(() => null),
        api.getSession(),
      ]);
      if (cfgRes) {
        setAuthConfig(cfgRes);
      }
      if (!sessionRes.authenticated || !sessionRes.user) {
        applyUnauthenticated(false);
        return;
      }

      const nextIdentity = `${sessionRes.user.tenant_id}:${sessionRes.user.user_id}`;
      if (prevIdentityRef.current && prevIdentityRef.current !== nextIdentity) {
        // Strict tenant & user cache isolation on identity switch
        queryClient.clear();
      }
      prevIdentityRef.current = nextIdentity;
      setCsrfToken(sessionRes.csrf_token);
      setUser(sessionRes.user);
      setExpiresAt(sessionRes.expires_at);
      setSessionExpiredNotice(false);

      try {
        const permRes: MePermissionsResponse = await api.getMyPermissions();
        setPermissions(
          Array.isArray(permRes.admin_actions)
            ? permRes.admin_actions
            : Array.isArray(permRes.permissions)
              ? permRes.permissions
              : []
        );
      } catch {
        setPermissions([]);
      }
    } finally {
      setLoading(false);
    }
  }, [applyUnauthenticated, queryClient]);

  React.useEffect(() => {
    setSessionExpiredHandler(() => {
      applyUnauthenticated(true);
    });
    return () => setSessionExpiredHandler(null);
  }, [applyUnauthenticated]);

  React.useEffect(() => {
    void refreshSession();
  }, [refreshSession]);

  const demoLogin = React.useCallback(
    async (userId: string) => {
      queryClient.clear();
      const res = await api.demoLogin(userId);
      setCsrfToken(res.csrf_token);
      if (res.user) {
        prevIdentityRef.current = `${res.user.tenant_id}:${res.user.user_id}`;
      }
      await refreshSession();
    },
    [queryClient, refreshSession]
  );

  const logout = React.useCallback(async () => {
    try {
      await api.logout();
    } catch {
      // Clear local session state even if network/OIDC endpoint fails
    } finally {
      applyUnauthenticated(false);
    }
  }, [applyUnauthenticated]);

  const hasPermission = React.useCallback(
    (perm: string) => Array.isArray(permissions) && permissions.includes(perm),
    [permissions]
  );

  const hasRole = React.useCallback(
    (role: string) => Array.isArray(user?.roles) && user.roles.includes(role),
    [user]
  );

  const value = React.useMemo<AuthContextValue>(
    () => ({
      loading,
      authenticated: Boolean(user),
      user,
      permissions,
      expiresAt,
      authConfig,
      sessionExpiredNotice,
      clearSessionExpiredNotice: () => setSessionExpiredNotice(false),
      refreshSession,
      demoLogin,
      logout,
      hasPermission,
      hasRole,
    }),
    [
      loading,
      user,
      permissions,
      expiresAt,
      authConfig,
      sessionExpiredNotice,
      refreshSession,
      demoLogin,
      logout,
      hasPermission,
      hasRole,
    ]
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthContextValue {
  const ctx = React.useContext(AuthContext);
  if (!ctx) throw new Error("useAuth must be used within AuthProvider");
  return ctx;
}
