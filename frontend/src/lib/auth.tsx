import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from "react";
import { api, getToken, onUnauthorized, setToken } from "./api";
import type { TokenResponse, User } from "./types";

interface AuthState {
  user: User | null;
  permissions: Set<string>;
  ready: boolean;
  login: (username: string, password: string) => Promise<void>;
  logout: () => void;
  can: (permission: string) => boolean;
}

const AuthContext = createContext<AuthState | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<User | null>(null);
  const [permissions, setPermissions] = useState<Set<string>>(new Set());
  const [ready, setReady] = useState(false);

  const apply = useCallback((resp: TokenResponse | null) => {
    setUser(resp?.user ?? null);
    setPermissions(new Set(resp?.permissions ?? []));
  }, []);

  const logout = useCallback(() => {
    setToken(null);
    apply(null);
  }, [apply]);

  useEffect(() => {
    onUnauthorized(() => apply(null));
    if (!getToken()) {
      setReady(true);
      return;
    }
    api<TokenResponse>("/auth/me")
      .then(apply)
      .catch(() => logout())
      .finally(() => setReady(true));
  }, [apply, logout]);

  const login = useCallback(
    async (username: string, password: string) => {
      const resp = await api<TokenResponse>("/auth/login", { method: "POST", body: { username, password } });
      setToken(resp.access_token);
      apply(resp);
    },
    [apply],
  );

  const value = useMemo<AuthState>(
    () => ({ user, permissions, ready, login, logout, can: (p) => permissions.has(p) }),
    [user, permissions, ready, login, logout],
  );
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthState {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error("useAuth outside AuthProvider");
  return ctx;
}
