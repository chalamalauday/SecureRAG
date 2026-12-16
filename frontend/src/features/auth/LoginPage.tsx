import * as React from "react";
import { useQuery } from "@tanstack/react-query";
import { useNavigate } from "react-router-dom";
import { ArrowRight, KeyRound, Lock, Shield, ShieldCheck, UserCheck } from "lucide-react";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { useAuth } from "@/features/auth/AuthContext";
import { api, ApiClientError } from "@/services/api";

export function LoginPage() {
  const { authConfig, sessionExpiredNotice, demoLogin, refreshSession, authenticated, user } =
    useAuth();
  const navigate = useNavigate();
  const [signingInId, setSigningInId] = React.useState<string | null>(null);
  const [errorMsg, setErrorMsg] = React.useState<string | null>(null);

  const demoQuery = useQuery({
    queryKey: ["demo-profiles"],
    queryFn: () => api.getDemoProfiles(),
    enabled: Boolean(authConfig?.demo_enabled),
    retry: false,
  });

  const handleOidcLogin = () => {
    window.location.assign("/api/v1/auth/login?redirect_to=/chat");
  };

  const handleDemoSignIn = async (userId: string) => {
    setErrorMsg(null);
    setSigningInId(userId);
    try {
      await demoLogin(userId);
      navigate("/chat");
    } catch (err) {
      if (err instanceof ApiClientError) {
        setErrorMsg(err.message);
      } else {
        setErrorMsg("Unable to sign in with selected demonstration account.");
      }
      await refreshSession();
    } finally {
      setSigningInId(null);
    }
  };

  return (
    <div className="flex min-h-screen flex-col items-center justify-center bg-background px-4 py-10">
      <div className="w-full max-w-4xl space-y-6">
        <div className="flex flex-col items-center text-center">
          <div className="flex h-12 w-12 items-center justify-center rounded-xl bg-primary text-primary-foreground shadow-sm">
            <Shield className="h-6 w-6 text-accent" />
          </div>
          <h1 className="mt-4 text-2xl font-semibold tracking-tight">
            SecureRAG Enterprise Workspace
          </h1>
          <p className="mt-1 max-w-xl text-sm text-muted-foreground">
            Permission-aware retrieval-augmented generation backed by Keycloak OIDC, PostgreSQL
            Row-Level Security, and local grounded inference.
          </p>
        </div>

        {sessionExpiredNotice && (
          <Alert variant="warning">
            Your enterprise session has expired or was invalidated. Please sign in again to
            continue.
          </Alert>
        )}

        {errorMsg && <Alert variant="destructive">{errorMsg}</Alert>}

        {authenticated && user && (
          <Alert variant="success" className="flex flex-wrap items-center justify-between gap-3">
            <div>
              Currently authenticated as <strong>{user.user_id}</strong> ({user.tenant_id} ·{" "}
              {user.department_id}).
            </div>
            <Button size="sm" onClick={() => navigate("/chat")}>
              Return to workspace
              <ArrowRight className="h-3.5 w-3.5" />
            </Button>
          </Alert>
        )}

        <div className="grid gap-6 md:grid-cols-5">
          {/* Primary Enterprise SSO */}
          <Card className="md:col-span-2">
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <KeyRound className="h-4 w-4 text-accent" />
                Enterprise Single Sign-On
              </CardTitle>
              <CardDescription>
                Authenticate via Keycloak Authorization Code Flow with PKCE (S256). Access tokens
                stay server-side in HttpOnly sessions.
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <Button className="w-full" size="lg" onClick={handleOidcLogin}>
                <Lock className="h-4 w-4" />
                Sign in with Keycloak SSO
              </Button>

              <div className="space-y-2 rounded-md border bg-muted/40 p-3 text-xs text-muted-foreground">
                <div className="flex items-center gap-1.5 font-medium text-foreground">
                  <ShieldCheck className="h-3.5 w-3.5 text-accent" />
                  Zero Client-Side Role Trust
                </div>
                <p>
                  Every query resolves issuer-subject identity and evaluates RBAC, ABAC, ACL, and
                  PostgreSQL FORCE RLS inside the backend transaction.
                </p>
              </div>
            </CardContent>
          </Card>

          {/* Development / Academic Demo Account Switcher */}
          <Card className="md:col-span-3">
            <CardHeader>
              <CardTitle className="flex items-center justify-between gap-2">
                <span className="flex items-center gap-2">
                  <UserCheck className="h-4 w-4 text-accent" />
                  Authorized Demo Profiles
                </span>
                {authConfig?.demo_enabled ? (
                  <Badge variant="accent">Development Mode</Badge>
                ) : (
                  <Badge variant="secondary">Disabled in Production</Badge>
                )}
              </CardTitle>
              <CardDescription>
                Each profile creates a genuine Keycloak-authenticated session with independent
                database isolation. No passwords or tokens are stored in browser JS.
              </CardDescription>
            </CardHeader>
            <CardContent>
              {!authConfig?.demo_enabled ? (
                <p className="text-xs text-muted-foreground">
                  Demo profile shortcuts are disabled in this environment. Use Enterprise SSO to
                  sign in.
                </p>
              ) : demoQuery.isLoading ? (
                <div className="grid gap-2.5 sm:grid-cols-2">
                  {[1, 2, 3, 4].map((n) => (
                    <Skeleton key={n} className="h-24 w-full" />
                  ))}
                </div>
              ) : (
                <div className="grid gap-2.5 sm:grid-cols-2">
                  {(demoQuery.data?.profiles ?? []).map((prof) => (
                    <button
                      key={prof.user_id}
                      type="button"
                      disabled={signingInId !== null}
                      onClick={() => void handleDemoSignIn(prof.user_id)}
                      className="flex flex-col items-start justify-between rounded-lg border bg-background p-3 text-left transition-colors hover:border-accent hover:bg-secondary/40 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring disabled:opacity-50"
                    >
                      <div className="flex w-full items-center justify-between gap-2">
                        <span className="text-xs font-semibold text-foreground">
                          {prof.label}
                        </span>
                        <Badge variant="outline" className="shrink-0 text-[10px]">
                          {typeof prof.clearance === "number"
                            ? `L${prof.clearance}`
                            : Array.isArray(prof.roles)
                              ? prof.roles[0]
                              : String(prof.roles).split(" ")[0]}
                        </Badge>
                      </div>
                      <div className="mt-1 text-[11px] text-muted-foreground">
                        {prof.tenant_id} · {prof.department_id}
                      </div>
                      <p className="mt-1.5 line-clamp-2 text-[11px] text-muted-foreground">
                        {signingInId === prof.user_id
                          ? "Authenticating with Keycloak..."
                          : prof.description}
                      </p>
                    </button>
                  ))}
                </div>
              )}
            </CardContent>
          </Card>
        </div>
      </div>
    </div>
  );
}
