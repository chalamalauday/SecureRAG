import { KeyRound, LogOut, Moon, Shield, Sun, UserCheck } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { useAuth } from "@/features/auth/AuthContext";
import { useTheme } from "@/features/auth/ThemeProvider";

export function ProfilePage() {
  const { user, permissions, expiresAt, logout } = useAuth();
  const { theme, toggleTheme } = useTheme();

  if (!user) return null;

  const expiryDisplay = expiresAt
    ? new Date(expiresAt * 1000).toLocaleString()
    : "Managed server-side";

  return (
    <div className="mx-auto max-w-4xl space-y-6 p-6">
      <div>
        <h1 className="text-xl font-semibold tracking-tight">Identity & Session Profile</h1>
        <p className="text-xs text-muted-foreground">
          Trusted authorization attributes resolved from your verified OIDC subject and tenant
          directory. Security attributes are read-only for non-administrators.
        </p>
      </div>

      <div className="grid gap-6 md:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <UserCheck className="h-4 w-4 text-accent" />
              Authenticated Subject
            </CardTitle>
            <CardDescription>Issued from Keycloak OIDC + PostgreSQL identity mapping</CardDescription>
          </CardHeader>
          <CardContent className="space-y-3 text-sm">
            <div className="flex justify-between border-b pb-2">
              <span className="text-muted-foreground">User ID</span>
              <span className="font-medium">{user.user_id}</span>
            </div>
            <div className="flex justify-between border-b pb-2">
              <span className="text-muted-foreground">Tenant</span>
              <Badge variant="outline">{user.tenant_id}</Badge>
            </div>
            <div className="flex justify-between border-b pb-2">
              <span className="text-muted-foreground">Department</span>
              <span className="font-medium">{user.department_id}</span>
            </div>
            <div className="flex justify-between border-b pb-2">
              <span className="text-muted-foreground">Clearance Level</span>
              <Badge variant="accent">Level {user.clearance}</Badge>
            </div>
            <div className="flex justify-between border-b pb-2">
              <span className="text-muted-foreground">Status</span>
              <Badge variant={user.active ? "success" : "destructive"}>
                {user.active ? "Active" : "Inactive"}
              </Badge>
            </div>
            <div className="flex justify-between">
              <span className="text-muted-foreground">Assigned Roles</span>
              <div className="flex flex-wrap justify-end gap-1">
                {user.roles.map((r) => (
                  <Badge key={r} variant="secondary">
                    {r}
                  </Badge>
                ))}
              </div>
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <KeyRound className="h-4 w-4 text-accent" />
              Permissions & Session
            </CardTitle>
            <CardDescription>
              Effective action grants, UI theme preference, and active session lifecycle
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-4 text-sm">
            <div>
              <div className="mb-1.5 text-xs font-medium text-muted-foreground">
                Elevated Admin Actions
              </div>
              <div className="flex flex-wrap gap-1.5">
                {permissions.length === 0 ? (
                  <span className="text-xs text-muted-foreground">
                    Standard workspace permissions only (no tenant admin grants)
                  </span>
                ) : (
                  permissions.map((perm) => (
                    <Badge key={perm} variant="outline" className="font-mono text-[11px]">
                      {perm}
                    </Badge>
                  ))
                )}
              </div>
            </div>

            {user.projects.length > 0 && (
              <div>
                <div className="mb-1.5 text-xs font-medium text-muted-foreground">
                  Assigned Projects
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {user.projects.map((proj) => (
                    <Badge key={proj} variant="secondary">
                      {proj}
                    </Badge>
                  ))}
                </div>
              </div>
            )}

            <div className="flex items-center justify-between border-t pt-3">
              <div className="flex items-center gap-2 text-xs text-muted-foreground">
                <Shield className="h-3.5 w-3.5 text-accent" />
                Session Expiry: {expiryDisplay}
              </div>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-2 border-t pt-3">
              <Button variant="outline" size="sm" onClick={toggleTheme}>
                {theme === "dark" ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
                {theme === "dark" ? "Light Theme" : "Dark Theme"}
              </Button>
              <Button variant="destructive" size="sm" onClick={() => void logout()}>
                <LogOut className="h-4 w-4" />
                Sign out everywhere
              </Button>
            </div>
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
