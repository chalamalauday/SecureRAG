import * as React from "react";
import { useQuery } from "@tanstack/react-query";
import { ChevronLeft, ChevronRight, ClipboardList } from "lucide-react";
import { Alert, Select } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input, Skeleton } from "@/components/ui/input";
import { AccessDeniedPage } from "@/features/auth/AccessDeniedPage";
import { useAuth } from "@/features/auth/AuthContext";
import { formatRelativeTime } from "@/lib/utils";
import { api } from "@/services/api";

export function AuditLogsPage() {
  const { user, hasRole, hasPermission } = useAuth();
  const allowed =
    hasRole("tenant_admin") ||
    hasRole("auditor") ||
    hasPermission("admin:policies:read") ||
    hasPermission("admin:users:read");

  const [actionFilter, setActionFilter] = React.useState("");
  const [decisionFilter, setDecisionFilter] = React.useState("");
  const [userFilter, setUserFilter] = React.useState("");
  const [offset, setOffset] = React.useState(0);
  const limit = 25;

  const logsQuery = useQuery({
    queryKey: [
      "admin-audit",
      user?.tenant_id,
      user?.user_id,
      actionFilter,
      decisionFilter,
      userFilter,
      offset,
    ],
    queryFn: () =>
      api.listAuditLogs({
        action: actionFilter.trim() || undefined,
        decision: decisionFilter || undefined,
        user_id: userFilter.trim() || undefined,
        limit,
        offset,
      }),
    enabled: allowed && Boolean(user),
  });

  if (!allowed) {
    return <AccessDeniedPage reason="Audit log access requires tenant_admin or auditor privileges." />;
  }

  const items = logsQuery.data?.items ?? [];

  return (
    <div className="mx-auto max-w-6xl space-y-6 p-6">
      <div>
        <h1 className="text-xl font-semibold tracking-tight">Security & Governance Audit Logs</h1>
        <p className="text-xs text-muted-foreground">
          Append-only tenant-scoped audit trail. Raw JWTs, passwords, and sensitive document
          payloads are redacted prior to storage.
        </p>
      </div>

      <div className="grid gap-3 sm:grid-cols-3">
        <Input
          value={actionFilter}
          onChange={(e) => {
            setActionFilter(e.target.value);
            setOffset(0);
          }}
          placeholder="Filter by action (e.g. rag:ask)"
        />
        <Input
          value={userFilter}
          onChange={(e) => {
            setUserFilter(e.target.value);
            setOffset(0);
          }}
          placeholder="Filter by user ID"
        />
        <Select
          value={decisionFilter}
          onChange={(e) => {
            setDecisionFilter(e.target.value);
            setOffset(0);
          }}
        >
          <option value="">All decisions</option>
          <option value="allow">allow</option>
          <option value="deny">deny</option>
        </Select>
      </div>

      {logsQuery.isError && (
        <Alert variant="destructive">Failed to load tenant audit logs.</Alert>
      )}

      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <ClipboardList className="h-4 w-4 text-accent" />
            Audit Events
          </CardTitle>
          <CardDescription>Showing events for tenant {user?.tenant_id}</CardDescription>
        </CardHeader>
        <CardContent>
          {logsQuery.isLoading ? (
            <Skeleton className="h-64 w-full" />
          ) : (
            <>
              <div className="overflow-x-auto rounded-md border">
                <table className="w-full text-left text-xs">
                  <thead className="bg-muted">
                    <tr>
                      <th className="px-3 py-2">Timestamp</th>
                      <th className="px-3 py-2">Actor</th>
                      <th className="px-3 py-2">Action</th>
                      <th className="px-3 py-2">Decision</th>
                      <th className="px-3 py-2">Reason Code</th>
                      <th className="px-3 py-2">Correlation ID</th>
                    </tr>
                  </thead>
                  <tbody>
                    {items.length === 0 ? (
                      <tr>
                        <td colSpan={6} className="px-3 py-8 text-center text-muted-foreground">
                          No matching audit entries found.
                        </td>
                      </tr>
                    ) : (
                      items.map((ev) => (
                        <tr key={ev.id} className="border-t">
                          <td className="px-3 py-2 text-muted-foreground">
                            {formatRelativeTime(ev.created_at)}
                          </td>
                          <td className="px-3 py-2 font-medium">{ev.user_id}</td>
                          <td className="px-3 py-2 font-mono">{ev.action}</td>
                          <td className="px-3 py-2">
                            <Badge variant={ev.decision === "allow" ? "success" : "destructive"}>
                              {ev.decision}
                            </Badge>
                          </td>
                          <td className="px-3 py-2">{ev.reason_code}</td>
                          <td className="px-3 py-2 font-mono text-[11px] text-muted-foreground">
                            {ev.correlation_id ?? "—"}
                          </td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>

              <div className="mt-3 flex items-center justify-between text-xs text-muted-foreground">
                <span>Offset {offset}</span>
                <div className="flex gap-1.5">
                  <Button
                    variant="outline"
                    size="sm"
                    disabled={offset === 0}
                    onClick={() => setOffset((o) => Math.max(0, o - limit))}
                  >
                    <ChevronLeft className="h-3.5 w-3.5" />
                    Prev
                  </Button>
                  <Button
                    variant="outline"
                    size="sm"
                    disabled={items.length < limit}
                    onClick={() => setOffset((o) => o + limit)}
                  >
                    Next
                    <ChevronRight className="h-3.5 w-3.5" />
                  </Button>
                </div>
              </div>
            </>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
