import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Activity,
  ClipboardList,
  Database,
  FileText,
  KeyRound,
  ShieldAlert,
  Trash2,
  Users,
} from "lucide-react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { Alert, Select } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { AccessDeniedPage } from "@/features/auth/AccessDeniedPage";
import { useAuth } from "@/features/auth/AuthContext";
import { formatRelativeTime } from "@/lib/utils";
import { api, ApiClientError } from "@/services/api";

export function AdminDashboardPage() {
  const { user, hasRole, hasPermission } = useAuth();
  const queryClient = useQueryClient();
  const allowed =
    hasRole("tenant_admin") ||
    hasRole("auditor") ||
    hasPermission("admin:policies:read") ||
    hasPermission("admin:users:read");

  const overviewQuery = useQuery({
    queryKey: ["admin-overview", user?.tenant_id, user?.user_id],
    queryFn: () => api.getAdminOverview(),
    enabled: allowed && Boolean(user),
  });

  const healthQuery = useQuery({
    queryKey: ["system-readiness"],
    queryFn: () => api.getReadiness(),
    enabled: allowed,
  });

  const auditQuery = useQuery({
    queryKey: ["admin-audit-recent", user?.tenant_id, user?.user_id],
    queryFn: () => api.listAuditLogs({ limit: 8, offset: 0 }),
    enabled: allowed && Boolean(user),
  });

  const docsQuery = useQuery({
    queryKey: ["admin-documents", user?.tenant_id, user?.user_id],
    queryFn: () => api.listAdminDocuments(),
    enabled: allowed && Boolean(user),
    retry: false,
  });

  const policiesQuery = useQuery({
    queryKey: ["admin-policies-docs", user?.tenant_id, user?.user_id],
    queryFn: () => api.listPolicies(),
    enabled: allowed && Boolean(user),
    retry: false,
  });

  const updateDocMutation = useMutation({
    mutationFn: ({
      docId,
      payload,
    }: {
      docId: string;
      payload: { source_policy_id?: string; active?: boolean };
    }) => api.updateAdminDocument(docId, payload),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ["admin-documents"] });
      void queryClient.invalidateQueries({ queryKey: ["admin-overview"] });
    },
  });

  const deactivateDocMutation = useMutation({
    mutationFn: (docId: string) => api.deactivateAdminDocument(docId),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ["admin-documents"] });
      void queryClient.invalidateQueries({ queryKey: ["admin-overview"] });
    },
  });

  if (!allowed) {
    return <AccessDeniedPage reason="Tenant administrator or auditor permissions required." />;
  }

  if (overviewQuery.isError) {
    const err = overviewQuery.error;
    if (err instanceof ApiClientError && err.status === 403) {
      return <AccessDeniedPage reason={err.message} />;
    }
    return (
      <div className="p-6">
        <Alert variant="destructive">Failed to load tenant administration overview.</Alert>
      </div>
    );
  }

  const ov = overviewQuery.data;
  const chartData = ov
    ? [
        { name: "Active Users", value: ov.active_users },
        { name: "Active Policies", value: ov.active_policies_count },
        { name: "Active Docs", value: ov.active_documents_count },
        { name: "Ingestion Jobs", value: ov.ingestion_jobs_count },
        { name: "Quarantined", value: ov.quarantined_jobs_count },
      ]
    : [];

  return (
    <div className="mx-auto max-w-6xl space-y-6 p-6">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h1 className="text-xl font-semibold tracking-tight">Tenant Security Overview</h1>
          <p className="text-xs text-muted-foreground">
            Scoped strictly to tenant{" "}
            <span className="font-semibold text-foreground">{user?.tenant_id}</span>. Global
            cross-tenant data is never aggregated here.
          </p>
        </div>
        {healthQuery.data && (
          <Badge variant={healthQuery.data.status === "ready" ? "success" : "warning"}>
            DB: {healthQuery.data.database_name} · pgvector{" "}
            {healthQuery.data.vector_available ? "active" : "offline"}
          </Badge>
        )}
      </div>

      {overviewQuery.isLoading || !ov ? (
        <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
          {[1, 2, 3, 4].map((n) => (
            <Skeleton key={n} className="h-28 w-full" />
          ))}
        </div>
      ) : (
        <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
          <Card>
            <CardHeader className="pb-2">
              <CardDescription className="flex items-center justify-between">
                <span>Users</span>
                <Users className="h-4 w-4 text-accent" />
              </CardDescription>
              <CardTitle className="text-2xl">
                {ov.active_users} / {ov.total_users}
              </CardTitle>
            </CardHeader>
            <CardContent className="text-xs text-muted-foreground">
              Active accounts · {ov.roles_count} roles defined
            </CardContent>
          </Card>

          <Card>
            <CardHeader className="pb-2">
              <CardDescription className="flex items-center justify-between">
                <span>Authorized Policies</span>
                <KeyRound className="h-4 w-4 text-accent" />
              </CardDescription>
              <CardTitle className="text-2xl">
                {ov.active_policies_count} / {ov.policies_count}
              </CardTitle>
            </CardHeader>
            <CardContent className="text-xs text-muted-foreground">
              Active policies in {ov.tenant_id}
            </CardContent>
          </Card>

          <Card>
            <CardHeader className="pb-2">
              <CardDescription className="flex items-center justify-between">
                <span>Managed Documents</span>
                <FileText className="h-4 w-4 text-accent" />
              </CardDescription>
              <CardTitle className="text-2xl">
                {ov.active_documents_count} / {ov.total_documents_count}
              </CardTitle>
            </CardHeader>
            <CardContent className="text-xs text-muted-foreground">
              {ov.ingestion_jobs_count} ingestion jobs ({ov.quarantined_jobs_count} quarantined)
            </CardContent>
          </Card>

          <Card>
            <CardHeader className="pb-2">
              <CardDescription className="flex items-center justify-between">
                <span>Audit Activity</span>
                <Activity className="h-4 w-4 text-accent" />
              </CardDescription>
              <CardTitle className="text-2xl">{ov.recent_audit_events_count}</CardTitle>
            </CardHeader>
            <CardContent className="text-xs text-muted-foreground">
              Recorded append-only audit events
            </CardContent>
          </Card>
        </div>
      )}

      <div className="grid gap-6 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <Database className="h-4 w-4 text-accent" />
              Tenant Resource Distribution
            </CardTitle>
            <CardDescription>Live database counts for {user?.tenant_id}</CardDescription>
          </CardHeader>
          <CardContent className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={chartData}>
                <CartesianGrid strokeDasharray="3 3" opacity={0.25} />
                <XAxis dataKey="name" tick={{ fontSize: 11 }} />
                <YAxis allowDecimals={false} tick={{ fontSize: 11 }} />
                <Tooltip />
                <Bar dataKey="value" fill="#169487" radius={[4, 4, 0, 0]} isAnimationActive={false} />
              </BarChart>
            </ResponsiveContainer>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <ClipboardList className="h-4 w-4 text-accent" />
              Recent Security & Admin Events
            </CardTitle>
            <CardDescription>Sanitized append-only audit feed</CardDescription>
          </CardHeader>
          <CardContent className="space-y-2">
            {auditQuery.isLoading ? (
              <Skeleton className="h-48 w-full" />
            ) : (auditQuery.data?.items ?? []).length === 0 ? (
              <p className="text-xs text-muted-foreground">No audit events recorded yet.</p>
            ) : (
              (auditQuery.data?.items ?? []).map((ev) => (
                <div
                  key={ev.id}
                  className="flex items-center justify-between gap-3 rounded-md border bg-background px-3 py-2 text-xs"
                >
                  <div className="min-w-0">
                    <div className="flex items-center gap-1.5 font-medium">
                      <span className="truncate">{ev.action}</span>
                      <Badge
                        variant={ev.decision === "allow" ? "success" : "destructive"}
                        className="text-[10px]"
                      >
                        {ev.decision}
                      </Badge>
                    </div>
                    <div className="truncate text-[11px] text-muted-foreground">
                      {ev.user_id} · {ev.reason_code}
                    </div>
                  </div>
                  <span className="shrink-0 text-[11px] text-muted-foreground">
                    {formatRelativeTime(ev.created_at)}
                  </span>
                </div>
              ))
            )}
          </CardContent>
        </Card>
      </div>

      {/* Document Governance Lifecycle Table */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <FileText className="h-4 w-4 text-accent" />
            Document Governance & Policy Reclassification
          </CardTitle>
          <CardDescription>
            Inspect managed documents for {user?.tenant_id}. Reclassifying or deactivating a
            document immediately invalidates embeddings and dependent chat responses.
          </CardDescription>
        </CardHeader>
        <CardContent>
          {docsQuery.isLoading ? (
            <Skeleton className="h-40 w-full" />
          ) : (
            <div className="overflow-x-auto rounded-md border">
              <table className="w-full text-left text-xs">
                <thead className="bg-muted">
                  <tr>
                    <th className="px-3 py-2">Document</th>
                    <th className="px-3 py-2">Department</th>
                    <th className="px-3 py-2">Source Policy</th>
                    <th className="px-3 py-2">Version</th>
                    <th className="px-3 py-2">Status</th>
                    <th className="px-3 py-2 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {(docsQuery.data?.items ?? []).map((doc) => (
                    <tr key={doc.id} className="border-t">
                      <td className="px-3 py-2">
                        <div className="font-medium">{doc.title}</div>
                        <div className="font-mono text-[10px] text-muted-foreground">{doc.id}</div>
                      </td>
                      <td className="px-3 py-2">{doc.department_id}</td>
                      <td className="px-3 py-2">
                        {policiesQuery.data?.items?.length ? (
                          <Select
                            aria-label={`Policy for ${doc.id}`}
                            value={doc.source_policy_id}
                            className="h-7 w-48 text-xs"
                            onChange={(e) =>
                              updateDocMutation.mutate({
                                docId: doc.id,
                                payload: { source_policy_id: e.target.value },
                              })
                            }
                          >
                            {policiesQuery.data.items.map((p) => (
                              <option key={p.id} value={p.id}>
                                {p.id}
                              </option>
                            ))}
                          </Select>
                        ) : (
                          <span className="font-mono">{doc.source_policy_id}</span>
                        )}
                      </td>
                      <td className="px-3 py-2">v{doc.current_version}</td>
                      <td className="px-3 py-2">
                        <Badge variant={doc.active ? "success" : "destructive"}>
                          {doc.active ? "Active" : "Deactivated"}
                        </Badge>
                      </td>
                      <td className="px-3 py-2 text-right">
                        {doc.active ? (
                          <Button
                            variant="destructive"
                            size="sm"
                            disabled={deactivateDocMutation.isPending}
                            onClick={() => deactivateDocMutation.mutate(doc.id)}
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                            Deactivate
                          </Button>
                        ) : (
                          <Button
                            variant="outline"
                            size="sm"
                            disabled={updateDocMutation.isPending}
                            onClick={() =>
                              updateDocMutation.mutate({
                                docId: doc.id,
                                payload: { active: true },
                              })
                            }
                          >
                            Restore
                          </Button>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </CardContent>
      </Card>

      {ov && ov.quarantined_jobs_count > 0 && (
        <Alert variant="warning" className="flex items-center gap-2">
          <ShieldAlert className="h-4 w-4 shrink-0" />
          <span>
            {ov.quarantined_jobs_count} ingestion job(s) are currently quarantined due to
            validation or policy boundary failures.
          </span>
        </Alert>
      )}
    </div>
  );
}
