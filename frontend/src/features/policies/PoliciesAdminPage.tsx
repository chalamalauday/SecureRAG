import * as React from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { KeyRound, Plus, ShieldOff, X } from "lucide-react";
import { Alert, Select } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input, Skeleton } from "@/components/ui/input";
import { AccessDeniedPage } from "@/features/auth/AccessDeniedPage";
import { useAuth } from "@/features/auth/AuthContext";
import { api, ApiClientError } from "@/services/api";
import type { PolicyItem } from "@/types/api";

export function PoliciesAdminPage() {
  const { user, hasRole, hasPermission } = useAuth();
  const queryClient = useQueryClient();
  const allowed =
    hasRole("tenant_admin") ||
    hasRole("auditor") ||
    hasPermission("admin:policies:read");

  const [selectedPolicyId, setSelectedPolicyId] = React.useState<string | null>(null);
  const [confirmRevoke, setConfirmRevoke] = React.useState<PolicyItem | null>(null);
  const [showCreate, setShowCreate] = React.useState(false);

  const [grantType, setGrantType] = React.useState<"role" | "user">("role");
  const [grantEffect, setGrantEffect] = React.useState<"allow" | "deny">("allow");
  const [grantPrincipal, setGrantPrincipal] = React.useState("");

  // Create form state
  const [newId, setNewId] = React.useState("");
  const [newDesc, setNewDesc] = React.useState("");
  const [newDept, setNewDept] = React.useState("");
  const [newProject, setNewProject] = React.useState("");
  const [newClass, setNewClass] = React.useState("internal");
  const [newClearance, setNewClearance] = React.useState(1);

  const [errorMsg, setErrorMsg] = React.useState<string | null>(null);

  const policiesQuery = useQuery({
    queryKey: ["admin-policies", user?.tenant_id, user?.user_id],
    queryFn: () => api.listPolicies(),
    enabled: allowed && Boolean(user),
  });

  const refresh = () => {
    void queryClient.invalidateQueries({ queryKey: ["admin-policies"] });
    void queryClient.invalidateQueries({ queryKey: ["admin-overview"] });
  };

  const createMutation = useMutation({
    mutationFn: () =>
      api.createPolicy({
        id: newId.trim(),
        description: newDesc.trim(),
        classification: newClass,
        department_id: newDept.trim() || null,
        required_project: newProject.trim() || null,
        min_clearance: newClearance,
      }),
    onSuccess: (_created) => {
      const createdId = newId.trim();
      setShowCreate(false);
      setNewId("");
      setNewDesc("");
      setSelectedPolicyId(createdId);
      setErrorMsg(null);
      refresh();
    },
    onError: (err) => {
      setErrorMsg(err instanceof ApiClientError ? err.message : "Failed to create policy");
    },
  });

  const grantMutation = useMutation({
    mutationFn: ({
      policyId,
      op,
      payload,
    }: {
      policyId: string;
      op: "add" | "remove";
      payload: { grant_type: "role" | "user"; principal: string; effect: "allow" | "deny" };
    }) =>
      op === "add"
        ? api.addPolicyGrant(policyId, payload)
        : api.removePolicyGrant(policyId, payload),
    onSuccess: () => {
      setGrantPrincipal("");
      setErrorMsg(null);
      refresh();
    },
    onError: (err) => {
      setErrorMsg(err instanceof ApiClientError ? err.message : "Policy grant mutation failed");
    },
  });

  const revokeMutation = useMutation({
    mutationFn: (policyId: string) => api.revokePolicy(policyId),
    onSuccess: () => {
      setConfirmRevoke(null);
      setErrorMsg(null);
      refresh();
    },
    onError: (err) => {
      setConfirmRevoke(null);
      setErrorMsg(err instanceof ApiClientError ? err.message : "Revocation failed");
    },
  });

  const toggleActiveMutation = useMutation({
    mutationFn: ({ policyId, active }: { policyId: string; active: boolean }) =>
      api.updatePolicy(policyId, { active }),
    onSuccess: () => {
      refresh();
    },
  });

  if (!allowed) {
    return <AccessDeniedPage reason="Policy administration requires tenant_admin or auditor permissions." />;
  }

  const policies = policiesQuery.data?.items ?? [];
  const selectedPolicy = policies.find((p) => p.id === selectedPolicyId) ?? null;

  return (
    <div className="mx-auto max-w-6xl space-y-6 p-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold tracking-tight">
            Policy, RBAC, ABAC & ACL Management
          </h1>
          <p className="text-xs text-muted-foreground">
            Manage fail-closed access rules, explicit denials, clearance thresholds, project gates,
            and policy versions. Policy edits bump `policy.version` and invalidate stale chat
            answers.
          </p>
        </div>

        {hasRole("tenant_admin") && (
          <Button onClick={() => setShowCreate(true)}>
            <Plus className="h-4 w-4" />
            Create Policy
          </Button>
        )}
      </div>

      {errorMsg && <Alert variant="destructive">{errorMsg}</Alert>}

      <div className="grid gap-6 lg:grid-cols-5">
        <div className="max-h-[72vh] space-y-2.5 overflow-y-auto pr-1 lg:col-span-2">
          {policiesQuery.isLoading ? (
            <Skeleton className="h-64 w-full" />
          ) : (
            policies.map((pol) => (
              <button
                key={pol.id}
                type="button"
                onClick={() => setSelectedPolicyId(pol.id)}
                className={`w-full rounded-lg border p-3.5 text-left transition-colors ${
                  selectedPolicy?.id === pol.id
                    ? "border-accent bg-secondary/70"
                    : "bg-card hover:border-accent/60 hover:bg-secondary/30"
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono text-xs font-semibold">{pol.id}</span>
                  <div className="flex items-center gap-1">
                    <Badge variant="outline">v{pol.version}</Badge>
                    <Badge variant={pol.active ? "success" : "destructive"}>
                      {pol.active ? "active" : "revoked"}
                    </Badge>
                  </div>
                </div>
                <div className="mt-1.5 flex flex-wrap gap-1 text-[11px]">
                  <Badge variant="accent">{pol.classification}</Badge>
                  <Badge variant="secondary">L{pol.min_clearance}+</Badge>
                  {pol.department_id && <Badge variant="secondary">{pol.department_id}</Badge>}
                  {pol.required_project && (
                    <Badge variant="outline">proj:{pol.required_project}</Badge>
                  )}
                </div>
              </button>
            ))
          )}
        </div>

        <div className="lg:col-span-3 lg:sticky lg:top-6 self-start">
          {!selectedPolicy ? (
            <Card>
              <CardContent className="flex flex-col items-center justify-center py-16 text-center">
                <KeyRound className="h-8 w-8 text-muted-foreground/50" />
                <div className="mt-3 text-sm font-medium">Select a policy to inspect</div>
                <p className="mt-1 text-xs text-muted-foreground">
                  View and modify role allow/deny bindings, user ACLs, ABAC restrictions, and
                  policy lifecycle state.
                </p>
              </CardContent>
            </Card>
          ) : (
            <Card>
              <CardHeader>
                <div className="flex flex-wrap items-start justify-between gap-2">
                  <div>
                    <CardTitle className="font-mono text-base">{selectedPolicy.id}</CardTitle>
                    <CardDescription>{selectedPolicy.description || "No description"}</CardDescription>
                  </div>
                  <div className="flex gap-2">
                    {selectedPolicy.active ? (
                      <Button
                        variant="destructive"
                        size="sm"
                        onClick={() => setConfirmRevoke(selectedPolicy)}
                      >
                        <ShieldOff className="h-3.5 w-3.5" />
                        Revoke Policy
                      </Button>
                    ) : (
                      <Button
                        variant="default"
                        size="sm"
                        onClick={() =>
                          toggleActiveMutation.mutate({
                            policyId: selectedPolicy.id,
                            active: true,
                          })
                        }
                      >
                        Re-activate Policy
                      </Button>
                    )}
                  </div>
                </div>
              </CardHeader>
              <CardContent className="space-y-4 text-xs">
                <div className="grid grid-cols-2 gap-3 rounded-md border bg-background p-3">
                  <div>
                    <span className="text-muted-foreground">Version:</span>{" "}
                    <strong>v{selectedPolicy.version}</strong>
                  </div>
                  <div>
                    <span className="text-muted-foreground">Min Clearance:</span>{" "}
                    <strong>Level {selectedPolicy.min_clearance}</strong>
                  </div>
                  <div>
                    <span className="text-muted-foreground">Department:</span>{" "}
                    <strong>{selectedPolicy.department_id ?? "Any"}</strong>
                  </div>
                  <div>
                    <span className="text-muted-foreground">Required Project:</span>{" "}
                    <strong>{selectedPolicy.required_project ?? "None"}</strong>
                  </div>
                </div>

                {/* Role & User Allow / Deny Grants */}
                <div className="space-y-2.5">
                  <div className="font-semibold">RBAC & ACL Grants</div>
                  <div className="grid gap-3 sm:grid-cols-2">
                    <GrantGroup
                      title="Role Allow"
                      items={selectedPolicy.role_allow}
                      variant="success"
                      onRemove={(p) =>
                        grantMutation.mutate({
                          policyId: selectedPolicy.id,
                          op: "remove",
                          payload: { grant_type: "role", principal: p, effect: "allow" },
                        })
                      }
                    />
                    <GrantGroup
                      title="Role Deny (Overrides Allow)"
                      items={selectedPolicy.role_deny}
                      variant="destructive"
                      onRemove={(p) =>
                        grantMutation.mutate({
                          policyId: selectedPolicy.id,
                          op: "remove",
                          payload: { grant_type: "role", principal: p, effect: "deny" },
                        })
                      }
                    />
                    <GrantGroup
                      title="User Allow ACL"
                      items={selectedPolicy.user_allow}
                      variant="accent"
                      onRemove={(p) =>
                        grantMutation.mutate({
                          policyId: selectedPolicy.id,
                          op: "remove",
                          payload: { grant_type: "user", principal: p, effect: "allow" },
                        })
                      }
                    />
                    <GrantGroup
                      title="User Deny ACL (Overrides All)"
                      items={selectedPolicy.user_deny}
                      variant="destructive"
                      onRemove={(p) =>
                        grantMutation.mutate({
                          policyId: selectedPolicy.id,
                          op: "remove",
                          payload: { grant_type: "user", principal: p, effect: "deny" },
                        })
                      }
                    />
                  </div>
                </div>

                <div className="border-t pt-3">
                  <div className="mb-2 font-semibold">Add Grant / Explicit Deny</div>
                  <div className="flex flex-wrap gap-2">
                    <Select
                      value={grantType}
                      onChange={(e) => setGrantType(e.target.value as "role" | "user")}
                      className="h-8 w-24 text-xs"
                    >
                      <option value="role">role</option>
                      <option value="user">user</option>
                    </Select>
                    <Select
                      value={grantEffect}
                      onChange={(e) => setGrantEffect(e.target.value as "allow" | "deny")}
                      className="h-8 w-24 text-xs"
                    >
                      <option value="allow">allow</option>
                      <option value="deny">deny</option>
                    </Select>
                    <Input
                      value={grantPrincipal}
                      onChange={(e) => setGrantPrincipal(e.target.value)}
                      placeholder="Role name or user_id"
                      className="h-8 flex-1 text-xs"
                    />
                    <Button
                      size="sm"
                      disabled={!grantPrincipal.trim() || grantMutation.isPending}
                      onClick={() =>
                        grantMutation.mutate({
                          policyId: selectedPolicy.id,
                          op: "add",
                          payload: {
                            grant_type: grantType,
                            effect: grantEffect,
                            principal: grantPrincipal.trim(),
                          },
                        })
                      }
                    >
                      Apply Grant
                    </Button>
                  </div>
                </div>
              </CardContent>
            </Card>
          )}
        </div>
      </div>

      {/* Confirm Policy Revocation */}
      <Dialog
        open={Boolean(confirmRevoke)}
        onOpenChange={(o) => {
          if (!o) setConfirmRevoke(null);
        }}
      >
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Confirm Policy Revocation</DialogTitle>
            <DialogDescription>
              Revoking <strong>{confirmRevoke?.id}</strong> sets the policy inactive, increments its
              version, clears authorization caches, and immediately marks dependent historical
              assistant responses as unavailable.
            </DialogDescription>
          </DialogHeader>
          <div className="flex justify-end gap-2">
            <Button variant="outline" onClick={() => setConfirmRevoke(null)}>
              Cancel
            </Button>
            <Button
              variant="destructive"
              disabled={revokeMutation.isPending}
              onClick={() => confirmRevoke && revokeMutation.mutate(confirmRevoke.id)}
            >
              Revoke Policy
            </Button>
          </div>
        </DialogContent>
      </Dialog>

      {/* Create Policy Dialog */}
      <Dialog open={showCreate} onOpenChange={setShowCreate}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Create Security Policy</DialogTitle>
            <DialogDescription>
              Define a fail-closed RBAC/ABAC/ACL policy scoped to {user?.tenant_id}.
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-3 text-xs">
            <Input
              value={newId}
              onChange={(e) => setNewId(e.target.value)}
              placeholder="Policy ID (e.g. pol-aster-hr-comp)"
            />
            <Input
              value={newDesc}
              onChange={(e) => setNewDesc(e.target.value)}
              placeholder="Description"
            />
            <div className="grid grid-cols-2 gap-2">
              <Select value={newClass} onChange={(e) => setNewClass(e.target.value)}>
                <option value="public">public</option>
                <option value="internal">internal</option>
                <option value="confidential">confidential</option>
                <option value="restricted">restricted</option>
              </Select>
              <Select
                value={String(newClearance)}
                onChange={(e) => setNewClearance(Number(e.target.value))}
              >
                {[0, 1, 2, 3, 4].map((l) => (
                  <option key={l} value={l}>
                    Min Clearance {l}
                  </option>
                ))}
              </Select>
            </div>
            <div className="grid grid-cols-2 gap-2">
              <Input
                value={newDept}
                onChange={(e) => setNewDept(e.target.value)}
                placeholder="Department (optional)"
              />
              <Input
                value={newProject}
                onChange={(e) => setNewProject(e.target.value)}
                placeholder="Required project (optional)"
              />
            </div>
            <div className="flex justify-end gap-2 pt-2">
              <Button variant="outline" onClick={() => setShowCreate(false)}>
                Cancel
              </Button>
              <Button
                disabled={newId.trim().length < 2 || createMutation.isPending}
                onClick={() => createMutation.mutate()}
              >
                Create
              </Button>
            </div>
          </div>
        </DialogContent>
      </Dialog>
    </div>
  );
}

function GrantGroup({
  title,
  items,
  variant,
  onRemove,
}: {
  title: string;
  items: string[];
  variant: "success" | "destructive" | "accent";
  onRemove: (principal: string) => void;
}) {
  return (
    <div className="rounded-md border bg-background p-2.5">
      <div className="mb-1.5 text-[11px] font-medium text-muted-foreground">{title}</div>
      {items.length === 0 ? (
        <span className="text-[11px] text-muted-foreground/70">None</span>
      ) : (
        <div className="flex flex-wrap gap-1">
          {items.map((p) => (
            <Badge key={p} variant={variant} className="gap-1">
              {p}
              <button type="button" aria-label={`Remove ${p}`} onClick={() => onRemove(p)}>
                <X className="h-3 w-3" />
              </button>
            </Badge>
          ))}
        </div>
      )}
    </div>
  );
}
