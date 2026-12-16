import * as React from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Search, ShieldAlert, UserCog, UserPlus, X } from "lucide-react";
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
import type { AdminUser } from "@/types/api";

export function UsersAdminPage() {
  const { user, hasRole, hasPermission } = useAuth();
  const queryClient = useQueryClient();
  const allowed =
    hasRole("tenant_admin") ||
    hasRole("auditor") ||
    hasPermission("admin:users:read");

  const [search, setSearch] = React.useState("");
  const [confirmToggle, setConfirmToggle] = React.useState<AdminUser | null>(null);
  const [roleTargetId, setRoleTargetId] = React.useState<string | null>(null);
  const [selectedRole, setSelectedRole] = React.useState("");
  const [attrKey, setAttrKey] = React.useState("project");
  const [attrVal, setAttrVal] = React.useState("");
  const [errorMsg, setErrorMsg] = React.useState<string | null>(null);

  const usersQuery = useQuery({
    queryKey: ["admin-users", user?.tenant_id, user?.user_id],
    queryFn: () => api.listUsers(),
    enabled: allowed && Boolean(user),
  });

  const rolesQuery = useQuery({
    queryKey: ["admin-roles", user?.tenant_id, user?.user_id],
    queryFn: () => api.listRoles(),
    enabled: allowed && Boolean(user),
  });

  const deptsQuery = useQuery({
    queryKey: ["admin-depts", user?.tenant_id, user?.user_id],
    queryFn: () => api.listDepartments(),
    enabled: allowed && Boolean(user),
  });

  const invalidate = () => {
    void queryClient.invalidateQueries({ queryKey: ["admin-users"] });
    void queryClient.invalidateQueries({ queryKey: ["admin-overview"] });
  };

  const statusMutation = useMutation({
    mutationFn: ({ id, active }: { id: string; active: boolean }) =>
      api.updateUserStatus(id, active),
    onSuccess: () => {
      setConfirmToggle(null);
      setErrorMsg(null);
      invalidate();
    },
    onError: (err) => {
      setConfirmToggle(null);
      setErrorMsg(err instanceof ApiClientError ? err.message : "Failed to update status");
    },
  });

  const profileMutation = useMutation({
    mutationFn: ({
      id,
      payload,
    }: {
      id: string;
      payload: { department_id?: string; clearance?: number };
    }) => api.updateUserProfile(id, payload),
    onSuccess: () => {
      setErrorMsg(null);
      invalidate();
    },
    onError: (err) => {
      setErrorMsg(err instanceof ApiClientError ? err.message : "Failed to update user");
    },
  });

  const addRoleMutation = useMutation({
    mutationFn: ({ id, role }: { id: string; role: string }) =>
      api.assignUserRole(id, role),
    onSuccess: () => {
      setSelectedRole("");
      invalidate();
    },
    onError: (err) => {
      setErrorMsg(err instanceof ApiClientError ? err.message : "Role assignment failed");
    },
  });

  const removeRoleMutation = useMutation({
    mutationFn: ({ id, role }: { id: string; role: string }) =>
      api.removeUserRole(id, role),
    onSuccess: () => {
      invalidate();
    },
    onError: (err) => {
      setErrorMsg(err instanceof ApiClientError ? err.message : "Role removal failed");
    },
  });

  const addAttrMutation = useMutation({
    mutationFn: ({ id, k, v }: { id: string; k: string; v: string }) =>
      api.setUserAttribute(id, k, v),
    onSuccess: () => {
      setAttrVal("");
      invalidate();
    },
    onError: (err) => {
      setErrorMsg(err instanceof ApiClientError ? err.message : "Attribute update failed");
    },
  });

  const removeAttrMutation = useMutation({
    mutationFn: ({ id, k, v }: { id: string; k: string; v: string }) =>
      api.deleteUserAttribute(id, k, v),
    onSuccess: () => {
      invalidate();
    },
  });

  if (!allowed) {
    return <AccessDeniedPage reason="User administration requires tenant_admin or auditor permissions." />;
  }

  const allUsers = usersQuery.data?.items ?? [];
  const roleTarget = allUsers.find((u) => u.id === roleTargetId) ?? null;
  const users = allUsers.filter(
    (u) =>
      !search.trim() ||
      u.id.toLowerCase().includes(search.toLowerCase()) ||
      u.department_id.toLowerCase().includes(search.toLowerCase()) ||
      u.roles.some((r) => r.toLowerCase().includes(search.toLowerCase()))
  );

  return (
    <div className="mx-auto max-w-6xl space-y-6 p-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold tracking-tight">Tenant User & Role Management</h1>
          <p className="text-xs text-muted-foreground">
            Changes to roles, department, clearance, or active status invalidate policy/session
            caches and revalidate historical chat provenance immediately.
          </p>
        </div>

        <div className="relative w-full sm:w-72">
          <Search className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-muted-foreground" />
          <Input
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search user ID, dept, role..."
            className="pl-9"
          />
        </div>
      </div>

      {errorMsg && <Alert variant="destructive">{errorMsg}</Alert>}

      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <UserCog className="h-4 w-4 text-accent" />
            Directory Users ({users.length})
          </CardTitle>
          <CardDescription>Scoped strictly to tenant {user?.tenant_id}</CardDescription>
        </CardHeader>
        <CardContent>
          {usersQuery.isLoading ? (
            <Skeleton className="h-64 w-full" />
          ) : (
            <div className="overflow-x-auto rounded-md border">
              <table className="w-full text-left text-xs">
                <thead className="bg-muted">
                  <tr>
                    <th className="px-3 py-2.5">User ID</th>
                    <th className="px-3 py-2.5">Department</th>
                    <th className="px-3 py-2.5">Clearance</th>
                    <th className="px-3 py-2.5">Roles</th>
                    <th className="px-3 py-2.5">Status</th>
                    <th className="px-3 py-2.5 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {users.map((u) => (
                    <tr key={u.id} className="border-t">
                      <td className="px-3 py-2.5 font-medium">{u.id}</td>
                      <td className="px-3 py-2.5">
                        <Select
                          aria-label={`Department for ${u.id}`}
                          value={u.department_id}
                          className="h-7 w-32 text-xs"
                          onChange={(e) =>
                            profileMutation.mutate({
                              id: u.id,
                              payload: { department_id: e.target.value },
                            })
                          }
                        >
                          {(deptsQuery.data?.items ?? []).map((d) => (
                            <option key={d.id} value={d.id}>
                              {d.id}
                            </option>
                          ))}
                        </Select>
                      </td>
                      <td className="px-3 py-2.5">
                        <Select
                          aria-label={`Clearance for ${u.id}`}
                          value={String(u.clearance)}
                          className="h-7 w-24 text-xs"
                          onChange={(e) =>
                            profileMutation.mutate({
                              id: u.id,
                              payload: { clearance: Number(e.target.value) },
                            })
                          }
                        >
                          {[0, 1, 2, 3, 4].map((lvl) => (
                            <option key={lvl} value={lvl}>
                              Level {lvl}
                            </option>
                          ))}
                        </Select>
                      </td>
                      <td className="px-3 py-2.5">
                        <div className="flex flex-wrap gap-1">
                          {u.roles.map((r) => (
                            <Badge key={r} variant="secondary" className="text-[10px]">
                              {r}
                            </Badge>
                          ))}
                        </div>
                      </td>
                      <td className="px-3 py-2.5">
                        <Badge variant={u.active ? "success" : "destructive"}>
                          {u.active ? "Active" : "Deactivated"}
                        </Badge>
                      </td>
                      <td className="px-3 py-2.5 text-right">
                        <div className="inline-flex gap-1.5">
                          <Button
                            variant="outline"
                            size="sm"
                            onClick={() => setRoleTargetId(u.id)}
                          >
                            Roles & ABAC
                          </Button>
                          <Button
                            variant={u.active ? "destructive" : "default"}
                            size="sm"
                            onClick={() => setConfirmToggle(u)}
                          >
                            {u.active ? "Deactivate" : "Activate"}
                          </Button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </CardContent>
      </Card>

      {/* Confirmation dialog for user activation/deactivation */}
      <Dialog
        open={Boolean(confirmToggle)}
        onOpenChange={(o) => {
          if (!o) setConfirmToggle(null);
        }}
      >
        <DialogContent>
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2">
              <ShieldAlert className="h-4 w-4 text-destructive" />
              Confirm Account {confirmToggle?.active ? "Deactivation" : "Activation"}
            </DialogTitle>
            <DialogDescription>
              {confirmToggle?.active
                ? `Deactivating ${confirmToggle?.id} immediately terminates active API access and denies all retrieval and historical provenance.`
                : `Re-activating ${confirmToggle?.id} restores identity resolution under assigned roles.`}
            </DialogDescription>
          </DialogHeader>
          <div className="flex justify-end gap-2">
            <Button variant="outline" onClick={() => setConfirmToggle(null)}>
              Cancel
            </Button>
            <Button
              variant={confirmToggle?.active ? "destructive" : "default"}
              disabled={statusMutation.isPending}
              onClick={() =>
                confirmToggle &&
                statusMutation.mutate({
                  id: confirmToggle.id,
                  active: !confirmToggle.active,
                })
              }
            >
              Confirm
            </Button>
          </div>
        </DialogContent>
      </Dialog>

      {/* Role & ABAC Attribute Dialog */}
      <Dialog
        open={Boolean(roleTarget)}
        onOpenChange={(o) => {
          if (!o) setRoleTargetId(null);
        }}
      >
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Roles & Attributes — {roleTarget?.id}</DialogTitle>
            <DialogDescription>
              Manage tenant RBAC roles and ABAC key-value attributes (e.g. project).
            </DialogDescription>
          </DialogHeader>

          {roleTarget && (
            <div className="space-y-4 text-xs">
              <div>
                <div className="mb-1.5 font-medium">Assigned Roles</div>
                <div className="flex flex-wrap gap-1.5">
                  {roleTarget.roles.map((r) => (
                    <Badge key={r} variant="secondary" className="gap-1">
                      {r}
                      <button
                        type="button"
                        aria-label={`Remove role ${r}`}
                        onClick={() =>
                          removeRoleMutation.mutate({ id: roleTarget.id, role: r })
                        }
                      >
                        <X className="h-3 w-3" />
                      </button>
                    </Badge>
                  ))}
                </div>
                <div className="mt-2 flex gap-2">
                  <Select
                    value={selectedRole}
                    onChange={(e) => setSelectedRole(e.target.value)}
                    className="h-8 text-xs"
                  >
                    <option value="">Select role to assign...</option>
                    {(rolesQuery.data?.items ?? [])
                      .filter((r) => !roleTarget.roles.includes(r.name))
                      .map((r) => (
                        <option key={r.name} value={r.name}>
                          {r.name}
                        </option>
                      ))}
                  </Select>
                  <Button
                    size="sm"
                    disabled={!selectedRole || addRoleMutation.isPending}
                    onClick={() =>
                      addRoleMutation.mutate({ id: roleTarget.id, role: selectedRole })
                    }
                  >
                    <UserPlus className="h-3.5 w-3.5" />
                    Assign
                  </Button>
                </div>
              </div>

              <div className="border-t pt-3">
                <div className="mb-1.5 font-medium">ABAC Attributes</div>
                <div className="flex flex-wrap gap-1.5">
                  {roleTarget.attributes.map((attr) => (
                    <Badge key={`${attr.key}=${attr.value}`} variant="outline" className="gap-1">
                      {attr.key}={attr.value}
                      <button
                        type="button"
                        aria-label={`Remove ${attr.key}`}
                        onClick={() =>
                          removeAttrMutation.mutate({
                            id: roleTarget.id,
                            k: attr.key,
                            v: attr.value,
                          })
                        }
                      >
                        <X className="h-3 w-3" />
                      </button>
                    </Badge>
                  ))}
                </div>
                <div className="mt-2 flex gap-2">
                  <Input
                    value={attrKey}
                    onChange={(e) => setAttrKey(e.target.value)}
                    placeholder="Key (e.g. project)"
                    className="h-8 w-32 text-xs"
                  />
                  <Input
                    value={attrVal}
                    onChange={(e) => setAttrVal(e.target.value)}
                    placeholder="Value"
                    className="h-8 flex-1 text-xs"
                  />
                  <Button
                    size="sm"
                    disabled={!attrKey.trim() || !attrVal.trim() || addAttrMutation.isPending}
                    onClick={() =>
                      addAttrMutation.mutate({
                        id: roleTarget.id,
                        k: attrKey.trim(),
                        v: attrVal.trim(),
                      })
                    }
                  >
                    Add
                  </Button>
                </div>
              </div>
            </div>
          )}
        </DialogContent>
      </Dialog>
    </div>
  );
}
