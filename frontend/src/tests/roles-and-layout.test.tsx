import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { AppRoutes } from "@/app/App";
import { AuthProvider } from "@/features/auth/AuthContext";
import { ThemeProvider } from "@/features/auth/ThemeProvider";
import * as apiModule from "@/services/api";

function renderAppAt(initialRoute = "/chat") {
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  return render(
    <ThemeProvider>
      <QueryClientProvider client={client}>
        <AuthProvider>
          <MemoryRouter initialEntries={[initialRoute]}>
            <AppRoutes />
          </MemoryRouter>
        </AuthProvider>
      </QueryClientProvider>
    </ThemeProvider>
  );
}

describe("Role Navigation, Profile Read-Only, Session Expiry & Upload Auth (§30)", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it("displays admin & ingestion workspaces for tenant_admin and keeps profile attributes read-only", async () => {
    vi.spyOn(apiModule.api, "getAuthConfig").mockResolvedValue({
      auth_mode: "oidc_pkce_bff",
      oidc_issuer_url: "http://127.0.0.1:8080/realms/securerag",
      client_id: "securerag-dashboard",
      demo_enabled: true,
    });
    vi.spyOn(apiModule.api, "getSession").mockResolvedValue({
      authenticated: true,
      expires_at: 1999999999,
      csrf_token: "csrf-admin",
      user: {
        user_id: "aster-tenant-admin",
        tenant_id: "tenant-aster",
        department_id: "it",
        clearance: 4,
        active: true,
        roles: ["tenant_admin"],
        projects: ["apollo"],
        oidc_sub: "sub-admin",
      },
    });
    vi.spyOn(apiModule.api, "getMyPermissions").mockResolvedValue({
      user_id: "aster-tenant-admin",
      tenant_id: "tenant-aster",
      department_id: "it",
      clearance: 4,
      roles: ["tenant_admin"],
      projects: ["apollo"],
      permissions: [
        "documents:read",
        "documents:ingest",
        "admin:policies:read",
        "admin:users:read",
      ],
    });
    vi.spyOn(apiModule.api, "listConversations").mockResolvedValue({
      items: [],
      total: 0,
      limit: 50,
      offset: 0,
    });

    renderAppAt("/profile");

    await waitFor(() => {
      expect(screen.getByText("Identity & Session Profile")).toBeInTheDocument();
    });
    expect(screen.getByRole("link", { name: "Admin Overview" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Users & Roles" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Policies & ACLs" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Audit Logs" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Ingestion" })).toBeInTheDocument();
    // Non-admin/profile self-service must not expose mutable inputs for clearance or roles
    expect(screen.queryByRole("combobox")).toBeNull();
  });

  it("blocks document upload route for standard employee lacking documents:ingest", async () => {
    vi.spyOn(apiModule.api, "getAuthConfig").mockResolvedValue({
      auth_mode: "oidc_pkce_bff",
      oidc_issuer_url: "http://127.0.0.1:8080/realms/securerag",
      client_id: "securerag-dashboard",
      demo_enabled: false,
    });
    vi.spyOn(apiModule.api, "getSession").mockResolvedValue({
      authenticated: true,
      expires_at: 1999999999,
      csrf_token: "csrf-emp",
      user: {
        user_id: "aster-hr-employee",
        tenant_id: "tenant-aster",
        department_id: "hr",
        clearance: 1,
        active: true,
        roles: ["employee"],
        projects: [],
        oidc_sub: "sub-emp",
      },
    });
    vi.spyOn(apiModule.api, "getMyPermissions").mockResolvedValue({
      user_id: "aster-hr-employee",
      tenant_id: "tenant-aster",
      department_id: "hr",
      clearance: 1,
      roles: ["employee"],
      projects: [],
      permissions: ["documents:read", "rag:ask"],
    });
    vi.spyOn(apiModule.api, "listConversations").mockResolvedValue({
      items: [],
      total: 0,
      limit: 50,
      offset: 0,
    });

    renderAppAt("/ingestion");

    await waitFor(() => {
      expect(screen.getByText(/Access Denied/i)).toBeInTheDocument();
    });
  });

  it("toggles dark theme cleanly and collapses desktop sidebar", async () => {
    const user = userEvent.setup();
    vi.spyOn(apiModule.api, "getAuthConfig").mockResolvedValue({
      auth_mode: "oidc_pkce_bff",
      oidc_issuer_url: "http://127.0.0.1:8080/realms/securerag",
      client_id: "securerag-dashboard",
      demo_enabled: false,
    });
    vi.spyOn(apiModule.api, "getSession").mockResolvedValue({
      authenticated: true,
      expires_at: 1999999999,
      csrf_token: "csrf-emp",
      user: {
        user_id: "aster-hr-employee",
        tenant_id: "tenant-aster",
        department_id: "hr",
        clearance: 1,
        active: true,
        roles: ["employee"],
        projects: [],
        oidc_sub: "sub-emp",
      },
    });
    vi.spyOn(apiModule.api, "getMyPermissions").mockResolvedValue({
      user_id: "aster-hr-employee",
      tenant_id: "tenant-aster",
      department_id: "hr",
      clearance: 1,
      roles: ["employee"],
      projects: [],
      permissions: ["documents:read", "rag:ask"],
    });
    vi.spyOn(apiModule.api, "listConversations").mockResolvedValue({
      items: [],
      total: 0,
      limit: 50,
      offset: 0,
    });

    renderAppAt("/chat");

    await waitFor(() => {
      expect(screen.getByText("Enterprise Knowledge Assistant")).toBeInTheDocument();
    });

    await user.click(screen.getByRole("button", { name: "Switch to dark mode" }));
    expect(document.documentElement.classList.contains("dark")).toBe(true);

    await user.click(screen.getByRole("button", { name: "Collapse sidebar" }));
    expect(screen.getByRole("button", { name: "Expand sidebar" })).toBeInTheDocument();
  });
});
