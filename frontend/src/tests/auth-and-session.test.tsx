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

describe("Mocked Auth, Role Navigation, Access Denied & Logout Cache Clearing (§30)", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
    window.localStorage.clear();
  });

  it("redirects unauthenticated users to LoginPage with OIDC and demo profiles, never storing tokens in localStorage", async () => {
    vi.spyOn(apiModule.api, "getAuthConfig").mockResolvedValue({
      auth_mode: "oidc_pkce_bff",
      oidc_issuer_url: "http://127.0.0.1:8080/realms/securerag",
      client_id: "securerag-dashboard",
      demo_enabled: true,
    });
    vi.spyOn(apiModule.api, "getSession").mockResolvedValue({
      authenticated: false,
      expires_at: null,
      csrf_token: null,
      user: null,
    });
    vi.spyOn(apiModule.api, "getDemoProfiles").mockResolvedValue({
      profiles: [
        {
          user_id: "aster-hr-employee",
          tenant_id: "tenant-aster",
          label: "HR Employee (Aster)",
          department_id: "hr",
          clearance: 1,
          roles: ["employee"],
          description: "Standard HR employee",
        },
      ],
    });

    renderAppAt("/chat");

    await waitFor(() => {
      expect(screen.getByText(/Sign in with Keycloak SSO/i)).toBeInTheDocument();
    });
    expect(await screen.findByText(/HR Employee \(Aster\)/i)).toBeInTheDocument();
    expect(window.localStorage.getItem("access_token")).toBeNull();
  });

  it("hides admin links for regular employee and denies unauthorized /admin access", async () => {
    vi.spyOn(apiModule.api, "getAuthConfig").mockResolvedValue({
      auth_mode: "oidc_pkce_bff",
      oidc_issuer_url: "http://127.0.0.1:8080/realms/securerag",
      client_id: "securerag-dashboard",
      demo_enabled: true,
    });
    vi.spyOn(apiModule.api, "getSession").mockResolvedValue({
      authenticated: true,
      expires_at: 1999999999,
      csrf_token: "csrf-test-token",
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

    renderAppAt("/admin");

    await waitFor(() => {
      expect(screen.getByText(/Access Denied/i)).toBeInTheDocument();
    });
    expect(screen.queryByRole("link", { name: /Users & Roles/i })).not.toBeInTheDocument();
    expect(screen.queryByRole("link", { name: /Ingestion/i })).not.toBeInTheDocument();
  });

  it("clears CSRF token and navigates cleanly on logout", async () => {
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
      csrf_token: "csrf-secret-value",
      user: {
        user_id: "aster-tenant-admin",
        tenant_id: "tenant-aster",
        department_id: "it",
        clearance: 4,
        active: true,
        roles: ["tenant_admin"],
        projects: [],
        oidc_sub: "sub-admin",
      },
    });
    vi.spyOn(apiModule.api, "getMyPermissions").mockResolvedValue({
      user_id: "aster-tenant-admin",
      tenant_id: "tenant-aster",
      department_id: "it",
      clearance: 4,
      roles: ["tenant_admin"],
      projects: [],
      permissions: ["documents:read", "documents:ingest", "admin:policies:read"],
    });
    vi.spyOn(apiModule.api, "listConversations").mockResolvedValue({
      items: [],
      total: 0,
      limit: 50,
      offset: 0,
    });
    const logoutSpy = vi
      .spyOn(apiModule.api, "logout")
      .mockResolvedValue({ logged_out: true, logout_url: null });

    renderAppAt("/profile");

    await waitFor(() => {
      expect(screen.getByText(/Identity & Session Profile/i)).toBeInTheDocument();
    });
    expect(apiModule.getCsrfToken()).toBe("csrf-secret-value");

    await user.click(screen.getByRole("button", { name: "Sign out" }));

    await waitFor(() => {
      expect(logoutSpy).toHaveBeenCalledTimes(1);
      expect(apiModule.getCsrfToken()).toBeNull();
    });
    expect(await screen.findByText(/Sign in with Keycloak SSO/i)).toBeInTheDocument();
  });
});
