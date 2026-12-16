import type {
  AdminDepartment,
  AdminDocumentItem,
  AdminOverview,
  AdminRole,
  AdminUser,
  AuditLogEntry,
  AuthConfig,
  AuthSessionResponse,
  CitationRevalidateResponse,
  ConversationAskRequest,
  ConversationAskResponse,
  ConversationDetailResponse,
  ConversationListResponse,
  ConversationSummary,
  DemoProfile,
  DocumentChunk,
  DocumentListResponse,
  DocumentSection,
  DocumentSummary,
  DocumentUploadResponse,
  IngestionJob,
  MePermissionsResponse,
  PolicyItem,
  ReadinessStatus,
  ResearchBenchmarksResponse,
} from "@/types/api";

export class ApiClientError extends Error {
  status: number;
  errorCode: string;
  correlationId?: string;

  constructor(
    message: string,
    status: number,
    errorCode = "REQUEST_FAILED",
    correlationId?: string
  ) {
    super(message);
    this.name = "ApiClientError";
    this.status = status;
    this.errorCode = errorCode;
    this.correlationId = correlationId;
  }
}

let inMemoryCsrfToken: string | null = null;
let refreshPromise: Promise<boolean> | null = null;
let sessionExpiredHandler: (() => void) | null = null;

export function setCsrfToken(token: string | null): void {
  inMemoryCsrfToken = token;
}

export function getCsrfToken(): string | null {
  return inMemoryCsrfToken;
}

export function setSessionExpiredHandler(handler: (() => void) | null): void {
  sessionExpiredHandler = handler;
}

async function tryRefreshSession(): Promise<boolean> {
  if (!refreshPromise) {
    refreshPromise = (async () => {
      try {
        const headers: Record<string, string> = {};
        if (inMemoryCsrfToken) {
          headers["X-CSRF-Token"] = inMemoryCsrfToken;
        }
        const res = await fetch("/api/v1/auth/refresh", {
          method: "POST",
          credentials: "include",
          headers,
        });
        if (!res.ok) return false;
        const data = (await res.json()) as { csrf_token?: string };
        if (data.csrf_token) {
          inMemoryCsrfToken = data.csrf_token;
        }
        return true;
      } catch {
        return false;
      } finally {
        refreshPromise = null;
      }
    })();
  }
  return refreshPromise;
}

interface RequestOptions {
  method?: "GET" | "POST" | "PUT" | "PATCH" | "DELETE";
  body?: unknown;
  formData?: FormData;
  signal?: AbortSignal;
  timeoutMs?: number;
  skipRefresh?: boolean;
}

async function parseErrorResponse(res: Response): Promise<ApiClientError> {
  const corrId = res.headers.get("X-Correlation-ID") ?? undefined;
  try {
    const body = (await res.json()) as {
      error_code?: string;
      message?: string;
      detail?: string;
    };
    return new ApiClientError(
      body.message ?? body.detail ?? `Request failed (${res.status})`,
      res.status,
      body.error_code ?? `HTTP_${res.status}`,
      corrId
    );
  } catch {
    return new ApiClientError(
      `Request failed with status ${res.status}`,
      res.status,
      `HTTP_${res.status}`,
      corrId
    );
  }
}

export async function apiRequest<T>(
  path: string,
  options: RequestOptions = {}
): Promise<T> {
  const method = options.method ?? "GET";
  const timeoutMs = options.timeoutMs ?? 20_000;

  const controller = new AbortController();
  const timer = window.setTimeout(() => controller.abort(), timeoutMs);
  const externalSignal = options.signal;
  const onExternalAbort = () => controller.abort();
  if (externalSignal) {
    if (externalSignal.aborted) {
      controller.abort();
    } else {
      externalSignal.addEventListener("abort", onExternalAbort, { once: true });
    }
  }

  const headers: Record<string, string> = {};
  let body: BodyInit | undefined;
  if (options.formData) {
    body = options.formData;
  } else if (options.body !== undefined) {
    headers["Content-Type"] = "application/json";
    body = JSON.stringify(options.body);
  }
  if (
    method !== "GET" &&
    inMemoryCsrfToken
  ) {
    headers["X-CSRF-Token"] = inMemoryCsrfToken;
  }

  try {
    const res = await fetch(path, {
      method,
      credentials: "include",
      headers,
      body,
      signal: controller.signal,
    });

    if (
      res.status === 401 &&
      !options.skipRefresh &&
      !path.startsWith("/api/v1/auth/")
    ) {
      const refreshed = await tryRefreshSession();
      if (refreshed) {
        return apiRequest<T>(path, { ...options, skipRefresh: true });
      }
      sessionExpiredHandler?.();
    }

    if (!res.ok) {
      throw await parseErrorResponse(res);
    }
    if (res.status === 204) {
      return undefined as T;
    }
    return (await res.json()) as T;
  } catch (err) {
    if (err instanceof ApiClientError) {
      throw err;
    }
    if (err instanceof DOMException && err.name === "AbortError") {
      throw new ApiClientError("Request was cancelled or timed out", 499, "REQUEST_ABORTED");
    }
    throw new ApiClientError(
      "Unable to reach SecureRAG backend service",
      0,
      "NETWORK_ERROR"
    );
  } finally {
    window.clearTimeout(timer);
    externalSignal?.removeEventListener("abort", onExternalAbort);
  }
}

async function fetchNormalizedList<T>(path: string): Promise<{ items: T[] }> {
  const res = await apiRequest<T[] | { items: T[] }>(path);
  return Array.isArray(res) ? { items: res } : res;
}

export const api = {
  // Health
  getReadiness: () => apiRequest<ReadinessStatus>("/health/ready"),

  // Auth & Profile
  getAuthConfig: () => apiRequest<AuthConfig>("/api/v1/auth/config"),
  getSession: () => apiRequest<AuthSessionResponse>("/api/v1/auth/session", { skipRefresh: true }),
  getDemoProfiles: () =>
    apiRequest<{ profiles: DemoProfile[] }>("/api/v1/auth/demo-profiles"),
  demoLogin: (user_id: string) =>
    apiRequest<AuthSessionResponse & { csrf_token: string }>("/api/v1/auth/demo-login", {
      method: "POST",
      body: { user_id },
      skipRefresh: true,
    }),
  logout: () =>
    apiRequest<{ logged_out: boolean; logout_url: string | null }>("/api/v1/auth/logout", {
      method: "POST",
      skipRefresh: true,
    }),
  getMyPermissions: () => apiRequest<MePermissionsResponse>("/api/v1/me/permissions"),

  // Conversations & Grounded Ask
  listConversations: (params?: { search?: string; archived?: boolean; limit?: number }) => {
    const qs = new URLSearchParams();
    if (params?.search) qs.set("search", params.search);
    if (params?.archived !== undefined) qs.set("archived", String(params.archived));
    qs.set("limit", String(params?.limit ?? 50));
    return apiRequest<ConversationListResponse>(`/api/v1/conversations?${qs.toString()}`);
  },
  createConversation: (title = "New conversation") =>
    apiRequest<ConversationSummary>("/api/v1/conversations", {
      method: "POST",
      body: { title },
    }),
  getConversation: (conversationId: string) =>
    apiRequest<ConversationDetailResponse>(`/api/v1/conversations/${conversationId}`),
  updateConversation: (
    conversationId: string,
    payload: { title?: string; archived?: boolean }
  ) =>
    apiRequest<ConversationSummary>(`/api/v1/conversations/${conversationId}`, {
      method: "PATCH",
      body: payload,
    }),
  deleteConversation: (conversationId: string) =>
    apiRequest<{ deleted: boolean; id: string }>(`/api/v1/conversations/${conversationId}`, {
      method: "DELETE",
    }),
  askInConversation: (
    conversationId: string,
    payload: ConversationAskRequest,
    signal?: AbortSignal
  ) =>
    apiRequest<ConversationAskResponse>(`/api/v1/conversations/${conversationId}/ask`, {
      method: "POST",
      body: payload,
      signal,
      timeoutMs: 125_000,
    }),
  sendMessageFeedback: (
    conversationId: string,
    messageId: string,
    rating: "up" | "down",
    note?: string
  ) =>
    apiRequest<{ recorded: boolean }>(`/api/v1/conversations/${conversationId}/messages/${messageId}/feedback`, {
      method: "POST",
      body: { rating, note },
    }),
  revalidateCitation: (payload: {
    document_id: string;
    section_id: string;
    document_version: number;
    citation_id?: string | null;
  }) =>
    apiRequest<CitationRevalidateResponse>("/api/v1/citations/revalidate", {
      method: "POST",
      body: payload,
    }),

  // Authorized Knowledge Base
  listDocuments: (params?: {
    search?: string;
    department_id?: string;
    document_type?: string;
    limit?: number;
    offset?: number;
  }) => {
    const qs = new URLSearchParams();
    if (params?.search) qs.set("search", params.search);
    if (params?.department_id) qs.set("department_id", params.department_id);
    if (params?.document_type) qs.set("document_type", params.document_type);
    qs.set("limit", String(params?.limit ?? 20));
    qs.set("offset", String(params?.offset ?? 0));
    return apiRequest<DocumentListResponse>(`/api/v1/documents?${qs.toString()}`);
  },
  getDocument: (documentId: string) =>
    apiRequest<DocumentSummary>(`/api/v1/documents/${documentId}`),
  getDocumentSections: (documentId: string) =>
    apiRequest<{ document_id: string; items: DocumentSection[] }>(
      `/api/v1/documents/${documentId}/sections`
    ),
  getDocumentChunks: (documentId: string) =>
    apiRequest<{ document_id: string; items: DocumentChunk[] }>(
      `/api/v1/documents/${documentId}/chunks`
    ),

  // Ingestion
  uploadDocument: (formData: FormData) =>
    apiRequest<DocumentUploadResponse>("/api/v1/documents/upload", {
      method: "POST",
      formData,
      timeoutMs: 120_000,
    }),
  reingestDocument: (documentId: string) =>
    apiRequest<DocumentUploadResponse>(`/api/v1/documents/${documentId}/reingest`, {
      method: "POST",
      body: {},
      timeoutMs: 120_000,
    }),
  listIngestionJobs: (limit = 30, offset = 0) =>
    apiRequest<{ items: IngestionJob[]; limit: number; offset: number }>(
      `/api/v1/ingestion/jobs?limit=${limit}&offset=${offset}`
    ),

  // Tenant Administration
  getAdminOverview: () => apiRequest<AdminOverview>("/api/v1/admin/overview"),
  listDepartments: () => fetchNormalizedList<AdminDepartment>("/api/v1/admin/departments"),
  listUsers: () => fetchNormalizedList<AdminUser>("/api/v1/admin/users"),
  updateUserProfile: (
    userId: string,
    payload: { department_id?: string; clearance?: number; active?: boolean }
  ) =>
    apiRequest<AdminUser>(`/api/v1/admin/users/${userId}`, {
      method: "PATCH",
      body: payload,
    }),
  updateUserStatus: (userId: string, active: boolean) =>
    apiRequest<AdminUser>(`/api/v1/admin/users/${userId}/status`, {
      method: "PATCH",
      body: { active },
    }),
  assignUserRole: (userId: string, role_name: string) =>
    apiRequest<AdminUser>(`/api/v1/admin/users/${userId}/roles`, {
      method: "POST",
      body: { role_name },
    }),
  removeUserRole: (userId: string, roleName: string) =>
    apiRequest<AdminUser>(`/api/v1/admin/users/${userId}/roles/${roleName}`, {
      method: "DELETE",
    }),
  setUserAttribute: (userId: string, key: string, value: string) =>
    apiRequest<AdminUser>(`/api/v1/admin/users/${userId}/attributes`, {
      method: "PUT",
      body: { key, value },
    }),
  deleteUserAttribute: (userId: string, key: string, value?: string) =>
    apiRequest<AdminUser>(`/api/v1/admin/users/${userId}/attributes`, {
      method: "DELETE",
      body: { key, value },
    }),
  listRoles: () => fetchNormalizedList<AdminRole>("/api/v1/admin/roles"),
  listPolicies: () => fetchNormalizedList<PolicyItem>("/api/v1/admin/policies"),
  createPolicy: (payload: Record<string, unknown>) =>
    apiRequest<Record<string, unknown>>("/api/v1/admin/policies", {
      method: "POST",
      body: payload,
    }),
  updatePolicy: (policyId: string, payload: Record<string, unknown>) =>
    apiRequest<Record<string, unknown>>(`/api/v1/admin/policies/${policyId}`, {
      method: "PATCH",
      body: payload,
    }),
  addPolicyGrant: (
    policyId: string,
    payload: { grant_type: "user" | "role"; principal: string; effect: "allow" | "deny" }
  ) =>
    apiRequest<Record<string, unknown>>(`/api/v1/admin/policies/${policyId}/grants`, {
      method: "POST",
      body: payload,
    }),
  removePolicyGrant: (
    policyId: string,
    payload: { grant_type: "user" | "role"; principal: string; effect: "allow" | "deny" }
  ) => {
    const qs = new URLSearchParams({
      grant_type: payload.grant_type,
      principal: payload.principal,
      effect: payload.effect,
    });
    return apiRequest<Record<string, unknown>>(
      `/api/v1/admin/policies/${policyId}/grants?${qs.toString()}`,
      { method: "DELETE" }
    );
  },
  revokePolicy: (policyId: string) =>
    apiRequest<Record<string, unknown>>(`/api/v1/admin/policies/${policyId}/revoke`, {
      method: "POST",
    }),
  listAdminDocuments: () =>
    fetchNormalizedList<AdminDocumentItem>("/api/v1/admin/documents"),
  updateAdminDocument: (
    documentId: string,
    payload: { source_policy_id?: string; department_id?: string; active?: boolean; title?: string }
  ) =>
    apiRequest<AdminDocumentItem>(`/api/v1/admin/documents/${documentId}`, {
      method: "PATCH",
      body: payload,
    }),
  deactivateAdminDocument: (documentId: string) =>
    apiRequest<AdminDocumentItem>(`/api/v1/admin/documents/${documentId}`, {
      method: "DELETE",
    }),
  listAuditLogs: (params?: {
    action?: string;
    decision?: string;
    user_id?: string;
    limit?: number;
    offset?: number;
  }) => {
    const qs = new URLSearchParams();
    if (params?.action) qs.set("action", params.action);
    if (params?.decision) qs.set("decision", params.decision);
    if (params?.user_id) qs.set("user_id", params.user_id);
    qs.set("limit", String(params?.limit ?? 50));
    qs.set("offset", String(params?.offset ?? 0));
    return apiRequest<{ items: AuditLogEntry[]; limit: number; offset: number }>(
      `/api/v1/admin/audit-logs?${qs.toString()}`
    );
  },

  // Research Demo Metrics
  getResearchBenchmarks: () =>
    apiRequest<ResearchBenchmarksResponse>("/api/v1/research/benchmarks"),
};
