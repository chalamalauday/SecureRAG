import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { AuthProvider } from "@/features/auth/AuthContext";
import { ThemeProvider } from "@/features/auth/ThemeProvider";
import { ChatPage } from "@/features/conversations/ChatPage";
import * as apiModule from "@/services/api";

function renderChat(convId?: string) {
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  return render(
    <ThemeProvider>
      <QueryClientProvider client={client}>
        <AuthProvider>
          <MemoryRouter initialEntries={[convId ? `/chat/${convId}` : "/chat"]}>
            <Routes>
              <Route path="/chat" element={<ChatPage />} />
              <Route path="/chat/:conversationId" element={<ChatPage />} />
            </Routes>
          </MemoryRouter>
        </AuthProvider>
      </QueryClientProvider>
    </ThemeProvider>
  );
}

describe("Mocked Chat, Revoked Historical Messages & Citation Revalidation (§30)", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
    vi.spyOn(apiModule.api, "getAuthConfig").mockResolvedValue({
      auth_mode: "oidc_pkce_bff",
      oidc_issuer_url: "http://127.0.0.1:8080/realms/securerag",
      client_id: "securerag-dashboard",
      demo_enabled: true,
    });
    vi.spyOn(apiModule.api, "getSession").mockResolvedValue({
      authenticated: true,
      expires_at: 1999999999,
      csrf_token: "csrf-tok",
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
  });

  it("renders invalidated historical assistant message safely and handles denied citation revalidation", async () => {
    const user = userEvent.setup();
    vi.spyOn(apiModule.api, "getConversation").mockResolvedValue({
      conversation: {
        id: "11111111-1111-1111-1111-111111111111",
        tenant_id: "tenant-aster",
        user_id: "aster-hr-employee",
        title: "Leave and Compensation",
        archived: false,
        archived_at: null,
        created_at: "2026-12-14T00:00:00Z",
        updated_at: "2026-12-14T00:00:00Z",
        last_message_at: "2026-12-14T00:00:00Z",
        message_count: 4,
        invalidated_message_count: 1,
      },
      memory_status: {
        max_history_turns: 6,
        max_history_tokens: 800,
        active_history_turns: 1,
        excluded_invalidated_turns: 1,
      },
      messages: [
        {
          id: "m1",
          conversation_id: "11111111-1111-1111-1111-111111111111",
          role: "user",
          content: "What is our leave policy?",
          status: "active",
          invalidation_reason: null,
          invalidated_at: null,
          citations: [],
          model_name: null,
          model_digest: null,
          retrieval_mode: null,
          security_metadata: {},
          feedback: null,
          parent_message_id: null,
          created_at: "2026-12-14T00:00:00Z",
          dependency_count: 0,
        },
        {
          id: "m2",
          conversation_id: "11111111-1111-1111-1111-111111111111",
          role: "assistant",
          content: "Annual leave is 15 days.",
          status: "active",
          invalidation_reason: null,
          invalidated_at: null,
          citations: [
            {
              citation_id: "C1",
              document_id: "doc-leave",
              document_version: 1,
              section_id: "sec-leave-1",
              page_number: 1,
              source_offset_start: 0,
              source_offset_end: 40,
              supported: true,
              support_score: 0.9,
            },
          ],
          model_name: "qwen2.5:3b",
          model_digest: "abc",
          retrieval_mode: "hybrid_rerank",
          security_metadata: { total_latency_ms: 4200 },
          feedback: null,
          parent_message_id: null,
          created_at: "2026-12-14T00:01:00Z",
          dependency_count: 1,
        },
        {
          id: "m3",
          conversation_id: "11111111-1111-1111-1111-111111111111",
          role: "user",
          content: "What are executive salaries?",
          status: "active",
          invalidation_reason: null,
          invalidated_at: null,
          citations: [],
          model_name: null,
          model_digest: null,
          retrieval_mode: null,
          security_metadata: {},
          feedback: null,
          parent_message_id: null,
          created_at: "2026-12-14T00:02:00Z",
          dependency_count: 0,
        },
        {
          id: "m4",
          conversation_id: "11111111-1111-1111-1111-111111111111",
          role: "assistant",
          content: "This historical response is unavailable because your access to one or more source documents has changed.",
          status: "invalidated",
          invalidation_reason: "SOURCE_PERMISSION_CHANGED",
          invalidated_at: "2026-12-14T00:03:00Z",
          citations: [],
          model_name: "qwen2.5:3b",
          model_digest: "abc",
          retrieval_mode: "hybrid_rerank",
          security_metadata: {},
          feedback: null,
          parent_message_id: null,
          created_at: "2026-12-14T00:02:10Z",
          dependency_count: 1,
        },
      ],
    });

    const revalidateSpy = vi.spyOn(apiModule.api, "revalidateCitation").mockResolvedValue({
      authorized: false,
      citation_id: "C1",
      document_id: null,
      document_title: null,
      section_id: null,
      section_title: null,
      document_version: null,
      classification: null,
      content: null,
      page_number: null,
      source_offset_start: null,
      source_offset_end: null,
      unavailable_reason: "SOURCE_UNAVAILABLE",
    });

    renderChat("11111111-1111-1111-1111-111111111111");

    await waitFor(() => {
      expect(screen.getByTestId("invalidated-assistant-message")).toBeInTheDocument();
    });
    expect(screen.getByText(/1 revoked excluded/i)).toBeInTheDocument();
    expect(screen.getByText(/Annual leave is 15 days\./)).toBeInTheDocument();

    // Open citation and confirm live revalidation failure hides document metadata
    await user.click(screen.getByRole("button", { name: /C1 doc-leave/i }));

    await waitFor(() => {
      expect(revalidateSpy).toHaveBeenCalledTimes(1);
      expect(screen.getByTestId("citation-unavailable")).toBeInTheDocument();
    });
  });

  it("supports keyboard Enter submission and Shift+Enter newline without submitting", async () => {
    const user = userEvent.setup();
    const createSpy = vi.spyOn(apiModule.api, "createConversation").mockResolvedValue({
      id: "22222222-2222-2222-2222-222222222222",
      tenant_id: "tenant-aster",
      user_id: "aster-hr-employee",
      title: "Leave question",
      archived: false,
      archived_at: null,
      created_at: "2026-12-14T00:00:00Z",
      updated_at: "2026-12-14T00:00:00Z",
      last_message_at: "2026-12-14T00:00:00Z",
      message_count: 0,
      invalidated_message_count: 0,
    });
    const askSpy = vi.spyOn(apiModule.api, "askInConversation").mockRejectedValue(
      new apiModule.ApiClientError("Rate limit exceeded", 429, "RATE_LIMITED")
    );

    renderChat();

    const textbox = screen.getByLabelText("Message input");
    await user.type(textbox, "Line 1{Shift>}{Enter}{/Shift}Line 2");
    expect(createSpy).not.toHaveBeenCalled();

    await user.keyboard("{Enter}");

    await waitFor(() => {
      expect(createSpy).toHaveBeenCalledTimes(1);
      expect(askSpy).toHaveBeenCalledTimes(1);
      expect(screen.getByText(/Rate limit exceeded/i)).toBeInTheDocument();
    });
  });
});
