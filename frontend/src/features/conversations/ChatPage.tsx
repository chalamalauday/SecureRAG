import * as React from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useNavigate, useParams } from "react-router-dom";
import {
  AlertCircle,
  BookMarked,
  Check,
  Copy,
  FileWarning,
  Loader2,
  RefreshCw,
  SendHorizontal,
  Settings2,
  ShieldCheck,
  ShieldOff,
  SlidersHorizontal,
  Square,
  ThumbsDown,
  ThumbsUp,
} from "lucide-react";
import { CitationPanel } from "@/components/citations/CitationPanel";
import { MarkdownRenderer } from "@/components/chat/MarkdownRenderer";
import { Alert, Select } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import { Textarea } from "@/components/ui/input";
import { useAuth } from "@/features/auth/AuthContext";
import { formatLatencyMs, formatRelativeTime } from "@/lib/utils";
import { api, ApiClientError } from "@/services/api";
import type { CitationItem, ConversationMessage } from "@/types/api";

const SUGGESTED_PROMPTS = [
  "What is our annual and bereavement leave policy?",
  "What are the executive bonus and compensation structure guidelines?",
  "What incident response and security guidelines apply to engineering deployments?",
  "Which benefits and onboarding policies apply to employees?",
];

export function ChatPage() {
  const { conversationId } = useParams<{ conversationId?: string }>();
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const { user } = useAuth();

  const [input, setInput] = React.useState("");
  const [mode, setMode] = React.useState<"hybrid_rerank" | "hybrid" | "dense" | "lexical">(
    "hybrid_rerank"
  );
  const [topK, setTopK] = React.useState(3);
  const [useMemory, setUseMemory] = React.useState(true);
  const [showAdvanced, setShowAdvanced] = React.useState(false);
  const [selectedCitation, setSelectedCitation] = React.useState<CitationItem | null>(null);
  const [copiedId, setCopiedId] = React.useState<string | null>(null);
  const [errorMsg, setErrorMsg] = React.useState<string | null>(null);
  const [elapsedSec, setElapsedSec] = React.useState(0);

  const abortRef = React.useRef<AbortController | null>(null);
  const endRef = React.useRef<HTMLDivElement | null>(null);

  const detailQuery = useQuery({
    queryKey: ["conversation", user?.tenant_id, user?.user_id, conversationId],
    queryFn: () => api.getConversation(conversationId!),
    enabled: Boolean(conversationId && user),
    staleTime: 0,
  });

  const askMutation = useMutation({
    mutationFn: async ({
      targetConvId,
      queryText,
      parentMessageId,
    }: {
      targetConvId?: string;
      queryText: string;
      parentMessageId?: string;
    }) => {
      let convId = targetConvId;
      if (!convId) {
        const title = queryText.slice(0, 64);
        const created = await api.createConversation(title);
        convId = created.id;
      }
      const controller = new AbortController();
      abortRef.current = controller;
      const res = await api.askInConversation(
        convId,
        {
          query: queryText,
          mode,
          top_k: topK,
          use_conversation_memory: useMemory,
          parent_message_id: parentMessageId ?? null,
        },
        controller.signal
      );
      return res;
    },
    onSuccess: (res) => {
      abortRef.current = null;
      setInput("");
      setErrorMsg(null);
      void queryClient.invalidateQueries({ queryKey: ["conversations"] });
      void queryClient.invalidateQueries({
        queryKey: ["conversation", user?.tenant_id, user?.user_id, res.conversation.id],
      });
      if (!conversationId || conversationId !== res.conversation.id) {
        navigate(`/chat/${res.conversation.id}`, { replace: true });
      }
    },
    onError: (err) => {
      abortRef.current = null;
      if (err instanceof ApiClientError) {
        if (err.errorCode === "REQUEST_ABORTED") {
          setErrorMsg("Generation request cancelled before completion.");
        } else {
          setErrorMsg(err.message);
        }
      } else {
        setErrorMsg("Unable to complete request. Please try again.");
      }
    },
  });

  const feedbackMutation = useMutation({
    mutationFn: ({
      convId,
      messageId,
      rating,
    }: {
      convId: string;
      messageId: string;
      rating: "up" | "down";
    }) => api.sendMessageFeedback(convId, messageId, rating),
    onSuccess: (_res, vars) => {
      void queryClient.invalidateQueries({
        queryKey: ["conversation", user?.tenant_id, user?.user_id, vars.convId],
      });
    },
  });

  React.useEffect(() => {
    if (!askMutation.isPending) {
      setElapsedSec(0);
      return;
    }
    const start = Date.now();
    const id = window.setInterval(() => {
      setElapsedSec(Math.floor((Date.now() - start) / 1000));
    }, 500);
    return () => window.clearInterval(id);
  }, [askMutation.isPending]);

  React.useEffect(() => {
    endRef.current?.scrollIntoView({ behavior: "smooth" });
  }, [detailQuery.data?.messages.length, askMutation.isPending]);

  const submitQuery = (textOverride?: string) => {
    const trimmed = (textOverride ?? input).trim();
    if (!trimmed || askMutation.isPending) return;
    setErrorMsg(null);
    askMutation.mutate({
      targetConvId: conversationId,
      queryText: trimmed,
    });
  };

  const handleRegenerate = (assistantMsg: ConversationMessage, idx: number) => {
    const messages = detailQuery.data?.messages ?? [];
    for (let i = idx - 1; i >= 0; i -= 1) {
      if (messages[i].role === "user") {
        askMutation.mutate({
          targetConvId: conversationId,
          queryText: messages[i].content,
          parentMessageId: assistantMsg.id,
        });
        break;
      }
    }
  };

  const messages = detailQuery.data?.messages ?? [];
  const mem = detailQuery.data?.memory_status;

  return (
    <div className="flex h-full flex-col">
      {/* Main Scrollable Thread */}
      <div className="flex-1 overflow-y-auto px-4 py-6">
        <div className="mx-auto max-w-3xl space-y-6">
          {conversationId && detailQuery.isLoading ? (
            <div className="space-y-4">
              <Skeleton className="h-12 w-2/3 ml-auto" />
              <Skeleton className="h-28 w-4/5" />
              <Skeleton className="h-12 w-1/2 ml-auto" />
            </div>
          ) : conversationId && detailQuery.isError ? (
            <Alert variant="destructive">
              Unable to load conversation. It may have been deleted or belongs to another user.
            </Alert>
          ) : messages.length === 0 && !askMutation.isPending ? (
            /* Welcome Screen */
            <div className="py-10 text-center">
              <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-xl bg-primary/10 text-primary dark:bg-accent/15 dark:text-accent">
                <ShieldCheck className="h-6 w-6" />
              </div>
              <h1 className="mt-4 text-xl font-semibold tracking-tight">
                Enterprise Knowledge Assistant
              </h1>
              <p className="mx-auto mt-2 max-w-lg text-sm text-muted-foreground">
                Ask questions across authorized enterprise documents. Responses are retrieved
                permission-first, validated against citations, and checked before display.
              </p>

              <div className="mt-8 grid gap-2.5 text-left sm:grid-cols-2">
                {SUGGESTED_PROMPTS.map((promptText) => (
                  <button
                    key={promptText}
                    type="button"
                    onClick={() => submitQuery(promptText)}
                    className="rounded-lg border bg-card p-3.5 text-xs leading-relaxed text-card-foreground shadow-sm transition-colors hover:border-accent hover:bg-secondary/40 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                  >
                    {promptText}
                  </button>
                ))}
              </div>
            </div>
          ) : (
            /* Active Conversation Messages */
            <>
              {detailQuery.data?.conversation && (
                <div className="flex flex-wrap items-center justify-between gap-2 border-b pb-3 text-xs text-muted-foreground">
                  <div className="font-medium text-foreground">
                    {detailQuery.data.conversation.title}
                  </div>
                  {mem && (
                    <div className="flex items-center gap-2">
                      <Badge variant="outline" className="text-[11px]">
                        Memory: {mem.active_history_turns}/{mem.max_history_turns} turns
                      </Badge>
                      {mem.excluded_invalidated_turns > 0 && (
                        <Badge variant="warning" className="text-[11px]">
                          {mem.excluded_invalidated_turns} revoked excluded
                        </Badge>
                      )}
                    </div>
                  )}
                </div>
              )}

              {messages.map((msg, idx) => {
                if (msg.role === "user") {
                  return (
                    <div key={msg.id} className="flex justify-end">
                      <div className="max-w-[85%] rounded-2xl rounded-br-sm bg-primary px-4 py-2.5 text-sm text-primary-foreground shadow-sm">
                        <div className="whitespace-pre-wrap">{msg.content}</div>
                      </div>
                    </div>
                  );
                }

                if (msg.status === "invalidated") {
                  return (
                    <div
                      key={msg.id}
                      data-testid="invalidated-assistant-message"
                      className="rounded-xl border border-amber-500/40 bg-amber-500/10 p-4"
                    >
                      <div className="flex items-center gap-2 text-xs font-semibold text-amber-900 dark:text-amber-200">
                        <ShieldOff className="h-4 w-4" />
                        Historical Response Unavailable Under Current Permissions
                      </div>
                      <p className="mt-1.5 text-xs leading-relaxed text-muted-foreground">
                        {msg.content}
                      </p>
                      <div className="mt-2 flex flex-wrap gap-1.5 text-[11px]">
                        <Badge variant="warning">
                          {msg.invalidation_reason || "SOURCE_PERMISSION_CHANGED"}
                        </Badge>
                        <span className="text-muted-foreground">
                          Excluded from future conversation memory
                        </span>
                      </div>
                    </div>
                  );
                }

                const latency =
                  typeof msg.security_metadata?.total_latency_ms === "number"
                    ? msg.security_metadata.total_latency_ms
                    : null;

                return (
                  <div
                    key={msg.id}
                    data-testid="assistant-message"
                    className="space-y-3 rounded-xl border bg-card p-4 shadow-sm"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        {msg.status === "abstained" ? (
                          <Badge variant="warning" className="gap-1">
                            <FileWarning className="h-3 w-3" />
                            Insufficient Authorized Evidence
                          </Badge>
                        ) : (
                          <Badge variant="accent" className="gap-1">
                            <ShieldCheck className="h-3 w-3" />
                            Verified Grounded Answer
                          </Badge>
                        )}
                        {msg.retrieval_mode && (
                          <span className="text-[11px] text-muted-foreground">
                            {msg.retrieval_mode}
                          </span>
                        )}
                      </div>
                      <span className="text-[11px] text-muted-foreground">
                        {formatRelativeTime(msg.created_at)}
                      </span>
                    </div>

                    <MarkdownRenderer content={msg.content} />

                    {/* Validated Citation Cards */}
                    {msg.citations.length > 0 && (
                      <div className="space-y-1.5 border-t pt-3">
                        <div className="text-[11px] font-medium uppercase tracking-wide text-muted-foreground">
                          Validated Sources ({msg.citations.length})
                        </div>
                        <div className="flex flex-wrap gap-2">
                          {msg.citations.map((cit) => (
                            <button
                              key={`${cit.citation_id}-${cit.section_id}`}
                              type="button"
                              onClick={() => setSelectedCitation(cit)}
                              className="inline-flex items-center gap-1.5 rounded-md border bg-background px-2.5 py-1.5 text-xs transition-colors hover:border-accent hover:bg-secondary/50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                            >
                              <BookMarked className="h-3.5 w-3.5 text-accent" />
                              <span className="font-medium">{cit.citation_id}</span>
                              <span className="text-muted-foreground">
                                {cit.document_id} · v{cit.document_version}
                                {cit.page_number !== null ? ` · p.${cit.page_number}` : ""}
                              </span>
                            </button>
                          ))}
                        </div>
                      </div>
                    )}

                    {/* Message Actions + Grounding Footer */}
                    <div className="flex flex-wrap items-center justify-between gap-2 border-t pt-2.5 text-[11px] text-muted-foreground">
                      <div className="flex items-center gap-1">
                        <Button
                          type="button"
                          variant="ghost"
                          size="sm"
                          className="h-7 px-2 text-xs"
                          onClick={() => {
                            void navigator.clipboard?.writeText(msg.content);
                            setCopiedId(msg.id);
                            window.setTimeout(() => setCopiedId(null), 1500);
                          }}
                        >
                          {copiedId === msg.id ? (
                            <Check className="h-3.5 w-3.5 text-accent" />
                          ) : (
                            <Copy className="h-3.5 w-3.5" />
                          )}
                          Copy
                        </Button>
                        {conversationId && (
                          <>
                            <Button
                              type="button"
                              variant={msg.feedback?.rating === "up" ? "secondary" : "ghost"}
                              size="sm"
                              aria-label="Helpful response"
                              className="h-7 px-2"
                              onClick={() =>
                                feedbackMutation.mutate({
                                  convId: conversationId,
                                  messageId: msg.id,
                                  rating: "up",
                                })
                              }
                            >
                              <ThumbsUp className="h-3.5 w-3.5" />
                            </Button>
                            <Button
                              type="button"
                              variant={msg.feedback?.rating === "down" ? "secondary" : "ghost"}
                              size="sm"
                              aria-label="Unhelpful response"
                              className="h-7 px-2"
                              onClick={() =>
                                feedbackMutation.mutate({
                                  convId: conversationId,
                                  messageId: msg.id,
                                  rating: "down",
                                })
                              }
                            >
                              <ThumbsDown className="h-3.5 w-3.5" />
                            </Button>
                            <Button
                              type="button"
                              variant="ghost"
                              size="sm"
                              className="h-7 px-2 text-xs"
                              disabled={askMutation.isPending}
                              onClick={() => handleRegenerate(msg, idx)}
                            >
                              <RefreshCw className="h-3.5 w-3.5" />
                              Regenerate
                            </Button>
                          </>
                        )}
                      </div>

                      <div className="flex items-center gap-2">
                        {msg.model_name && <span>{msg.model_name}</span>}
                        {latency !== null && <span>{formatLatencyMs(latency)}</span>}
                      </div>
                    </div>
                  </div>
                );
              })}

              {/* Honest Synchronous Processing Indicator (§16 — no fake stage timers or unvalidated tokens) */}
              {askMutation.isPending && (
                <div
                  data-testid="generation-processing"
                  className="flex items-center justify-between gap-4 rounded-xl border bg-card p-4 shadow-sm"
                >
                  <div className="flex items-center gap-3">
                    <Loader2 className="h-4 w-4 animate-spin text-accent" />
                    <div>
                      <div className="text-xs font-medium">
                        Processing permission-checked request ({elapsedSec}s)
                      </div>
                      <div className="text-[11px] text-muted-foreground">
                        Responses are held until retrieval authorization, grounding, and citation
                        checks complete.
                      </div>
                    </div>
                  </div>
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    onClick={() => abortRef.current?.abort()}
                  >
                    <Square className="h-3 w-3" />
                    Stop
                  </Button>
                </div>
              )}
            </>
          )}

          {errorMsg && (
            <Alert variant="destructive" className="flex items-center gap-2">
              <AlertCircle className="h-4 w-4 shrink-0" />
              <span>{errorMsg}</span>
            </Alert>
          )}
          <div ref={endRef} />
        </div>
      </div>

      {/* Composer */}
      <div className="border-t bg-card px-4 py-3">
        <div className="mx-auto max-w-3xl space-y-2">
          {showAdvanced && (
            <div className="flex flex-wrap items-center gap-4 rounded-md border bg-background p-3 text-xs">
              <label className="flex items-center gap-2">
                <span className="text-muted-foreground">Retrieval mode:</span>
                <Select
                  value={mode}
                  onChange={(e) =>
                    setMode(
                      e.target.value as "hybrid_rerank" | "hybrid" | "dense" | "lexical"
                    )
                  }
                  className="h-7 w-40 text-xs"
                >
                  <option value="hybrid_rerank">Hybrid + Rerank (Recommended)</option>
                  <option value="hybrid">Hybrid (RRF)</option>
                  <option value="dense">Dense Vector Only</option>
                  <option value="lexical">Lexical GIN Only</option>
                </Select>
              </label>

              <label className="flex items-center gap-2">
                <span className="text-muted-foreground">Top K:</span>
                <Select
                  value={String(topK)}
                  onChange={(e) => setTopK(Number(e.target.value))}
                  className="h-7 w-20 text-xs"
                >
                  <option value="3">3</option>
                  <option value="5">5</option>
                  <option value="8">8</option>
                </Select>
              </label>

              <label className="flex items-center gap-2 cursor-pointer">
                <input
                  type="checkbox"
                  checked={useMemory}
                  onChange={(e) => setUseMemory(e.target.checked)}
                  className="rounded border-input accent-accent"
                />
                <span>Use bounded conversation memory</span>
              </label>
            </div>
          )}

          <div className="flex items-end gap-2">
            <Button
              type="button"
              variant={showAdvanced ? "secondary" : "outline"}
              size="icon"
              aria-label="Retrieval settings"
              onClick={() => setShowAdvanced((s) => !s)}
              className="shrink-0"
            >
              {showAdvanced ? (
                <SlidersHorizontal className="h-4 w-4 text-accent" />
              ) : (
                <Settings2 className="h-4 w-4" />
              )}
            </Button>

            <Textarea
              value={input}
              onChange={(e) => setInput(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter" && !e.shiftKey) {
                  e.preventDefault();
                  submitQuery();
                }
              }}
              placeholder="Ask a question across your authorized enterprise documents..."
              aria-label="Message input"
              maxLength={4000}
              rows={2}
              disabled={askMutation.isPending}
              className="min-h-[44px] max-h-40 resize-y"
            />

            <Button
              type="button"
              onClick={() => submitQuery()}
              disabled={!input.trim() || askMutation.isPending}
              className="shrink-0"
              aria-label="Send message"
            >
              {askMutation.isPending ? (
                <Loader2 className="h-4 w-4 animate-spin" />
              ) : (
                <SendHorizontal className="h-4 w-4" />
              )}
              Send
            </Button>
          </div>
          <div className="flex items-center justify-between text-[11px] text-muted-foreground">
            <span>Enter to send · Shift+Enter for newline · Grounded via local Ollama</span>
            <span>{input.length}/4000</span>
          </div>
        </div>
      </div>

      <CitationPanel
        citation={selectedCitation}
        onClose={() => setSelectedCitation(null)}
      />
    </div>
  );
}
