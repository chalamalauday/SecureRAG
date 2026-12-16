import * as React from "react";
import { useQuery } from "@tanstack/react-query";
import { BookOpen, ChevronLeft, ChevronRight, FileText, Layers, Search } from "lucide-react";
import { Alert, Select } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input, Skeleton } from "@/components/ui/input";
import { useAuth } from "@/features/auth/AuthContext";
import { api } from "@/services/api";
import type { DocumentSummary } from "@/types/api";

export function KnowledgeBasePage() {
  const { user } = useAuth();
  const [search, setSearch] = React.useState("");
  const [deptFilter, setDeptFilter] = React.useState("");
  const [typeFilter, setTypeFilter] = React.useState("");
  const [offset, setOffset] = React.useState(0);
  const [selectedDoc, setSelectedDoc] = React.useState<DocumentSummary | null>(null);
  const limit = 12;

  const docsQuery = useQuery({
    queryKey: [
      "documents",
      user?.tenant_id,
      user?.user_id,
      search,
      deptFilter,
      typeFilter,
      offset,
    ],
    queryFn: () =>
      api.listDocuments({
        search: search.trim() || undefined,
        department_id: deptFilter || undefined,
        document_type: typeFilter || undefined,
        limit,
        offset,
      }),
    enabled: Boolean(user),
  });

  const sectionsQuery = useQuery({
    queryKey: ["doc-sections", user?.tenant_id, user?.user_id, selectedDoc?.id],
    queryFn: () => api.getDocumentSections(selectedDoc!.id),
    enabled: Boolean(selectedDoc && user),
  });

  const chunksQuery = useQuery({
    queryKey: ["doc-chunks", user?.tenant_id, user?.user_id, selectedDoc?.id],
    queryFn: () => api.getDocumentChunks(selectedDoc!.id),
    enabled: Boolean(selectedDoc && user),
  });

  const docs = docsQuery.data?.items ?? [];
  const total = docsQuery.data?.total ?? 0;

  return (
    <div className="mx-auto max-w-6xl space-y-6 p-6">
      <div>
        <h1 className="text-xl font-semibold tracking-tight">Authorized Knowledge Base</h1>
        <p className="text-xs text-muted-foreground">
          Showing only documents, sections, and chunks authorized under your active RBAC, ABAC,
          ACL, and Row-Level Security policies.
        </p>
      </div>

      {/* Search and filter controls */}
      <div className="grid gap-3 sm:grid-cols-4">
        <div className="relative sm:col-span-2">
          <Search className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-muted-foreground" />
          <Input
            value={search}
            onChange={(e) => {
              setSearch(e.target.value);
              setOffset(0);
            }}
            placeholder="Search authorized document titles..."
            aria-label="Search documents"
            className="pl-9"
          />
        </div>
        <Select
          value={deptFilter}
          onChange={(e) => {
            setDeptFilter(e.target.value);
            setOffset(0);
          }}
          aria-label="Filter by department"
        >
          <option value="">All authorized departments</option>
          <option value="general">General</option>
          <option value="hr">Human Resources</option>
          <option value="engineering">Engineering</option>
          <option value="finance">Finance</option>
          <option value="executive">Executive</option>
        </Select>
        <Select
          value={typeFilter}
          onChange={(e) => {
            setTypeFilter(e.target.value);
            setOffset(0);
          }}
          aria-label="Filter by document type"
        >
          <option value="">All document types</option>
          <option value="policy">Policy</option>
          <option value="handbook">Handbook</option>
          <option value="memo">Memo</option>
          <option value="runbook">Runbook</option>
          <option value="report">Report</option>
        </Select>
      </div>

      <div className="grid gap-6 lg:grid-cols-5">
        {/* Document List */}
        <div className="space-y-3 lg:col-span-2">
          {docsQuery.isLoading ? (
            <div className="space-y-2">
              {[1, 2, 3, 4].map((n) => (
                <Skeleton key={n} className="h-20 w-full" />
              ))}
            </div>
          ) : docsQuery.isError ? (
            <Alert variant="destructive">Failed to load authorized documents.</Alert>
          ) : docs.length === 0 ? (
            <Card>
              <CardContent className="py-10 text-center text-xs text-muted-foreground">
                No accessible documents matched the current filters.
              </CardContent>
            </Card>
          ) : (
            <>
              <div className="space-y-2">
                {docs.map((doc) => {
                  const isSelected = selectedDoc?.id === doc.id;
                  return (
                    <button
                      key={doc.id}
                      type="button"
                      onClick={() => setSelectedDoc(doc)}
                      className={`w-full rounded-lg border p-3.5 text-left transition-colors ${
                        isSelected
                          ? "border-accent bg-secondary/70"
                          : "bg-card hover:border-accent/60 hover:bg-secondary/30"
                      }`}
                    >
                      <div className="flex items-start justify-between gap-2">
                        <span className="text-sm font-semibold">{doc.title}</span>
                        <Badge variant="outline">v{doc.current_version}</Badge>
                      </div>
                      <div className="mt-1.5 flex flex-wrap gap-1.5 text-[11px]">
                        <Badge variant="secondary">{doc.department_id}</Badge>
                        <Badge variant="secondary">{doc.document_type}</Badge>
                        <Badge variant="accent">{doc.source_policy_id}</Badge>
                      </div>
                    </button>
                  );
                })}
              </div>

              <div className="flex items-center justify-between pt-2 text-xs text-muted-foreground">
                <span>
                  Showing {offset + 1}-{Math.min(offset + docs.length, total)} of {total}
                </span>
                <div className="flex gap-1">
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
                    disabled={offset + limit >= total}
                    onClick={() => setOffset((o) => o + limit)}
                  >
                    Next
                    <ChevronRight className="h-3.5 w-3.5" />
                  </Button>
                </div>
              </div>
            </>
          )}
        </div>

        {/* Document Preview */}
        <div className="lg:col-span-3">
          {!selectedDoc ? (
            <Card>
              <CardContent className="flex flex-col items-center justify-center py-16 text-center">
                <BookOpen className="h-8 w-8 text-muted-foreground/50" />
                <div className="mt-3 text-sm font-medium">Select a document to inspect</div>
                <p className="mt-1 max-w-sm text-xs text-muted-foreground">
                  Only authorized sections and chunks matching your active clearance and policy
                  permissions will be rendered.
                </p>
              </CardContent>
            </Card>
          ) : (
            <Card>
              <CardHeader>
                <div className="flex flex-wrap items-start justify-between gap-2">
                  <div>
                    <CardTitle>{selectedDoc.title}</CardTitle>
                    <CardDescription className="mt-1">
                      {selectedDoc.id} · Dept: {selectedDoc.department_id} · Policy:{" "}
                      {selectedDoc.source_policy_id}
                    </CardDescription>
                  </div>
                  <Badge variant="accent">v{selectedDoc.current_version}</Badge>
                </div>
              </CardHeader>
              <CardContent className="space-y-4">
                <div>
                  <div className="mb-2 flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wide text-muted-foreground">
                    <Layers className="h-3.5 w-3.5" />
                    Authorized Sections ({sectionsQuery.data?.items.length ?? 0})
                  </div>
                  {sectionsQuery.isLoading ? (
                    <Skeleton className="h-12 w-full" />
                  ) : (
                    <div className="flex flex-wrap gap-1.5">
                      {(sectionsQuery.data?.items ?? []).map((sec) => (
                        <Badge key={sec.id} variant="outline">
                          {sec.ordinal}. {sec.title}
                        </Badge>
                      ))}
                    </div>
                  )}
                </div>

                <div>
                  <div className="mb-2 flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wide text-muted-foreground">
                    <FileText className="h-3.5 w-3.5" />
                    Authorized Chunks ({chunksQuery.data?.items.length ?? 0})
                  </div>
                  {chunksQuery.isLoading ? (
                    <div className="space-y-2">
                      <Skeleton className="h-24 w-full" />
                      <Skeleton className="h-24 w-full" />
                    </div>
                  ) : (chunksQuery.data?.items ?? []).length === 0 ? (
                    <div className="rounded-md border p-4 text-xs text-muted-foreground">
                      No authorized chunks visible under your current permissions.
                    </div>
                  ) : (
                    <div className="max-h-[460px] space-y-2.5 overflow-y-auto pr-1">
                      {(chunksQuery.data?.items ?? []).map((chunk) => (
                        <div key={chunk.id} className="rounded-lg border bg-background p-3.5">
                          <div className="mb-2 flex flex-wrap items-center justify-between gap-2 text-[11px]">
                            <div className="flex flex-wrap items-center gap-1.5">
                              <Badge variant="secondary">#{chunk.ordinal}</Badge>
                              <Badge variant="accent">{chunk.classification}</Badge>
                              <Badge variant="outline">{chunk.policy_id}</Badge>
                              {chunk.page_number !== null && (
                                <span className="text-muted-foreground">
                                  p.{chunk.page_number}
                                </span>
                              )}
                            </div>
                            <span className="font-mono text-muted-foreground">{chunk.id}</span>
                          </div>
                          <div className="whitespace-pre-wrap text-xs leading-relaxed">
                            {chunk.content}
                          </div>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              </CardContent>
            </Card>
          )}
        </div>
      </div>
    </div>
  );
}
