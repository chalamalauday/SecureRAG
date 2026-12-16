import { useQuery } from "@tanstack/react-query";
import { AlertTriangle, BookOpen, FileCheck2, Lock, X } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import { api } from "@/services/api";
import type { CitationItem } from "@/types/api";

interface CitationPanelProps {
  citation: CitationItem | null;
  onClose: () => void;
}

export function CitationPanel({ citation, onClose }: CitationPanelProps) {
  const { data, isLoading, isError } = useQuery({
    queryKey: [
      "citation-revalidate",
      citation?.document_id,
      citation?.section_id,
      citation?.document_version,
    ],
    queryFn: () => {
      if (!citation) throw new Error("No citation");
      return api.revalidateCitation({
        document_id: citation.document_id,
        section_id: citation.section_id,
        document_version: citation.document_version,
        citation_id: citation.citation_id,
      });
    },
    enabled: Boolean(citation),
    staleTime: 0,
    gcTime: 0,
    retry: false,
  });

  if (!citation) return null;

  return (
    <aside
      aria-label="Citation source verification panel"
      className="fixed inset-y-0 right-0 z-40 flex w-full max-w-md flex-col border-l bg-card shadow-2xl"
    >
      <div className="flex items-center justify-between border-b px-5 py-4">
        <div className="flex items-center gap-2">
          <BookOpen className="h-4 w-4 text-accent" />
          <h2 className="text-sm font-semibold">Source Provenance Verification</h2>
        </div>
        <Button variant="ghost" size="icon" onClick={onClose} aria-label="Close source panel">
          <X className="h-4 w-4" />
        </Button>
      </div>

      <div className="flex-1 space-y-4 overflow-y-auto p-5">
        {isLoading ? (
          <div className="space-y-3" data-testid="citation-loading">
            <Skeleton className="h-5 w-3/4" />
            <Skeleton className="h-4 w-1/2" />
            <Skeleton className="h-32 w-full" />
          </div>
        ) : isError || !data ? (
          <div className="rounded-lg border border-destructive/40 bg-destructive/10 p-4 text-sm">
            <div className="flex items-center gap-2 font-medium text-destructive">
              <AlertTriangle className="h-4 w-4" />
              Unable to revalidate source
            </div>
            <p className="mt-1 text-xs text-muted-foreground">
              The source could not be verified against your current permissions.
            </p>
          </div>
        ) : !data.authorized ? (
          <div
            data-testid="citation-unavailable"
            className="rounded-lg border border-amber-500/40 bg-amber-500/10 p-4"
          >
            <div className="flex items-center gap-2 text-sm font-semibold text-amber-900 dark:text-amber-200">
              <Lock className="h-4 w-4" />
              Source Unavailable Under Current Permissions
            </div>
            <p className="mt-2 text-xs leading-relaxed text-muted-foreground">
              Access to this underlying document section has been revoked, reclassified, or
              removed since the answer was originally generated. Protected document titles and
              excerpts are hidden.
            </p>
          </div>
        ) : (
          <div className="space-y-4" data-testid="citation-authorized">
            <div className="rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-3 py-2 text-xs text-emerald-900 dark:text-emerald-200">
              <span className="inline-flex items-center gap-1.5 font-medium">
                <FileCheck2 className="h-3.5 w-3.5" />
                Live authorization check passed
              </span>
            </div>

            <div className="space-y-2 rounded-lg border bg-background p-4">
              <div className="text-xs font-medium uppercase tracking-wide text-muted-foreground">
                Authorized Document
              </div>
              <div className="text-sm font-semibold">{data.document_title}</div>
              {data.section_title && (
                <div className="text-xs text-muted-foreground">Section: {data.section_title}</div>
              )}
              <div className="flex flex-wrap gap-1.5 pt-1">
                {data.classification && (
                  <Badge variant="accent">{data.classification}</Badge>
                )}
                {data.document_version !== null && (
                  <Badge variant="outline">v{data.document_version}</Badge>
                )}
                {data.page_number !== null && (
                  <Badge variant="secondary">Page {data.page_number}</Badge>
                )}
                {citation.citation_id && (
                  <Badge variant="secondary">ID: {citation.citation_id}</Badge>
                )}
              </div>
            </div>

            <div className="space-y-2">
              <div className="text-xs font-medium uppercase tracking-wide text-muted-foreground">
                Verified Excerpt
              </div>
              <div className="whitespace-pre-wrap rounded-lg border bg-background p-4 text-xs leading-relaxed text-foreground">
                {data.content}
              </div>
            </div>
          </div>
        )}
      </div>
    </aside>
  );
}
