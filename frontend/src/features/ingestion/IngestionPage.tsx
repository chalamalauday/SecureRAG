import * as React from "react";
import { zodResolver } from "@hookform/resolvers/zod";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useForm } from "react-hook-form";
import { z } from "zod";
import {
  CheckCircle2,
  FileUp,
  RefreshCw,
  ShieldAlert,
  UploadCloud,
} from "lucide-react";
import { Alert, Select } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input, Skeleton } from "@/components/ui/input";
import { AccessDeniedPage } from "@/features/auth/AccessDeniedPage";
import { useAuth } from "@/features/auth/AuthContext";
import { formatRelativeTime } from "@/lib/utils";
import { api, ApiClientError } from "@/services/api";

const uploadSchema = z.object({
  document_id: z
    .string()
    .min(3, "Document ID must be at least 3 characters")
    .max(128)
    .regex(/^[a-zA-Z0-9._-]+$/, "Use alphanumeric, '.', '_' or '-' characters"),
  department_id: z.string().min(1, "Select a department"),
  document_type: z.enum(["policy", "handbook", "memo", "runbook", "report"]),
  source_policy_id: z.string().min(2, "Specify a valid tenant policy ID"),
});

type UploadFormValues = z.infer<typeof uploadSchema>;

export function IngestionPage() {
  const { user, hasPermission, hasRole } = useAuth();
  const queryClient = useQueryClient();
  const allowed =
    hasPermission("documents:ingest") || hasRole("ingestor") || hasRole("tenant_admin");

  const [selectedFile, setSelectedFile] = React.useState<File | null>(null);
  const [dragging, setDragging] = React.useState(false);
  const [uploadResultMsg, setUploadResultMsg] = React.useState<{
    variant: "success" | "warning" | "destructive";
    text: string;
  } | null>(null);

  const form = useForm<UploadFormValues>({
    resolver: zodResolver(uploadSchema),
    defaultValues: {
      document_id: "",
      department_id: user?.department_id ?? "general",
      document_type: "policy",
      source_policy_id: "",
    },
  });

  const jobsQuery = useQuery({
    queryKey: ["ingestion-jobs", user?.tenant_id, user?.user_id],
    queryFn: () => api.listIngestionJobs(30, 0),
    enabled: allowed && Boolean(user),
    refetchInterval: (q) => {
      const items = q.state.data?.items ?? [];
      return items.some((j) => j.status === "queued" || j.status === "processing")
        ? 3000
        : false;
    },
  });

  const policiesQuery = useQuery({
    queryKey: ["admin-policies-for-ingest", user?.tenant_id, user?.user_id],
    queryFn: () => api.listPolicies(),
    enabled: allowed && (hasPermission("admin:policies:read") || hasRole("tenant_admin")),
    retry: false,
  });

  const uploadMutation = useMutation({
    mutationFn: (values: UploadFormValues) => {
      if (!selectedFile) {
        throw new Error("Choose a file (.txt, .md, .pdf, .docx, .html) to upload.");
      }
      const fd = new FormData();
      fd.append("file", selectedFile);
      fd.append("document_id", values.document_id.trim());
      fd.append("department_id", values.department_id);
      fd.append("document_type", values.document_type);
      fd.append("source_policy_id", values.source_policy_id.trim());
      return api.uploadDocument(fd);
    },
    onSuccess: (res) => {
      void queryClient.invalidateQueries({ queryKey: ["ingestion-jobs"] });
      void queryClient.invalidateQueries({ queryKey: ["documents"] });
      if (res.status === "quarantined") {
        setUploadResultMsg({
          variant: "warning",
          text: `Job ${res.job_id} quarantined: ${res.quarantine_reason ?? res.error_code ?? "Validation failed"}`,
        });
      } else {
        setUploadResultMsg({
          variant: "success",
          text: `Document ${res.document_id} v${res.document_version ?? 1} indexed (${res.chunk_count} chunks across ${res.security_region_count} security region(s)).`,
        });
        setSelectedFile(null);
        form.reset({
          document_id: "",
          department_id: user?.department_id ?? "general",
          document_type: "policy",
          source_policy_id: valuesOrDefault(form.getValues("source_policy_id")),
        });
      }
    },
    onError: (err) => {
      const msg =
        err instanceof ApiClientError
          ? `${err.errorCode}: ${err.message}`
          : err instanceof Error
            ? err.message
            : "Document upload failed";
      setUploadResultMsg({ variant: "destructive", text: msg });
    },
  });

  const reingestMutation = useMutation({
    mutationFn: (docId: string) => api.reingestDocument(docId),
    onSuccess: (res) => {
      void queryClient.invalidateQueries({ queryKey: ["ingestion-jobs"] });
      setUploadResultMsg({
        variant: "success",
        text: `Re-ingested ${res.document_id} to v${res.document_version ?? "?"} (${res.chunk_count} chunks).`,
      });
    },
    onError: (err) => {
      setUploadResultMsg({
        variant: "destructive",
        text: err instanceof ApiClientError ? err.message : "Re-ingestion failed",
      });
    },
  });

  if (!allowed) {
    return (
      <AccessDeniedPage reason="Document ingestion requires documents:ingest authorization." />
    );
  }

  return (
    <div className="mx-auto max-w-6xl space-y-6 p-6">
      <div>
        <h1 className="text-xl font-semibold tracking-tight">Secure Document Ingestion</h1>
        <p className="text-xs text-muted-foreground">
          Upload documents with trusted backend-validated policy bindings. Client-supplied text
          markers cannot bypass server policy validation or cross-region chunking boundaries.
        </p>
      </div>

      {uploadResultMsg && (
        <Alert variant={uploadResultMsg.variant}>{uploadResultMsg.text}</Alert>
      )}

      <div className="grid gap-6 lg:grid-cols-5">
        {/* Upload Form */}
        <Card className="lg:col-span-2">
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <UploadCloud className="h-4 w-4 text-accent" />
              Ingest New Document
            </CardTitle>
            <CardDescription>
              Supported: .txt, .md, .pdf, .docx, .html (validated by magic bytes & security scan)
            </CardDescription>
          </CardHeader>
          <CardContent>
            <form
              className="space-y-4"
              onSubmit={form.handleSubmit((vals) => uploadMutation.mutate(vals))}
            >
              <div
                onDragOver={(e) => {
                  e.preventDefault();
                  setDragging(true);
                }}
                onDragLeave={() => setDragging(false)}
                onDrop={(e) => {
                  e.preventDefault();
                  setDragging(false);
                  const file = e.dataTransfer.files?.[0];
                  if (file) setSelectedFile(file);
                }}
                className={`flex flex-col items-center justify-center rounded-lg border-2 border-dashed p-5 text-center transition-colors ${
                  dragging ? "border-accent bg-accent/10" : "border-border bg-background"
                }`}
              >
                <FileUp className="h-6 w-6 text-muted-foreground" />
                <div className="mt-2 text-xs font-medium">
                  {selectedFile ? selectedFile.name : "Drag & drop file here"}
                </div>
                {selectedFile && (
                  <div className="text-[11px] text-muted-foreground">
                    {(selectedFile.size / 1024).toFixed(1)} KB
                  </div>
                )}
                <label className="mt-3 cursor-pointer text-xs font-medium text-accent hover:underline">
                  Choose file
                  <input
                    type="file"
                    accept=".txt,.md,.pdf,.docx,.html"
                    className="sr-only"
                    onChange={(e) => setSelectedFile(e.target.files?.[0] ?? null)}
                  />
                </label>
              </div>

              <div className="space-y-1">
                <label className="text-xs font-medium">Document ID</label>
                <Input
                  placeholder="e.g. aster-hr-travel-2026"
                  {...form.register("document_id")}
                />
                {form.formState.errors.document_id && (
                  <p className="text-[11px] text-destructive">
                    {form.formState.errors.document_id.message}
                  </p>
                )}
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div className="space-y-1">
                  <label className="text-xs font-medium">Department</label>
                  <Select {...form.register("department_id")}>
                    <option value="general">general</option>
                    <option value="hr">hr</option>
                    <option value="engineering">engineering</option>
                    <option value="finance">finance</option>
                    <option value="executive">executive</option>
                  </Select>
                </div>
                <div className="space-y-1">
                  <label className="text-xs font-medium">Type</label>
                  <Select {...form.register("document_type")}>
                    <option value="policy">policy</option>
                    <option value="handbook">handbook</option>
                    <option value="memo">memo</option>
                    <option value="runbook">runbook</option>
                    <option value="report">report</option>
                  </Select>
                </div>
              </div>

              <div className="space-y-1">
                <label className="text-xs font-medium">Source Policy ID</label>
                {policiesQuery.data?.items?.length ? (
                  <Select {...form.register("source_policy_id")}>
                    <option value="">Select tenant policy...</option>
                    {policiesQuery.data.items.map((pol) => (
                      <option key={pol.id} value={pol.id}>
                        {pol.id} ({pol.classification}, L{pol.min_clearance})
                      </option>
                    ))}
                  </Select>
                ) : (
                  <Input
                    placeholder="e.g. pol-aster-hr-internal"
                    {...form.register("source_policy_id")}
                  />
                )}
                {form.formState.errors.source_policy_id && (
                  <p className="text-[11px] text-destructive">
                    {form.formState.errors.source_policy_id.message}
                  </p>
                )}
              </div>

              <Button
                type="submit"
                className="w-full"
                disabled={uploadMutation.isPending || !selectedFile}
              >
                {uploadMutation.isPending ? "Validating & Indexing..." : "Upload & Index"}
              </Button>
            </form>
          </CardContent>
        </Card>

        {/* Job History */}
        <Card className="lg:col-span-3">
          <CardHeader>
            <CardTitle>Ingestion & Embedding Jobs</CardTitle>
            <CardDescription>
              Audit trail of parsing, permission-aware chunking, embedding generation, and
              quarantine outcomes
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-2.5">
            {jobsQuery.isLoading ? (
              <div className="space-y-2">
                {[1, 2, 3].map((n) => (
                  <Skeleton key={n} className="h-16 w-full" />
                ))}
              </div>
            ) : (jobsQuery.data?.items ?? []).length === 0 ? (
              <p className="py-8 text-center text-xs text-muted-foreground">
                No ingestion jobs recorded for your tenant yet.
              </p>
            ) : (
              (jobsQuery.data?.items ?? []).map((job) => (
                <div
                  key={job.id}
                  className="flex flex-wrap items-center justify-between gap-3 rounded-lg border bg-background p-3 text-xs"
                >
                  <div className="min-w-0 space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-semibold">{job.document_id}</span>
                      <Badge
                        variant={
                          job.status === "completed"
                            ? "success"
                            : job.status === "quarantined"
                              ? "warning"
                              : "destructive"
                        }
                        className="gap-1"
                      >
                        {job.status === "completed" ? (
                          <CheckCircle2 className="h-3 w-3" />
                        ) : (
                          <ShieldAlert className="h-3 w-3" />
                        )}
                        {job.status}
                      </Badge>
                      {job.document_version !== null && (
                        <Badge variant="outline">v{job.document_version}</Badge>
                      )}
                    </div>
                    <div className="text-[11px] text-muted-foreground">
                      {job.filename} · {job.chunk_count} chunks · {job.security_region_count}{" "}
                      regions · {formatRelativeTime(job.created_at)}
                    </div>
                    {(job.quarantine_reason || job.safe_error_message) && (
                      <div className="text-[11px] text-destructive">
                        {job.quarantine_reason ?? job.safe_error_message}
                      </div>
                    )}
                  </div>

                  {job.status === "completed" && (
                    <Button
                      variant="outline"
                      size="sm"
                      disabled={reingestMutation.isPending}
                      onClick={() => reingestMutation.mutate(job.document_id)}
                    >
                      <RefreshCw className="h-3.5 w-3.5" />
                      Re-ingest
                    </Button>
                  )}
                </div>
              ))
            )}
          </CardContent>
        </Card>
      </div>
    </div>
  );
}

function valuesOrDefault(val: string): string {
  return val || "";
}
