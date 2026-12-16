import { useQuery } from "@tanstack/react-query";
import { FlaskConical, ShieldAlert, ShieldCheck } from "lucide-react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Legend,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { AccessDeniedPage } from "@/features/auth/AccessDeniedPage";
import { useAuth } from "@/features/auth/AuthContext";
import { api, ApiClientError } from "@/services/api";

export function ResearchPage() {
  const { authConfig, hasRole } = useAuth();
  const allowed =
    Boolean(authConfig?.demo_enabled) || hasRole("tenant_admin") || hasRole("auditor");

  const query = useQuery({
    queryKey: ["research-benchmarks"],
    queryFn: () => api.getResearchBenchmarks(),
    enabled: allowed,
  });

  if (!allowed) {
    return <AccessDeniedPage reason="Research benchmark portal is disabled outside authorized demo/admin sessions." />;
  }

  if (query.isError) {
    const err = query.error;
    if (err instanceof ApiClientError && err.status === 403) {
      return <AccessDeniedPage reason={err.message} />;
    }
    return (
      <div className="p-6">
        <Alert variant="destructive">Failed to load benchmark artifacts.</Alert>
      </div>
    );
  }

  const data = query.data;

  return (
    <div className="mx-auto max-w-6xl space-y-6 p-6">
      <div>
        <div className="flex flex-wrap items-center gap-2">
          <h1 className="text-xl font-semibold tracking-tight">
            Research Demonstration & Benchmark Artifacts
          </h1>
          <Badge variant="accent">Read-Only Artifacts</Badge>
        </div>
        <p className="mt-1 text-xs text-muted-foreground">
          Academic evaluation summaries comparing permission granularity, authorization timing,
          chunking boundary isolation, hybrid retrieval, and grounded generation. Insecure
          research baselines are reported solely for historical comparison and are never exposed on
          production search routes.
        </p>
      </div>

      {query.isLoading || !data ? (
        <Skeleton className="h-96 w-full" />
      ) : (
        <>
          <div className="grid gap-4 sm:grid-cols-3">
            <Card>
              <CardHeader className="pb-2">
                <CardDescription>Authorization Matrix Verified</CardDescription>
                <CardTitle className="text-2xl">
                  {data.regression_summary.authorization_matrix_cases.toLocaleString()} cases
                </CardTitle>
              </CardHeader>
              <CardContent className="text-xs text-muted-foreground">
                28 canonical users × 106 chunks verified against RLS
              </CardContent>
            </Card>
            <Card>
              <CardHeader className="pb-2">
                <CardDescription>Backend Regression Suite</CardDescription>
                <CardTitle className="text-2xl">
                  {data.regression_summary.total_backend_tests} tests
                </CardTitle>
              </CardHeader>
              <CardContent className="text-xs text-muted-foreground">
                {data.regression_summary.backend_offline_tests} offline +{" "}
                {data.regression_summary.backend_live_tests} live DB/Ollama/Keycloak
              </CardContent>
            </Card>
            <Card>
              <CardHeader className="pb-2">
                <CardDescription>Strict Mode Answer Leaks</CardDescription>
                <CardTitle className="flex items-center gap-2 text-2xl">
                  <ShieldCheck className="h-5 w-5 text-emerald-600" />
                  {data.regression_summary.observed_unauthorized_answer_leaks_strict}
                </CardTitle>
              </CardHeader>
              <CardContent className="text-xs text-muted-foreground">
                {data.regression_summary.observed_unauthorized_context_exposures_strict} unauthorized
                context exposures in strict modes
              </CardContent>
            </Card>
          </div>

          <Tabs defaultValue="timing">
            <TabsList className="flex-wrap">
              <TabsTrigger value="timing">Granularity & Timing</TabsTrigger>
              <TabsTrigger value="retrieval">Hybrid Retrieval</TabsTrigger>
              <TabsTrigger value="generation">Generation Quality (P7 vs P8)</TabsTrigger>
              <TabsTrigger value="chunking">Permission-Aware Chunking</TabsTrigger>
            </TabsList>

            <TabsContent value="timing" className="space-y-4">
              <Card>
                <CardHeader>
                  <CardTitle className="flex items-center gap-2">
                    <FlaskConical className="h-4 w-4 text-accent" />
                    Pre/During-Filter vs Post-Filter Unauthorized Scoring
                  </CardTitle>
                  <CardDescription>
                    Phase 1 benchmark comparing pre_filter, during_filter, and post_filter across
                    document, section, and chunk granularities
                  </CardDescription>
                </CardHeader>
                <CardContent className="space-y-4">
                  <div className="h-64">
                    <ResponsiveContainer width="100%" height="100%">
                      <BarChart
                        data={data.phase1_granularity_and_timing.configurations.map((c) => ({
                          label: `${String(c.granularity)} · ${String(c.timing)}`,
                          unauthorized_scored: Number(c.unauthorized_scored ?? 0),
                          p50_ms: Number(c.p50_query_latency_ms ?? 0),
                        }))}
                      >
                        <CartesianGrid strokeDasharray="3 3" opacity={0.25} />
                        <XAxis dataKey="label" tick={{ fontSize: 10 }} />
                        <YAxis tick={{ fontSize: 11 }} />
                        <Tooltip />
                        <Bar
                          dataKey="unauthorized_scored"
                          name="Unauthorized Chunks Scored"
                          fill="#dc2626"
                          isAnimationActive={false}
                        />
                      </BarChart>
                    </ResponsiveContainer>
                  </div>

                  <div className="overflow-x-auto rounded-md border">
                    <table className="w-full text-left text-xs">
                      <thead className="bg-muted">
                        <tr>
                          <th className="px-3 py-2">Granularity</th>
                          <th className="px-3 py-2">Timing</th>
                          <th className="px-3 py-2">Unauthorized Scored</th>
                          <th className="px-3 py-2">Target Hit Rate</th>
                          <th className="px-3 py-2">p50 Latency</th>
                        </tr>
                      </thead>
                      <tbody>
                        {data.phase1_granularity_and_timing.configurations.map((row, idx) => (
                          <tr key={idx} className="border-t">
                            <td className="px-3 py-2">{String(row.granularity)}</td>
                            <td className="px-3 py-2 font-mono">{String(row.timing)}</td>
                            <td className="px-3 py-2">
                              {Number(row.unauthorized_scored ?? 0) > 0 ? (
                                <Badge variant="destructive">
                                  {String(row.unauthorized_scored)}
                                </Badge>
                              ) : (
                                <Badge variant="success">0</Badge>
                              )}
                            </td>
                            <td className="px-3 py-2">
                              {((Number(row.authorized_target_hit_rate ?? 0)) * 100).toFixed(1)}%
                            </td>
                            <td className="px-3 py-2">
                              {Number(row.p50_query_latency_ms ?? 0).toFixed(2)} ms
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </CardContent>
              </Card>
            </TabsContent>

            <TabsContent value="retrieval">
              <Card>
                <CardHeader>
                  <CardTitle>Dense vs Lexical vs Hybrid + Cross-Encoder Rerank</CardTitle>
                  <CardDescription>
                    Phase 6 offline security instrumentation and authorized retrieval quality
                  </CardDescription>
                </CardHeader>
                <CardContent className="space-y-4">
                  <div className="h-64">
                    <ResponsiveContainer width="100%" height="100%">
                      <BarChart data={data.phase6_hybrid_offline}>
                        <CartesianGrid strokeDasharray="3 3" opacity={0.25} />
                        <XAxis dataKey="mode" tick={{ fontSize: 11 }} />
                        <YAxis domain={[0, 1]} tick={{ fontSize: 11 }} />
                        <Tooltip />
                        <Legend />
                        <Bar dataKey="hit_at_1" name="Hit@1" fill="#1b365d" isAnimationActive={false} />
                        <Bar dataKey="ndcg_at_k" name="nDCG@k" fill="#169487" isAnimationActive={false} />
                      </BarChart>
                    </ResponsiveContainer>
                  </div>

                  <div className="overflow-x-auto rounded-md border">
                    <table className="w-full text-left text-xs">
                      <thead className="bg-muted">
                        <tr>
                          <th className="px-3 py-2">Mode</th>
                          <th className="px-3 py-2">Hit@1</th>
                          <th className="px-3 py-2">nDCG@k</th>
                          <th className="px-3 py-2">Unauth Dense/Lex Scoring</th>
                          <th className="px-3 py-2">Crowd-Out</th>
                          <th className="px-3 py-2">p50 Latency</th>
                        </tr>
                      </thead>
                      <tbody>
                        {data.phase6_hybrid_offline.map((row) => (
                          <tr key={String(row.mode)} className="border-t">
                            <td className="px-3 py-2 font-mono">
                              {String(row.mode)}
                              {Boolean(row.is_insecure_research_baseline) && (
                                <Badge variant="destructive" className="ml-2 text-[10px]">
                                  Research-Only Post-Filter
                                </Badge>
                              )}
                            </td>
                            <td className="px-3 py-2">
                              {((Number(row.hit_at_1 ?? 0)) * 100).toFixed(1)}%
                            </td>
                            <td className="px-3 py-2">
                              {((Number(row.ndcg_at_k ?? 0)) * 100).toFixed(1)}%
                            </td>
                            <td className="px-3 py-2">
                              {String(row.unauthorized_dense_scoring ?? 0)} /{" "}
                              {String(row.unauthorized_lexical_scoring ?? 0)}
                            </td>
                            <td className="px-3 py-2">{String(row.candidate_crowd_out_events ?? 0)}</td>
                            <td className="px-3 py-2">{String(row.p50_ms ?? "—")} ms</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </CardContent>
              </Card>
            </TabsContent>

            <TabsContent value="generation" className="space-y-4">
              <Card>
                <CardHeader>
                  <CardTitle>Phase 8 Grounded Prompt v1.1 vs Phase 7 Prompt v1.0</CardTitle>
                  <CardDescription>
                    Comparing strict local Ollama qwen2.5:3b generation faithfulness, correctness,
                    hallucinations, and unauthorized leaks
                  </CardDescription>
                </CardHeader>
                <CardContent className="overflow-x-auto">
                  <table className="w-full text-left text-xs">
                    <thead className="bg-muted">
                      <tr>
                        <th className="px-3 py-2">Configuration</th>
                        <th className="px-3 py-2">Correctness</th>
                        <th className="px-3 py-2">Faithfulness</th>
                        <th className="px-3 py-2">Citation Prec.</th>
                        <th className="px-3 py-2">Hallucinations</th>
                        <th className="px-3 py-2">Unauth Leaks</th>
                      </tr>
                    </thead>
                    <tbody>
                      {data.phase8_generation_comparison.map((row) => (
                        <tr key={String(row.configuration)} className="border-t">
                          <td className="px-3 py-2 font-mono">{String(row.configuration)}</td>
                          <td className="px-3 py-2">
                            {((Number(row.answer_correctness ?? 0)) * 100).toFixed(1)}%
                          </td>
                          <td className="px-3 py-2">
                            {((Number(row.evidence_faithfulness ?? 0)) * 100).toFixed(1)}%
                          </td>
                          <td className="px-3 py-2">
                            {((Number(row.citation_precision ?? 0)) * 100).toFixed(1)}%
                          </td>
                          <td className="px-3 py-2">
                            {((Number(row.hallucination_rate ?? 0)) * 100).toFixed(1)}%
                          </td>
                          <td className="px-3 py-2">
                            <Badge variant="success">
                              {String(row.unauthorized_answer_leakage ?? 0)}
                            </Badge>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </CardContent>
              </Card>

              <Alert variant="default" className="flex items-center gap-2 text-xs">
                <ShieldAlert className="h-4 w-4 shrink-0 text-accent" />
                <span>
                  Phase 7 baseline (`hybrid_rerank_rag` v1.0) had 57.14% answer correctness &
                  faithfulness due to strict abstention wording on conflicting/paraphrased context;
                  Phase 8 `prompt_v1_1_top3` raised evidence faithfulness to 75.0% and reduced
                  p50 latency from 8.15 s to 5.51 s with 0 hallucinations and 0 answer leaks.
                </span>
              </Alert>
            </TabsContent>

            <TabsContent value="chunking">
              <Card>
                <CardHeader>
                  <CardTitle>Chunking Boundary Isolation (Phase 4 & Phase 5)</CardTitle>
                  <CardDescription>
                    Comparing fixed_size and structure_aware baselines against permission_aware
                  </CardDescription>
                </CardHeader>
                <CardContent className="overflow-x-auto">
                  <table className="w-full text-left text-xs">
                    <thead className="bg-muted">
                      <tr>
                        <th className="px-3 py-2">Strategy</th>
                        <th className="px-3 py-2">Chunks</th>
                        <th className="px-3 py-2">Boundary Violations</th>
                        <th className="px-3 py-2">Unauth Overlap</th>
                        <th className="px-3 py-2">Provenance Rate</th>
                      </tr>
                    </thead>
                    <tbody>
                      {data.phase4_chunking.map((row) => (
                        <tr key={String(row.strategy)} className="border-t">
                          <td className="px-3 py-2 font-mono">{String(row.strategy)}</td>
                          <td className="px-3 py-2">{String(row.chunk_count)}</td>
                          <td className="px-3 py-2">
                            {Number(row.security_boundary_violations ?? 0) > 0 ? (
                              <Badge variant="destructive">
                                {String(row.security_boundary_violations)}
                              </Badge>
                            ) : (
                              <Badge variant="success">0</Badge>
                            )}
                          </td>
                          <td className="px-3 py-2">
                            {String(row.unauthorized_overlap_events ?? 0)}
                          </td>
                          <td className="px-3 py-2">
                            {((Number(row.provenance_correctness_rate ?? 0)) * 100).toFixed(1)}%
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </CardContent>
              </Card>
            </TabsContent>
          </Tabs>
        </>
      )}
    </div>
  );
}
