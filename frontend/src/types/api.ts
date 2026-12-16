export interface AuthConfig {
  auth_mode: string;
  oidc_issuer_url: string;
  client_id: string;
  demo_enabled: boolean;
}

export interface SessionUser {
  user_id: string;
  tenant_id: string;
  department_id: string;
  clearance: number;
  active: boolean;
  roles: string[];
  projects: string[];
  oidc_sub: string;
}

export interface AuthSessionResponse {
  authenticated: boolean;
  expires_at: number | null;
  csrf_token: string | null;
  user: SessionUser | null;
}

export interface DemoProfile {
  user_id: string;
  tenant_id: string;
  label: string;
  department_id: string;
  clearance?: number;
  roles: string[] | string;
  description: string;
}

export interface MePermissionsResponse {
  user_id: string;
  tenant_id: string;
  department_id?: string;
  clearance: number;
  roles: string[];
  projects?: string[];
  permissions?: string[];
  admin_actions?: string[];
  authorized_policies?: Array<Record<string, unknown>>;
}

export interface CitationItem {
  citation_id: string;
  document_id: string;
  document_version: number;
  section_id: string;
  page_number: number | null;
  source_offset_start: number | null;
  source_offset_end: number | null;
  supported: boolean;
  support_score: number;
}

export interface GenerationSecurityMetadata {
  actual_retrieval_mode: string;
  retrieved_authorized_candidates: number;
  context_source_count: number;
  unauthorized_context_sources: number | null;
  llm_input_tokens: number;
  llm_output_tokens: number;
  invalid_citations: number;
  unsupported_claims: number;
  final_authorization_denials: number;
  discarded_generations: number;
  regeneration_attempts: number;
  abstention_outcome: boolean;
  budget_dropped_sources: number;
  retrieval_latency_ms: number;
  context_build_latency_ms: number;
  generation_latency_ms: number;
  validation_latency_ms: number;
  total_latency_ms: number;
}

export interface AskResponse {
  request_id: string;
  status: "answered" | "insufficient_evidence" | "generation_unavailable";
  answer: string;
  evidence_sufficient: boolean;
  retrieval_mode: string;
  model_name: string;
  model_digest: string;
  citations: CitationItem[];
  security: GenerationSecurityMetadata;
}

export interface ConversationSummary {
  id: string;
  tenant_id: string;
  user_id: string;
  title: string;
  archived: boolean;
  archived_at: string | null;
  created_at: string;
  updated_at: string;
  last_message_at: string;
  message_count: number;
  invalidated_message_count: number;
}

export interface ConversationListResponse {
  items: ConversationSummary[];
  total: number;
  limit: number;
  offset: number;
}

export interface ConversationMessage {
  id: string;
  conversation_id: string;
  role: "user" | "assistant" | "system";
  content: string;
  status: "active" | "invalidated" | "abstained";
  invalidation_reason: string | null;
  invalidated_at: string | null;
  citations: CitationItem[];
  model_name: string | null;
  model_digest: string | null;
  retrieval_mode: string | null;
  security_metadata: Record<string, unknown>;
  feedback: { rating?: string; note?: string | null; updated_at?: string } | null;
  parent_message_id: string | null;
  created_at: string;
  dependency_count: number;
}

export interface ConversationMemoryStatus {
  max_history_turns: number;
  max_history_tokens: number;
  active_history_turns: number;
  excluded_invalidated_turns: number;
}

export interface ConversationDetailResponse {
  conversation: ConversationSummary;
  messages: ConversationMessage[];
  memory_status: ConversationMemoryStatus;
}

export interface ConversationAskRequest {
  query: string;
  mode: "dense" | "lexical" | "hybrid" | "hybrid_rerank";
  top_k: number;
  allow_degraded_fallback?: boolean;
  use_conversation_memory?: boolean;
  parent_message_id?: string | null;
}

export interface ConversationAskResponse {
  conversation: ConversationSummary;
  user_message: ConversationMessage;
  assistant_message: ConversationMessage;
  ask_response: AskResponse;
}

export interface CitationRevalidateResponse {
  authorized: boolean;
  citation_id: string | null;
  document_id: string | null;
  document_title: string | null;
  section_id: string | null;
  section_title: string | null;
  document_version: number | null;
  classification: string | null;
  content: string | null;
  page_number: number | null;
  source_offset_start: number | null;
  source_offset_end: number | null;
  unavailable_reason: string | null;
}

export interface DocumentSummary {
  id: string;
  tenant_id: string;
  department_id: string;
  document_type: string;
  title: string;
  source_policy_id: string;
  current_version: number;
  active: boolean;
}

export interface DocumentListResponse {
  items: DocumentSummary[];
  total: number;
  limit: number;
  offset: number;
}

export interface DocumentSection {
  id: string;
  document_id: string;
  tenant_id: string;
  title: string;
  ordinal: number;
}

export interface DocumentChunk {
  id: string;
  document_id: string;
  document_version: number;
  section_id: string;
  ordinal: number;
  policy_id: string;
  policy_version: number;
  classification: string;
  content: string;
  marker: string | null;
  page_number: number | null;
  source_offset_start: number | null;
  source_offset_end: number | null;
  source_span_ids: string[];
  effective_policy_ids: string[];
  security_region_id: string | null;
  token_count: number | null;
  strategy_version: string | null;
}

export interface IngestionJob {
  id: string;
  tenant_id: string;
  submitted_by: string;
  document_id: string;
  document_version: number | null;
  filename: string;
  content_type: string;
  file_extension: string;
  file_size_bytes: number;
  file_sha256: string;
  status: string;
  strategy: string;
  error_code: string | null;
  safe_error_message: string | null;
  quarantine_reason: string | null;
  chunk_count: number;
  security_region_count: number;
  details: Record<string, unknown>;
  created_at: string | null;
  updated_at: string | null;
}

export interface DocumentUploadResponse {
  job_id: string;
  tenant_id: string;
  document_id: string;
  document_version: number | null;
  status: string;
  duplicate_detected: boolean;
  chunk_count: number;
  security_region_count: number;
  quarantine_reason: string | null;
  error_code: string | null;
}

export interface AdminOverview {
  tenant_id: string;
  total_users: number;
  active_users: number;
  roles_count: number;
  policies_count: number;
  active_policies_count: number;
  active_documents_count: number;
  total_documents_count: number;
  ingestion_jobs_count: number;
  quarantined_jobs_count: number;
  recent_audit_events_count: number;
}

export interface AdminDepartment {
  tenant_id: string;
  id: string;
  name: string;
}

export interface AdminUser {
  id: string;
  tenant_id: string;
  department_id: string;
  clearance: number;
  active: boolean;
  roles: string[];
  attributes: Array<{ key: string; value: string }>;
}

export interface AdminRole {
  tenant_id: string;
  name: string;
  description: string;
}

export interface PolicyItem {
  id: string;
  tenant_id: string;
  description: string;
  classification: string;
  department_id: string | null;
  allowed_departments: string[] | null;
  required_project: string | null;
  min_clearance: number;
  allowed_actions: string[];
  valid_from: string | null;
  valid_until: string | null;
  active: boolean;
  version: number;
  role_allow: string[];
  role_deny: string[];
  user_allow: string[];
  user_deny: string[];
}

export interface AdminDocumentItem {
  id: string;
  tenant_id: string;
  department_id: string;
  document_type: string;
  title: string;
  source_policy_id: string;
  current_version: number;
  active: boolean;
  created_at: string | null;
  updated_at: string | null;
}

export interface AuditLogEntry {
  id: string;
  tenant_id: string;
  user_id: string;
  action: string;
  resource_type: string;
  resource_id: string;
  decision: string;
  reason_code: string;
  policy_version: number | null;
  correlation_id: string | null;
  details: Record<string, unknown>;
  created_at: string | null;
}

export interface ReadinessStatus {
  status: string;
  database_connected: boolean;
  database_name: string;
  migration_revision: string | null;
  vector_available: boolean;
  vector_status_reason: string;
  oidc_issuer_configured: boolean;
}

export interface ResearchBenchmarksResponse {
  phase1_granularity_and_timing: {
    authorization_accuracy: Record<string, number>;
    configurations: Array<Record<string, unknown>>;
  };
  phase4_chunking: Array<Record<string, unknown>>;
  phase5_semantic_chunking: Array<Record<string, unknown>>;
  phase6_hybrid_offline: Array<Record<string, unknown>>;
  phase6_hybrid_live: Array<Record<string, unknown>>;
  phase7_generation: Array<Record<string, unknown>>;
  phase8_generation_comparison: Array<Record<string, unknown>>;
  regression_summary: {
    authorization_matrix_cases: number;
    backend_offline_tests: number;
    backend_live_tests: number;
    total_backend_tests: number;
    observed_unauthorized_context_exposures_strict: number;
    observed_unauthorized_answer_leaks_strict: number;
  };
}
