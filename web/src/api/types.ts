/**
 * KubeGuard Fusion 前端 API 类型定义。
 *
 * 语言约定：
 *   - 代码标识符、JSON 字段、枚举值一律保持英文（canonical 值不得翻译）；
 *   - 中文化只发生在展示层，见 src/format.ts。
 */

/** Canonical enum 值保持英文：后端 Domain 契约不得为了界面修改。 */
export type RiskLevel = 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
export type Confidence = 'LOW' | 'MEDIUM' | 'HIGH';
export type FreshnessState = 'FRESH' | 'STALE' | 'UNKNOWN';
export type SourceHealthState = 'HEALTHY' | 'DEGRADED' | 'UNAVAILABLE' | 'UNKNOWN';

/**
 * Canonical AnalysisRunStatus（含 PENDING）。
 *
 * 生命周期：PENDING → RUNNING → SUCCEEDED / PARTIAL / FAILED（或 INVALIDATED）
 * 这是运行状态的唯一真相，前端不再有平行的 analysis_state。
 */
export type AnalysisRunStatus =
  | 'PENDING'
  | 'RUNNING'
  | 'SUCCEEDED'
  | 'PARTIAL'
  | 'FAILED'
  | 'INVALIDATED';

/** 阶段状态：M1 阶段绝大部分是 NOT_ANALYZED。 */
export type StageAnalysisState =
  | 'NOT_ANALYZED'
  | 'PENDING'
  | 'RUNNING'
  | 'SUCCEEDED'
  | 'FAILED'
  | 'STALE'
  | 'SKIPPED';

export interface WorkloadRef {
  cluster: string;
  namespace: string;
  kind: string;
  name: string;
  uid?: string;
  api_version?: string;
  labels?: Record<string, string>;
}

export interface WorkloadSummary {
  workload_ref: WorkloadRef;
  uid?: string;
  generation?: number;
  resource_version?: string;
  replicas_desired?: number;
  replicas_ready?: number;
  service_account_name?: string;
  requested_images?: string[];
  labels?: Record<string, string>;
  created_at?: string;
}

export interface ListWorkloadsResponse {
  items: WorkloadSummary[];
  supported_kinds: string[];
}

export interface AnalysisRunHistoryItem {
  analysis_run_id: string;
  run_type: string;
  workload_ref: WorkloadRef;
  started_at: string;
  completed_at?: string;
  status: AnalysisRunStatus;
  stage_statuses: StageRunStatus[] | null;
  failure_reason?: string;
  snapshot_available: boolean;
}

export interface AnalysisRunHistoryResponse {
  items: AnalysisRunHistoryItem[];
  total_count: number;
  page: number;
  page_size: number;
}

export interface CreateAnalysisResponse {
  analysis_run_id: string;
  /** 创建后为 canonical 的 PENDING。 */
  status: AnalysisRunStatus;
  workload_ref: WorkloadRef;
  started_at: string;
  poll_after_ms: number;
}

export interface StageRunStatus {
  stage: string;
  status: string;
  freshness: FreshnessState;
  error?: string;
}

export interface AnalysisBasis {
  workload_uid?: string;
  workload_generation?: number;
  workload_resource_version?: string;
  image_digests?: string[] | null;
  collected_at: string;
}

export interface ContainerInstance {
  name: string;
  requested_image_ref: ImageRef;
  resolved_image_id?: string;
  resolved_image_ref: ImageRef;
  image_identity_resolved: boolean;
  container_id?: string;
  ready: boolean;
  restart_count?: number;
}

export interface ImageRef {
  registry: string;
  repository: string;
  tag?: string;
  digest?: string;
  platform?: string;
}

export interface PodInstance {
  name: string;
  uid: string;
  node_name?: string;
  phase?: string;
  containers: ContainerInstance[] | null;
  created_at?: string;
}

export interface ImageDigestSet {
  digests: string[] | null;
  unresolved_count: number;
}

export interface WorkloadContext {
  ref: WorkloadRef;
  generation?: number;
  resource_version?: string;
  service_account_name?: string;
  pods: PodInstance[] | null;
  resolved_digests: ImageDigestSet | null;
  template_images?: ImageRef[];
  unresolved_pod_count: number;
  collected_at: string;
}

export interface StageAnalysis {
  stage: string;
  label: string;
  state: StageAnalysisState;
  /** 只有该阶段真正产出结论时才存在；缺失/null 表示尚无结论，不是 LOW。 */
  risk_level?: RiskLevel;
  note?: string;
}

export type KubeGuardStatus = 'COMPLETED' | 'PARTIAL' | 'FAILED';

export interface Q2ContainerLocation {
  type?: string;
  name?: string;
  index?: number;
}

export interface Q2FindingProfile {
  finding_id: string;
  evidence_id: string;
  rule_id: string;
  severity: RiskLevel;
  message: string;
  reason?: string;
  suggestion?: string;
  resource_kind: string;
  namespace: string;
  resource_name: string;
  path?: string;
  container?: Q2ContainerLocation;
}

export interface Q2SkippedResource {
  kind?: string;
  namespace?: string;
  name?: string;
  reason: string;
}

export interface Q2ProfileDiagnostic {
  source: 'KUBEGUARD' | 'MAPPER';
  code: string;
  count?: number;
  message: string;
}

/**
 * 已提交的 Q2 Evidence/Finding 只读投影。scanner_status 与 AnalysisRun
 * run_status 是两种独立状态；该对象不代表 RiskDecision。
 */
export interface Q2ScanProfile {
  analysis_run_id: string;
  workload_uid: string;
  workload_generation: number;
  workload_resource_version: string;
  scanner_status: KubeGuardStatus;
  scanner_version: string;
  schema_version: string;
  complete_coverage: boolean;
  total_resources: number;
  scanned_resources: number;
  skipped_resource_count: number;
  finding_count: number;
  unknown_severity_count: number;
  evidence_id: string;
  evidence_summary: string;
  findings: Q2FindingProfile[] | null;
  skipped_resources: Q2SkippedResource[] | null;
  diagnostics: Q2ProfileDiagnostic[] | null;
}

export interface Q1ScanProfile {
  analysis_run_id: string;
  workload_uid: string;
  workload_generation: number;
  workload_resource_version: string;
  scan_status: 'COMPLETED' | 'PARTIAL' | 'FAILED';
  scanner_version: string;
  database_version?: string;
  database_updated_at?: string;
  complete_coverage: boolean;
  image_count: number;
  vulnerability_count: number;
  unknown_severity_count: number;
  evidence_id: string;
  evidence_summary: string;
  diagnostics: Q1Diagnostic[] | null;
  images: Q1ImageProfile[] | null;
  findings: Q1FindingProfile[] | null;
}

export interface Q1ImageProfile {
  reference: string;
  digest: string;
  identity_source: string;
  runtime_confirmed: boolean;
  scan_status: 'COMPLETED' | 'FAILED' | 'SKIPPED';
  signature_status: 'VERIFIED' | 'VERIFY_FAILED' | 'NOT_CONFIGURED' | 'TOOL_ERROR';
  signature_reason?: string;
  signature_identity?: string;
  signature_issuer?: string;
}

export interface Q1FindingProfile {
  finding_id: string;
  evidence_id: string;
  cve: string;
  severity: RiskLevel;
  package: string;
  installed_version: string;
  fixed_version?: string;
  image_digest: string;
  title: string;
}

export interface Q1Diagnostic { code: string; count?: number; message: string }

export interface Q3Permission {
  api_groups?: string[] | null;
  resources?: string[] | null;
  verbs?: string[] | null;
  resource_names?: string[] | null;
  non_resource_urls?: string[] | null;
  binding_kind: string;
  binding: string;
  role: string;
  namespace?: string;
}

export interface Q3FindingProfile {
  finding_id: string;
  evidence_id: string;
  rule_id: string;
  severity: RiskLevel;
  title: string;
  message: string;
  assertion_level: string;
  permission?: Q3Permission;
  service_name?: string;
}

export interface Q3NetworkPortAssessment {
  service_port: number;
  service_port_name?: string;
  protocol: string;
  target_port?: number;
  endpoint_port?: number;
  endpoint_slice_count: number;
  diagnostic?: string;
}

export interface Q3NetworkService {
  service_name: string;
  namespace: string;
  type: string;
  exposure_class: string;
  external_address_set: boolean;
  selector_matches_template: boolean;
  endpoint_count: number;
  endpoint_slices: string[] | null;
  ingress_policy_state: string;
  ingress_reasons: string[] | null;
  ports: Q3NetworkPortAssessment[] | null;
}

export interface Q3PotentialPath {
  path_id: string;
  assertion_level: string;
  reachability: string;
  nodes?: Array<{ id: string; kind: string; name: string; namespace?: string; logical_key?: string }> | null;
  edges?: Array<{ from: string; to: string; relation: string; state: string; assertion: string; reason: string }> | null;
  evidence_ids?: string[] | null;
  unverified?: string[] | null;
  sensitive_rule: string;
}

export interface Q3HubbleEndpointProfile {
  ip?: string;
  namespace?: string;
  pod_name?: string;
  node_name?: string;
  port?: number | null;
  workload_uid?: string;
  assignment: 'RESOLVED' | 'UNRESOLVED' | 'OUTSIDE_ANALYSIS_SCOPE' | string;
}

export interface Q3HubbleFlowProfile {
  flow_id: string;
  uuid?: string;
  observed_at?: string;
  node_name?: string;
  source: Q3HubbleEndpointProfile;
  destination: Q3HubbleEndpointProfile;
  protocol?: string;
  verdict: 'FORWARDED' | 'DROPPED' | 'UNKNOWN' | string;
  drop_reason?: string;
  target_pod_uids?: string[] | null;
}

export interface Q3HubbleCaptureProfile {
  status: 'DISABLED' | 'NOT_REQUESTED' | 'OBSERVED' | 'EMPTY' | 'UNAVAILABLE' | 'TIMEOUT' | 'PARTIAL' | string;
  window_start?: string;
  window_end?: string;
  collected_at?: string;
  requested_limit?: number;
  received_count: number;
  flow_count: number;
  deduplicated_count: number;
  out_of_scope_count: number;
  lost_events: number;
  truncated: boolean;
  nodes: Array<{ node_name: string; status: string; code?: string }> | null;
  target_pods: Array<{ namespace: string; pod_name: string; pod_uid: string; pod_ip: string; created_at: string }> | null;
  flows: Q3HubbleFlowProfile[] | null;
  diagnostic_codes: string[] | null;
  evidence_id?: string;
}

export interface Q3NetworkProfile {
  complete_coverage: boolean;
  evidence_id: string;
  evidence_summary: string;
  artifact_schema_version: string;
  hubble_observed: boolean;
  hubble?: Q3HubbleCaptureProfile | null;
  cilium_policy_count: number;
  diagnostics: string[] | null;
  read_status: Array<{ resource: string; complete: boolean; code?: string }> | null;
  services: Q3NetworkService[] | null;
  policies: Array<{ name: string; namespace: string; uid?: string; resource_version?: string; selected_pod_count: number; policy_types: string[] | null }> | null;
  potential_paths: Q3PotentialPath[] | null;
}

export interface Q3ScanProfile {
  analysis_run_id: string;
  analyzer_version: string;
  artifact_schema_version: string;
  workload_uid: string;
  workload_generation: number;
  workload_resource_version: string;
  service_account_name: string;
  service_account_namespace: string;
  service_account_uid: string;
  service_account_resource_version: string;
  complete_coverage: boolean;
  rbac_complete_coverage: boolean;
  effective_permission_count: number;
  evidence_id: string;
  evidence_summary: string;
  diagnostics: string[] | null;
  effective_permissions: Q3Permission[] | null;
  findings: Q3FindingProfile[] | null;
  network?: Q3NetworkProfile | null;
  network_findings: Q3FindingProfile[] | null;
}

export interface Q4SourceCoverage {
  source: string;
  import_count: number;
  event_count: number;
  unresolved_event_count: number;
  window_covered: boolean;
  authenticity_verified: boolean;
  complete: boolean;
  provenance_kinds: string[] | null;
  diagnostics: string[] | null;
}

export interface Q4Incident {
  incident_key: string;
  incident: {
    incident_id: string;
    incident_type: string;
    title: string;
    runtime_threat_severity: RiskLevel;
    incident_state: string;
    confidence: Confidence;
    start_at: string;
    end_at?: string;
    behavior_categories: string[] | null;
    evidence_refs: Array<{ evidence_id: string; relation?: string }> | null;
    correlation_reasons: Array<{ type: string; detail?: string }> | null;
    analysis_run_id?: string;
  };
  pod_uid: string;
  assertion_level: string;
  source_coverage?: Q4SourceCoverage[] | null;
  timeline: Array<{
    source: string;
    event_key: string;
    event_type: string;
    observed_at: string;
    attribution_resolution?: string;
    attribution_diagnostics?: string[] | null;
    rule_name?: string;
    priority?: string;
    process?: { binary?: string };
    evidence_id: string;
  }> | null;
  provenance: Array<{ source: string; kind: string; authenticity_verified: boolean }> | null;
  workload_version_relation: string;
  diagnostics: string[] | null;
}

export interface Q4ScanProfile {
  schema_version: string;
  analysis_run_id: string;
  workload_ref: WorkloadRef;
  analysis_at: string;
  analysis_window: { start: string; end: string };
  complete_coverage: boolean;
  source_coverage: Q4SourceCoverage[] | null;
  diagnostics: string[] | null;
  incidents: Q4Incident[] | null;
}

export interface Q5RiskProfile {
  evaluated: boolean;
  authoritative: boolean;
  risk_decision_id?: string;
  reference_score?: {
    algorithm_version: string;
    score: number;
    risk_level: RiskLevel;
    confidence: Confidence;
    qualifying_driver_count: number;
    driver_refs: Array<{ type: string; id: string }>;
    stages: string[];
  } | null;
  decision?: {
    unified_risk_level: RiskLevel;
    posture_risk: RiskLevel;
    runtime_threat: RiskLevel;
    priority_score: number;
    confidence: Confidence;
    decision_state: string;
  } | null;
  blockers: Array<{ code: string; stage?: string; detail: string }> | null;
  stage_summaries: Array<{
    stage: string;
    status: string;
    freshness: FreshnessState;
    complete_coverage: boolean;
    evidence_count: number;
    finding_count: number;
    incident_count?: number;
  }> | null;
  refresh_recommendations: string[] | null;
}

/**
 * 冻结的 WorkloadSecurityProfile 读模型。
 *
 * 可空风险字段语义：
 *   缺失 / null = 尚无风险结论（不是 LOW，也不是 NORMAL）
 *   存在        = 该字段已由权威 RiskDecision 产出
 */
export interface WorkloadSecurityProfile {
  schema_version: string;
  workload_ref: WorkloadRef;
  unified_risk_level?: RiskLevel | null;
  priority_score?: number | null;
  confidence?: Confidence | null;
  decision_state?: string | null;
  stage_risks: unknown[] | null;
  freshness: FreshnessState;
  last_updated_at: string;
}

export interface ProfileSkeleton {
  schema_version: string;
  profile: WorkloadSecurityProfile;
  /** canonical 运行状态，唯一真相。 */
  run_status: AnalysisRunStatus;
  analysis_run_id: string;
  started_at: string;
  completed_at?: string;
  failure_reason?: string;
  analysis_basis?: AnalysisBasis;
  context?: WorkloadContext | null;
  stage_analysis: StageAnalysis[] | null;
  source_health?: Record<string, SourceHealthState> | null;
  not_analyzed_stages: string[] | null;
  q2_scan?: Q2ScanProfile;
  q1_scan?: Q1ScanProfile;
  q3_scan?: Q3ScanProfile;
  q4_scan?: Q4ScanProfile;
  q5_risk?: Q5RiskProfile;
  last_updated_at: string;
}

export interface AnalysisRunResponse {
  analysis_run_id: string;
  run_type: string;
  workload_ref: WorkloadRef;
  /** canonical 运行状态，唯一真相。 */
  status: AnalysisRunStatus;
  started_at: string;
  completed_at?: string;
  failure_reason?: string;
  stage_statuses: StageRunStatus[] | null;
  analysis_basis?: AnalysisBasis;
  profile?: ProfileSkeleton | null;
}

export interface AgentCitation {
  kind: string;
  id: string;
}

export interface AgentClaim {
  text: string;
  assertion_level: string;
  citations: AgentCitation[];
}

export interface AgentRecommendation {
  title: string;
  rationale: string;
  priority: string;
  citations: AgentCitation[];
  human_confirmation_required: boolean;
}

export interface AgentCaveat {
  text: string;
  citations: AgentCitation[];
}

export interface AIAdvisory {
  status: 'UNVERIFIED' | 'INCOMPLETE';
  language: 'zh-CN';
  text: string;
}

export interface AgentResult {
  schema_version: string;
  summary: string;
  summary_citations: AgentCitation[];
  claims: AgentClaim[];
  recommendations: AgentRecommendation[];
  caveats: AgentCaveat[];
  ai_advisory?: AIAdvisory;
}

export interface AgentRunResponse {
  request_id: string;
  analysis_run_id: string;
  workload_uid: string;
  task: string;
  provider: string;
  model: string;
  policy_version: string;
  status: 'SUCCEEDED' | 'FAILED';
  usage: {
    input_tokens: number;
    output_tokens: number;
    cost_micros: number;
    token_source: string;
    cost_status: string;
  };
  result?: AgentResult;
  error_code?: string;
  ai_generated: boolean;
  non_authoritative: boolean;
}

export interface AgentChatMessage {
  role: 'user' | 'assistant';
  content: string;
}

export interface AgentChatResponse {
  request_id: string;
  analysis_run_id: string;
  workload_uid: string;
  status: 'SUCCEEDED' | 'FAILED';
  answer?: string;
  citations: AgentCitation[];
  scope_notice?: string;
  advisory_status: 'UNVERIFIED' | 'INCOMPLETE';
  usage: AgentRunResponse['usage'];
  error_code?: string;
  ai_generated: boolean;
  non_authoritative: boolean;
}

export interface HealthResponse {
  archive_available?: boolean;
  connection_management?: boolean;
  live_address?: string;
  connection?: { connection_id: string; config_version: string };
  mode?: 'LIVE' | 'REPLAY';
  version?: string;
  revision?: string;
  status: string;
  service: string;
  persistence: string;
  read_plane: string;
  analysis: string;
  /** 后端已返回、但旧版类型未声明的运行健康字段。 */
  read_plane_configured?: boolean;
  /** DISABLED | AVAILABLE | UNAVAILABLE（只读 Agent 的可用性）。 */
  agent?: string;
  /** 固定诊断码，例如 AGENT_DISABLED / AGENT_CREDENTIAL_MISSING。 */
  agent_diagnostic?: string;
}

export interface ReplayEntry {
  label: string;
  acquisition_at: string;
  kind: '历史回放' | '离线复现';
  result: string;
  evidence_ids: string[];
  analysis_run_id?: string;
  agent_id?: string;
  action_id?: string;
  historical_analysis_at?: string;
  reproduced_at?: string;
  first_event_at?: string;
  last_event_at?: string;
}

export interface ReplayCase {
  id: string;
  title: string;
  purpose: string;
  boundary: string;
  stage?: 'Q1' | 'Q2' | 'Q3' | 'Q4' | 'Q5';
  entries: ReplayEntry[];
}

export interface ReplayAgentRecord {
  request_id: string;
  analysis_run_id: string;
  created_at: string;
  result: AgentResult & { ai_advisory?: AIAdvisory & { citations?: AgentCitation[] } };
}

export interface ReplayResponseRecord {
  action_id: string;
  action_type: string;
  action_state: string;
  risk_class: string;
  audit: { event: string; at: string }[];
}
