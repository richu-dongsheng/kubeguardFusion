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
  image_digests?: string[];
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
  containers: ContainerInstance[];
  created_at?: string;
}

export interface ImageDigestSet {
  digests: string[];
  unresolved_count: number;
}

export interface WorkloadContext {
  ref: WorkloadRef;
  generation?: number;
  resource_version?: string;
  service_account_name?: string;
  pods: PodInstance[];
  resolved_digests: ImageDigestSet;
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
  findings: Q2FindingProfile[];
  skipped_resources: Q2SkippedResource[];
  diagnostics: Q2ProfileDiagnostic[];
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
  diagnostics: Q1Diagnostic[];
  images: Q1ImageProfile[];
  findings: Q1FindingProfile[];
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
  stage_risks: unknown[];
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
  context?: WorkloadContext;
  stage_analysis: StageAnalysis[];
  source_health?: Record<string, SourceHealthState>;
  not_analyzed_stages: string[];
  q2_scan?: Q2ScanProfile;
  q1_scan?: Q1ScanProfile;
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
  stage_statuses: StageRunStatus[];
  analysis_basis?: AnalysisBasis;
  profile?: ProfileSkeleton;
}

export interface HealthResponse {
  status: string;
  service: string;
  persistence: string;
  read_plane: string;
  analysis: string;
}
