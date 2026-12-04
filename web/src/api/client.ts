/**
 * KubeGuard Fusion 前端 HTTP 客户端。
 *
 * 约定：
 *   - 前端只调用后端 HTTP API，不直接接触 Kubernetes；
 *   - 所有请求走 /api/v1（开发期由 Vite proxy 转发到 Go 服务）；
 *   - 错误消息只使用后端返回的安全文案，不回显原始响应体。
 */

import type {
  AnalysisRunResponse,
  AnalysisRunHistoryResponse,
  AnalysisRunStatus,
  AgentChatMessage,
  AgentChatResponse,
  AgentRunResponse,
  CreateAnalysisResponse,
  HealthResponse,
  ProfileSkeleton,
  ListWorkloadsResponse,
  ReplayAgentRecord,
  ReplayCase,
  ReplayResponseRecord,
  WorkloadRef,
} from './types'

const API_BASE = '/api/v1'
let connectionVersion: string | undefined

export const fetchReplayCatalog = (archive = false) => request<{ cases: ReplayCase[] }>('/replay/catalog', undefined, archive)
export const fetchReplayAgent = (requestId: string, runId: string, archive = false) =>
  request<ReplayAgentRecord>(`/replay/agent/${encodeURIComponent(requestId)}?analysis_run_id=${encodeURIComponent(runId)}`, undefined, archive)
export const fetchReplayResponse = (actionId: string, archive = false) =>
  request<ReplayResponseRecord>(`/replay/response/${encodeURIComponent(actionId)}`, undefined, archive)

/** ApiError 携带 HTTP 状态码与安全错误消息。 */
export class ApiError extends Error {
  readonly status: number
  readonly code?: string

  constructor(status: number, message: string, code?: string) {
    super(message)
    this.name = 'ApiError'
    this.status = status
    this.code = code
  }
}

/** 统一请求封装。 */
async function request<T>(path: string, init?: RequestInit, archive = false): Promise<T> {
  let response: Response
  try {
    const headers = new Headers(init?.headers)
    if (!archive && connectionVersion) headers.set('X-KGF-Connection-Version', connectionVersion)
    if (!headers.has('Content-Type')) {
      headers.set('Content-Type', 'application/json')
    }
    response = await fetch(`${archive ? '/archive' : ''}${API_BASE}${path}`, { ...init, headers })
  } catch {
    // 网络层失败：不暴露底层细节。
    throw new ApiError(0, '无法连接到后端服务')
  }

  if (!response.ok) {
    // 后端已经保证错误文案是安全的；解析失败时回退到通用文案。
    let message = `请求失败（HTTP ${response.status}）`
    let code: string | undefined
    try {
      const body = (await response.json()) as { error?: string; code?: string }
      code = body?.code
      if (body?.error) {
        message = body.error
      }
    } catch {
      // 保持通用文案
    }
    throw new ApiError(response.status, message, code)
  }

  return (await response.json()) as T
}

/** Run EXPLAIN_POSTURE with a request-scoped Provider key held in app memory. */
export async function analyzePostureWithAgent(runId: string, providerAPIKey: string): Promise<AgentRunResponse> {
  let response: Response
  try {
    response = await fetch(`${API_BASE}/analyses/${encodeURIComponent(runId)}/agent`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-KGF-Agent-Request': 'browser',
        ...(connectionVersion ? { 'X-KGF-Connection-Version': connectionVersion } : {}),
      },
      body: JSON.stringify({ task: 'EXPLAIN_POSTURE', provider_api_key: providerAPIKey }),
    })
  } catch {
    throw new ApiError(0, '无法连接到后端服务')
  }

  let body: unknown
  try {
    body = await response.json()
  } catch {
    throw new ApiError(response.status, `请求失败（HTTP ${response.status}）`)
  }
  if (isAgentRunResponse(body) && (response.ok || response.status === 422)) {
    return body
  }
  const message =
    typeof body === 'object' && body !== null && 'error' in body && typeof body.error === 'string'
      ? body.error
      : `请求失败（HTTP ${response.status}）`
  throw new ApiError(response.status, message)
}

/** Send one safe chat turn; history exists only in component memory. */
export async function chatWithAgent(
  runId: string,
  message: string,
  history: AgentChatMessage[],
  providerAPIKey: string,
): Promise<AgentChatResponse> {
  let response: Response
  try {
    response = await fetch(`${API_BASE}/analyses/${encodeURIComponent(runId)}/agent/chat`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-KGF-Agent-Request': 'browser',
        ...(connectionVersion ? { 'X-KGF-Connection-Version': connectionVersion } : {}),
      },
      body: JSON.stringify({ message, history, provider_api_key: providerAPIKey }),
    })
  } catch {
    throw new ApiError(0, '无法连接到后端服务')
  }

  let body: unknown
  try {
    body = await response.json()
  } catch {
    throw new ApiError(response.status, `请求失败（HTTP ${response.status}）`)
  }
  if (isAgentChatResponse(body) && (response.ok || response.status === 422)) {
    return body
  }
  const messageText =
    typeof body === 'object' && body !== null && 'error' in body && typeof body.error === 'string'
      ? body.error
      : `请求失败（HTTP ${response.status}）`
  throw new ApiError(response.status, messageText)
}

function isAgentRunResponse(value: unknown): value is AgentRunResponse {
  if (typeof value !== 'object' || value === null) return false
  const record = value as Partial<AgentRunResponse>
  return typeof record.request_id === 'string' && (record.status === 'SUCCEEDED' || record.status === 'FAILED')
}

function isAgentChatResponse(value: unknown): value is AgentChatResponse {
  if (typeof value !== 'object' || value === null) return false
  const record = value as Partial<AgentChatResponse>
  return typeof record.request_id === 'string' && (record.status === 'SUCCEEDED' || record.status === 'FAILED')
}

/** 查询基础设施健康状态。 */
export async function fetchHealth(): Promise<HealthResponse> {
  // /health 不在 /api/v1 之下（M1-001 冻结的既有端点），因此直接 fetch。
  let response: Response
  try {
    response = await fetch('/health')
  } catch {
    throw new ApiError(0, '无法连接到后端服务')
  }
  if (!response.ok) {
    throw new ApiError(response.status, `请求失败（HTTP ${response.status}）`)
  }
  const health = await response.json() as HealthResponse
  if (!connectionVersion && health.connection_management) {
    connectionVersion = health.connection?.config_version || 'unconnected'
  }
  return health
}

/** 列出 Workload（仅 Deployment）。 */
export function fetchWorkloads(namespace?: string, archive = false): Promise<ListWorkloadsResponse> {
  const query = namespace ? `?namespace=${encodeURIComponent(namespace)}` : ''
  return request<ListWorkloadsResponse>(`/workloads${query}`, undefined, archive)
}

/** List persisted AnalysisRuns for one exact Kubernetes Workload UID. */
export function fetchAnalysisRunHistory(
  ref: WorkloadRef,
  query: { runIDPrefix?: string; page: number; pageSize?: number },
  archive = false,
): Promise<AnalysisRunHistoryResponse> {
  if (!ref.uid) throw new Error('workload UID is required to read AnalysisRun history')
  const params = new URLSearchParams({
    workload_uid: ref.uid,
    page: String(query.page),
    page_size: String(query.pageSize ?? 10),
  })
  if (query.runIDPrefix?.trim()) params.set('run_id_prefix', query.runIDPrefix.trim())
  const path = `/workloads/${encodeURIComponent(ref.cluster)}/${encodeURIComponent(
    ref.namespace,
  )}/${encodeURIComponent(ref.kind)}/${encodeURIComponent(ref.name)}/analysis-runs?${params.toString()}`
  return request<AnalysisRunHistoryResponse>(path, undefined, archive)
}

/** 创建一个分析运行，立即返回 analysis_run_id。 */
export function createAnalysis(ref: WorkloadRef): Promise<CreateAnalysisResponse> {
  return request<CreateAnalysisResponse>('/analyses', {
    method: 'POST',
    body: JSON.stringify({
      cluster: ref.cluster,
      namespace: ref.namespace,
      kind: ref.kind,
      name: ref.name,
    }),
  })
}

/** 查询一次分析的当前状态。 */
export function fetchAnalysis(runId: string, archive = false): Promise<AnalysisRunResponse> {
  return request<AnalysisRunResponse>(`/analyses/${encodeURIComponent(runId)}`, undefined, archive)
}

/** 查询某个 Workload 最新的 Profile。 */
export function fetchProfile(ref: WorkloadRef, analysisRunID?: string, archive = false): Promise<ProfileSkeleton> {
  const path = `/workloads/${encodeURIComponent(ref.cluster)}/${encodeURIComponent(
    ref.namespace,
  )}/${encodeURIComponent(ref.kind)}/${encodeURIComponent(ref.name)}/profile`
  if (!analysisRunID) {
    if (!ref.uid) return request<ProfileSkeleton>(path, undefined, archive)
    const params = new URLSearchParams({ workload_uid: ref.uid })
    return request<ProfileSkeleton>(`${path}?${params.toString()}`, undefined, archive)
  }
  if (!ref.uid) throw new Error('workload UID is required to read a historical Profile')
  const params = new URLSearchParams({ analysis_run_id: analysisRunID, workload_uid: ref.uid })
  return request<ProfileSkeleton>(`${path}?${params.toString()}`, undefined, archive)
}

/** 轮询一次分析直到进入终态。 */
export async function pollAnalysis(
  runId: string,
  onUpdate: (response: AnalysisRunResponse) => void,
  options: { intervalMs?: number; timeoutMs?: number } = {},
): Promise<AnalysisRunResponse> {
  const intervalMs = options.intervalMs ?? 1000
  // A cold Trivy image scan alone can take up to ten minutes. The previous
  // one-minute UI deadline falsely reported a failed analysis still running
  // on the backend, encouraging duplicate submissions.
  const timeoutMs = options.timeoutMs ?? 30 * 60_000
  const deadline = Date.now() + timeoutMs

  for (;;) {
    const response = await fetchAnalysis(runId)
    onUpdate(response)

    // 终态判定直接使用 canonical AnalysisRunStatus。
    if (isTerminalRunStatus(response.status)) {
      return response
    }
    if (Date.now() > deadline) {
      throw new ApiError(0, '前端等待超时；后端分析可能仍在运行，请在分析历史查看进度，勿重复提交。')
    }
    await new Promise((resolve) => setTimeout(resolve, intervalMs))
  }
}

/**
 * 判断 canonical 运行状态是否为终态。
 *
 * 与后端 domain.AnalysisRunStatus.IsTerminal 保持一致：
 * PENDING 与 RUNNING 都不是终态。
 */
export function isTerminalRunStatus(status: AnalysisRunStatus): boolean {
  return (
    status === 'SUCCEEDED' ||
    status === 'PARTIAL' ||
    status === 'FAILED' ||
    status === 'INVALIDATED'
  )
}
