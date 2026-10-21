/**
 * 展示层文案映射。
 *
 * 重要约束：
 *   - canonical enum 的内部英文值**不修改**，只做展示映射；
 *   - 风险字段缺失（null / undefined）必须显示“未知（尚未分析）”，
 *     绝不能显示 LOW，也不能把 null 当成“没有风险”。
 */

import type {
  AnalysisRunStatus,
  Confidence,
  FreshnessState,
  RiskLevel,
  SourceHealthState,
  StageAnalysisState,
} from './api/types'

/** 尚无风险结论时的统一文案。 */
export const NO_RISK_CONCLUSION = '未知（尚未分析）'

/** 尚无风险结论时的补充说明。 */
export const NO_RISK_CONCLUSION_NOTE = '当前尚无风险结论，这不代表安全。'

/**
 * 风险等级中文映射。
 *
 * 参数为 null / undefined 时返回“未知（尚未分析）”。
 * 绝不回退到 LOW —— 那会把“不知道”伪装成“安全”。
 */
export function riskLevelLabel(level: RiskLevel | null | undefined): string {
  switch (level) {
    case 'CRITICAL':
      return '严重（CRITICAL）'
    case 'HIGH':
      return '高风险（HIGH）'
    case 'MEDIUM':
      return '中风险（MEDIUM）'
    case 'LOW':
      return '低风险（LOW）'
    case null:
    case undefined:
      return NO_RISK_CONCLUSION
    default:
      // 理论上不可达：未知字符串同样按“没有结论”处理，不猜等级。
      return NO_RISK_CONCLUSION
  }
}

/** 是否已经存在风险结论（用于决定是否显示说明文案）。 */
export function hasRiskConclusion(level: RiskLevel | null | undefined): boolean {
  return level === 'LOW' || level === 'MEDIUM' || level === 'HIGH' || level === 'CRITICAL'
}

export function confidenceLabel(confidence: Confidence | null | undefined): string {
  switch (confidence) {
    case 'HIGH':
      return '高（HIGH）'
    case 'MEDIUM':
      return '中（MEDIUM）'
    case 'LOW':
      return '低（LOW）'
    default:
      return NO_RISK_CONCLUSION
  }
}

export function freshnessLabel(freshness: FreshnessState): string {
  switch (freshness) {
    case 'FRESH':
      return '当前（FRESH）'
    case 'STALE':
      return '已过期（STALE）'
    default:
      return '未知（UNKNOWN）'
  }
}

export function sourceHealthLabel(state: SourceHealthState): string {
  switch (state) {
    case 'HEALTHY':
      return '正常（HEALTHY）'
    case 'DEGRADED':
      return '降级（DEGRADED）'
    case 'UNAVAILABLE':
      return '不可用（UNAVAILABLE）'
    default:
      // UNKNOWN 表示“尚无足够健康信息”，不能被当成正常。
      return '未知（UNKNOWN）'
  }
}

/**
 * canonical AnalysisRunStatus 的中文映射。
 *
 * 运行状态只有这一份真相：PENDING / RUNNING / SUCCEEDED / PARTIAL /
 * FAILED / INVALIDATED。
 */
export function runStatusLabel(status: AnalysisRunStatus): string {
  switch (status) {
    case 'PENDING':
      return '排队中（PENDING）'
    case 'RUNNING':
      return '分析中（RUNNING）'
    case 'SUCCEEDED':
      return '成功（SUCCEEDED）'
    case 'PARTIAL':
      return '部分完成（PARTIAL）'
    case 'FAILED':
      return '失败（FAILED）'
    case 'INVALIDATED':
      return '已失效（INVALIDATED）'
    default:
      return '未知'
  }
}

/** 阶段状态中文映射。 */
export function stageStateLabel(state: StageAnalysisState | 'UNKNOWN'): string {
  switch (state) {
    case 'NOT_ANALYZED':
      return '未分析（NOT_ANALYZED）'
    case 'PENDING':
      return '排队中'
    case 'RUNNING':
      return '分析中'
    case 'SUCCEEDED':
      return '已完成'
    case 'FAILED':
      return '失败'
    case 'STALE':
      return '已过期'
    case 'SKIPPED':
      return '已跳过'
    case 'UNKNOWN':
      return '未知（UNKNOWN）'
    default:
      return '未知'
  }
}

/** 阶段状态对应的 CSS 修饰符。 */
export function stageStateClass(state: StageAnalysisState | 'UNKNOWN'): string {
  switch (state) {
    case 'SUCCEEDED':
      return 'state-ok'
    case 'FAILED':
      return 'state-bad'
    case 'STALE':
      return 'state-warn'
    case 'RUNNING':
    case 'PENDING':
      return 'state-busy'
    default:
      // NOT_ANALYZED / SKIPPED：中性，不暗示安全。
      return 'state-neutral'
  }
}

/** Map an API stage status without converting an unrecognized value to success or NOT_ANALYZED. */
export function stageStateFromRunStatus(status: string | null | undefined): StageAnalysisState | 'UNKNOWN' {
  switch (status) {
    case 'NOT_ANALYZED':
    case 'PENDING':
    case 'RUNNING':
    case 'SUCCEEDED':
    case 'FAILED':
    case 'STALE':
    case 'SKIPPED':
      return status
    default:
      return 'UNKNOWN'
  }
}

/** 镜像引用展示：优先 digest，其次 tag。 */
export function imageLabel(ref: {
  registry: string
  repository: string
  tag?: string
  digest?: string
}): string {
  const base = ref.registry ? `${ref.registry}/${ref.repository}` : ref.repository
  if (ref.digest) {
    return `${base}@${ref.digest}`
  }
  if (ref.tag) {
    return `${base}:${ref.tag}`
  }
  return base || '未知镜像'
}

/** 缩短 digest 以便表格展示。 */
export function shortDigest(digest: string): string {
  const match = digest.match(/sha256:([0-9a-f]+)/i)
  if (!match) {
    return digest
  }
  return `sha256:${match[1].slice(0, 12)}…`
}

/** 简化 imageID：去掉 runtime scheme 前缀。 */
export function stripRuntimeScheme(imageId: string): string {
  const index = imageId.indexOf('://')
  return index >= 0 ? imageId.slice(index + 3) : imageId
}

/** 格式化时间戳为本地可读文本。 */
export function formatTime(value?: string): string {
  if (!value) {
    return '—'
  }
  const date = new Date(value)
  if (Number.isNaN(date.getTime())) {
    return value
  }
  return date.toLocaleString()
}
