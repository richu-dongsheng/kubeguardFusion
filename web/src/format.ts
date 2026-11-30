/**
 * 展示层文案映射。
 *
 * 重要约束：
 *   - canonical enum 的内部英文值**不修改**，只做展示映射；
 *   - 风险字段缺失（null / undefined）绝不能显示 LOW，也不能把 null 当成“没有风险”；
 *   - “风险等级缺失”与“尚未分析”是两件事：Q5 已执行评估但 Gate 未通过时，
 *     等级同样缺失，此时必须显示“风险等级暂不可判定”，不得回落到“尚未分析”。
 *     该判断统一由 riskConclusionForProfile / riskConclusionDisplay 产出，
 *     风险概览卡与 Q5 详情页必须使用同一结果。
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

/* ------------------------------------------------------------------------- */
/* 风险结论展示状态                                                            */
/*                                                                           */
/* 统一风险等级缺失有多个完全不同的原因，UI 必须分别表述：                      */
/*   - 还没有任何 AnalysisRun            → 尚未分析                            */
/*   - AnalysisRun 正在执行              → 正在分析                            */
/*   - Q5 evaluated 但 authoritative=false → 风险等级暂不可判定（已完成评估）    */
/*   - AnalysisRun 失败且无 Q5 结果       → 分析失败，未形成风险结论              */
/*   - 其余情况（Q5 投影缺失、数据不完整） → 风险状态未知                        */
/*                                                                           */
/* 只有第一种情况允许显示“未知（尚未分析）”；否则会把“评估过但被 Gate 拦住”      */
/* 误述成“从未分析”，与后端语义不符。                                          */
/* ------------------------------------------------------------------------- */

/** 风险结论的展示状态。 */
export type RiskConclusionState =
  | 'AUTHORITATIVE'
  | 'NOT_ANALYZED'
  | 'IN_PROGRESS'
  | 'NOT_DETERMINABLE'
  | 'ANALYSIS_FAILED'
  | 'UNKNOWN'

/** 已评估但非权威时的标题与说明（Owner 指定的固定文案）。 */
export const RISK_NOT_DETERMINABLE_TITLE = '风险等级暂不可判定'
export const RISK_NOT_DETERMINABLE_NOTE =
  '已完成风险评估，但当前证据覆盖不足或存在其他 Gate 阻塞条件，尚不能生成权威 RiskDecision。'

/** 风险结论展示结果：标题、说明与是否为权威结论。 */
export interface RiskConclusionDisplay {
  state: RiskConclusionState
  title: string
  note: string
  authoritative: boolean
}

/** 推导风险结论状态所需的输入。 */
export interface RiskConclusionInput {
  /** 是否已经存在 AnalysisRun / Profile（用于区分“从未分析”）。 */
  hasAnalysisRun: boolean
  /** canonical AnalysisRunStatus 的原值。 */
  runStatus?: string | null
  /** Q5 是否已执行风险评估。 */
  evaluated?: boolean | null
  /** Q5 是否产出了权威 RiskDecision。 */
  authoritative?: boolean | null
  /** 权威统一风险等级；非 null 才代表存在风险结论。 */
  unifiedRiskLevel?: RiskLevel | null
}

/**
 * 从运行状态与 Q5 评估结果推导风险结论展示状态。
 *
 * 顺序即优先级：权威结论优先；其次区分是否已开始分析；
 * 再区分“已评估但被 Gate 阻塞”与“分析失败”；其余一律 UNKNOWN。
 */
export function deriveRiskConclusionState(input: RiskConclusionInput): RiskConclusionState {
  if (input.authoritative === true && hasRiskConclusion(input.unifiedRiskLevel)) {
    return 'AUTHORITATIVE'
  }
  if (!input.hasAnalysisRun) {
    return 'NOT_ANALYZED'
  }
  if (input.runStatus === 'PENDING' || input.runStatus === 'RUNNING') {
    return 'IN_PROGRESS'
  }
  if (input.evaluated === true) {
    return 'NOT_DETERMINABLE'
  }
  if (input.runStatus === 'FAILED') {
    return 'ANALYSIS_FAILED'
  }
  return 'UNKNOWN'
}

/** 把风险结论状态映射为标题、说明与权威标记。 */
export function riskConclusionDisplay(input: RiskConclusionInput): RiskConclusionDisplay {
  const state = deriveRiskConclusionState(input)
  switch (state) {
    case 'AUTHORITATIVE':
      return {
        state,
        title: riskLevelLabel(input.unifiedRiskLevel),
        note: '',
        authoritative: true,
      }
    case 'NOT_ANALYZED':
      return { state, title: NO_RISK_CONCLUSION, note: NO_RISK_CONCLUSION_NOTE, authoritative: false }
    case 'IN_PROGRESS':
      return {
        state,
        title: '分析进行中',
        note: 'Q1–Q5 安全分析尚未完成；完成前不会产生风险结论。',
        authoritative: false,
      }
    case 'NOT_DETERMINABLE':
      return {
        state,
        title: RISK_NOT_DETERMINABLE_TITLE,
        note: RISK_NOT_DETERMINABLE_NOTE,
        authoritative: false,
      }
    case 'ANALYSIS_FAILED':
      return {
        state,
        title: '分析失败，未形成风险结论',
        note: '本次分析未成功完成；失败不代表没有风险。',
        authoritative: false,
      }
    default:
      return {
        state: 'UNKNOWN',
        title: '风险状态未知',
        note: '当前无法确认是否存在风险结论；未知不代表安全。',
        authoritative: false,
      }
  }
}

/**
 * Profile 层面唯一的风险结论入口。
 *
 * 风险概览卡与 Q5 详情必须都调用本函数，避免两处推导出不同语义。
 * runStatus 由调用方传入（运行中的 run 状态比 Profile 快照更新）。
 */
export function riskConclusionForProfile(
  profile:
    | {
        run_status?: string | null
        q5_risk?: { evaluated?: boolean | null; authoritative?: boolean | null } | null
        profile?: { unified_risk_level?: RiskLevel | null } | null
      }
    | undefined,
  runStatus?: string | null,
): RiskConclusionDisplay {
  const effectiveRunStatus = runStatus ?? profile?.run_status
  return riskConclusionDisplay({
    hasAnalysisRun: Boolean(profile) || Boolean(effectiveRunStatus),
    runStatus: effectiveRunStatus,
    evaluated: profile?.q5_risk?.evaluated,
    authoritative: profile?.q5_risk?.authoritative,
    unifiedRiskLevel: profile?.profile?.unified_risk_level,
  })
}
