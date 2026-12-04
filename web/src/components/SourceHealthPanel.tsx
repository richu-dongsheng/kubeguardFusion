import { useEffect, useState } from 'react'
import type { HealthResponse, SourceHealthState } from '../api/types'
import { fetchHealth } from '../api/client'
import { sourceHealthLabel } from '../format'

/** 把后端能力状态字符串映射为展示标签。 */
function capabilityLabel(value: string): string {
  switch (value) {
    case 'AVAILABLE':
    case 'HEALTHY':
      return '可用'
    case 'DEGRADED':
      return '降级'
    case 'UNAVAILABLE':
      return '不可用'
    default:
      return '未知'
  }
}

/**
 * 能力状态 → 徽标样式。
 *
 * UNKNOWN / DEGRADED 必须是“告警”，不能显示成正常；
 * 但也不能把 UNKNOWN 说成“不可用”——它只是未确认。
 */
function capabilityClass(value: string): string {
  if (value === 'AVAILABLE' || value === 'HEALTHY') return 'badge badge-ok'
  if (value === 'UNAVAILABLE') return 'badge badge-bad'
  return 'badge badge-warn'
}

function sourceHealthClass(state: SourceHealthState): string {
  if (state === 'HEALTHY') return 'badge badge-ok'
  if (state === 'UNAVAILABLE') return 'badge badge-bad'
  return 'badge badge-warn'
}

function agentState(health: HealthResponse): { label: string; className: string } | null {
  switch (health.agent) {
    case 'AVAILABLE':
      return { label: 'AI Agent 可用', className: 'badge badge-ok' }
    case 'UNAVAILABLE':
      return { label: 'AI Agent 不可用', className: 'badge badge-warn' }
    case 'DISABLED':
      return { label: 'AI Agent 未启用', className: 'badge badge-neutral' }
    default:
      return null
  }
}

interface Props {
  /** 数据源健康度摘要，来自当前 Profile（分析时的快照）。 */
  sourceHealth?: Record<string, SourceHealthState> | null
  /** 与「刷新快照」共用：变化时重新读取 /health。 */
  refreshToken?: number
  archive?: boolean
}

/**
 * SourceHealthPanel 同时呈现两种不同层次的状态，且不得混淆：
 *
 *   1. 当前服务状态：来自 GET /health 的后台探测缓存，描述“现在”；
 *   2. 分析时来源快照：来自当前 Profile.source_health，属于某次 AnalysisRun，
 *      描述“那次分析当时”的来源可用性，不会因为 /health 现在可用而变好。
 *
 * 语义要求（03 §3）：传感器不可用 / 未知，绝不等于“运行时干净”。
 */
export function SourceHealthPanel({ sourceHealth, refreshToken = 0, archive = false }: Props) {
  const [health, setHealth] = useState<HealthResponse | null>(null)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    let cancelled = false

    fetchHealth()
      .then((response) => {
        if (!cancelled) {
          setHealth(response)
          setError(null)
        }
      })
      .catch((err: unknown) => {
        if (!cancelled) {
          setError(err instanceof Error ? err.message : '无法获取后端状态')
        }
      })

    return () => {
      cancelled = true
    }
  }, [refreshToken])

  const agent = health ? agentState(health) : null
  const sources = sourceHealth ? Object.entries(sourceHealth).sort(([a], [b]) => a.localeCompare(b)) : []

  return (
    <section className="panel health-panel">
      <h2>集群与数据源状态</h2>

      {error && <p className="error-text">{error}</p>}

      <div className="health-section">
        <h3>{archive ? '归档服务状态' : '当前服务状态'}</h3>
        {archive ? <p className="muted small">当前工作台读取本地历史快照。切换到「实时集群」可查看当前集群健康。</p> : <>
        <p className="muted small">{health?.mode === 'REPLAY' ? '历史回放仅使用本地存档。实时集群读取、扫描、AI 调用和响应写操作均已停用。' : '来自 /health 的后台探测缓存，表示“现在能否读取集群”。'}</p>
        {health ? (
          <div className="row row-wrap">
            <span className={capabilityClass(health.persistence)}>元数据存储 {capabilityLabel(health.persistence)}</span>
            <span className={capabilityClass(health.read_plane)}>
              Kubernetes 读取平面 {capabilityLabel(health.read_plane)}
            </span>
            <span className={capabilityClass(health.analysis)}>分析服务 {capabilityLabel(health.analysis)}</span>
            {agent && (
              <span className={agent.className} title={health.agent_diagnostic ?? undefined}>
                {agent.label}
              </span>
            )}
          </div>
        ) : (
          !error && <p className="muted small">正在读取后端状态…</p>
        )}
        </>}
      </div>

      <div className="health-section">
        <h3>分析时数据来源快照</h3>
        <p className="muted small">
          属于当前 AnalysisRun 的 Profile 快照，不会随 /health 更新。UNKNOWN 表示本次没有记录到健康探测结论；扫描执行状态在各阶段单独展示。
        </p>
        {sources.length > 0 ? (
          <div className="row row-wrap">
            {sources.map(([source, state]) => (
              <span
                key={source}
                className={sourceHealthClass(state)}
                title={
                  state === 'HEALTHY'
                    ? '该来源在本次分析时可用'
                    : state === 'UNKNOWN'
                      ? '本次分析没有记录该来源的健康探测结果；UNKNOWN 不代表没有风险'
                    : '该来源在本次分析时非 HEALTHY：没有告警不等于没有风险'
                }
              >
                {source} {state === 'UNKNOWN' ? '未探测（UNKNOWN）' : sourceHealthLabel(state)}
              </span>
            ))}
          </div>
        ) : (
          <p className="muted small">当前没有 Profile 快照或未返回来源状态；来源状态未知。</p>
        )}
      </div>
    </section>
  )
}
