import { useEffect, useState } from 'react'
import type { HealthResponse } from '../api/types'
import { fetchHealth } from '../api/client'
import { sourceHealthLabel } from '../format'
import type { SourceHealthState } from '../api/types'

/** 把后端能力状态字符串映射为展示标签。 */
function capabilityLabel(value: string): string {
  switch (value) {
    case 'AVAILABLE':
      return '可用'
    case 'UNAVAILABLE':
      return '不可用'
    default:
      return '未知'
  }
}

function capabilityClass(value: string): string {
  return value === 'AVAILABLE' ? 'badge badge-ok' : 'badge badge-bad'
}

interface Props {
  /** 数据源健康度摘要，来自 Profile（可能尚未加载）。 */
  sourceHealth?: Record<string, SourceHealthState> | null
}

/**
 * SourceHealthPanel 展示集群与数据源健康状态。
 *
 * 语义要求（03 §3）：
 *   传感器不可用 / 未知，绝不等于“运行时干净”。
 *   因此 DEGRADED / UNAVAILABLE / UNKNOWN 都必须显式标出。
 */
export function SourceHealthPanel({ sourceHealth }: Props) {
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
  }, [])

  return (
    <section className="panel">
      <h2>集群与数据源状态</h2>

      {error && <p className="error-text">{error}</p>}

      {health && (
        <div className="row">
          <span className={capabilityClass(health.persistence)}>
            元数据存储 {capabilityLabel(health.persistence)}
          </span>
          <span className={capabilityClass(health.read_plane)}>
            Kubernetes 读取平面 {capabilityLabel(health.read_plane)}
          </span>
          <span className={capabilityClass(health.analysis)}>
            分析服务 {capabilityLabel(health.analysis)}
          </span>
        </div>
      )}

      {sourceHealth && Object.keys(sourceHealth).length > 0 && (
        <div className="row row-wrap">
          {Object.entries(sourceHealth)
            .sort(([a], [b]) => a.localeCompare(b))
            .map(([source, state]) => (
              <span
                key={source}
                className={state === 'HEALTHY' ? 'badge badge-ok' : 'badge badge-warn'}
                title={
                  state === 'HEALTHY'
                    ? '数据源正常'
                    : '数据源非 HEALTHY：没有告警不等于没有风险'
                }
              >
                {source} {sourceHealthLabel(state)}
              </span>
            ))}
        </div>
      )}
    </section>
  )
}
