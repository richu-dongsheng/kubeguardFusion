import { useEffect, useState } from 'react'
import type { ListWorkloadsResponse, WorkloadRef, WorkloadSummary } from '../api/types'
import { fetchWorkloads } from '../api/client'

interface Props {
  /** 当前选中的 Workload。 */
  selected?: WorkloadRef
  /** 点击某个 Workload 时回调。 */
  onSelect: (workload: WorkloadSummary) => void
  /** 触发重新加载（例如分析完成后）。 */
  refreshToken: number
}

/**
 * WorkloadList 展示从真实集群发现的 Deployment。
 *
 * 只展示本阶段支持的 kind，并显式说明“当前仅支持 Deployment”，
 * 避免用户以为其他 kind 被静默忽略了。
 */
export function WorkloadList({ selected, onSelect, refreshToken }: Props) {
  const [data, setData] = useState<ListWorkloadsResponse | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [loading, setLoading] = useState(true)

  useEffect(() => {
    let cancelled = false

    // 注意：setLoading 放在 promise 回调里而不是 effect 同步体里，
    // 避免在 effect 中同步 setState 造成级联渲染（react-hooks/set-state-in-effect）。
    fetchWorkloads()
      .then((response) => {
        if (!cancelled) {
          setData(response)
          setError(null)
          setLoading(false)
        }
      })
      .catch((err: unknown) => {
        if (!cancelled) {
          // 读不到集群时必须报错，不能显示空列表让人误以为“没有 Workload”。
          setError(err instanceof Error ? err.message : '无法获取 Workload 列表')
          setData(null)
          setLoading(false)
        }
      })

    return () => {
      cancelled = true
    }
  }, [refreshToken])

  const isSelected = (item: WorkloadSummary): boolean =>
    selected !== undefined &&
    selected.cluster === item.workload_ref.cluster &&
    selected.namespace === item.workload_ref.namespace &&
    selected.kind === item.workload_ref.kind &&
    selected.name === item.workload_ref.name

  return (
    <section className="panel">
      <h2>工作负载 Workload</h2>

      {loading && <p className="muted">正在读取集群…</p>}
      {error && <p className="error-text">{error}</p>}

      {data && (
        <>
          <p className="muted">
            当前支持的类型：
            {data.supported_kinds.map((kind) => (
              <span key={kind} className="badge badge-neutral">
                {kind}
              </span>
            ))}
            {data.items.length > 0 && <span>（共 {data.items.length} 个）</span>}
          </p>

          {data.items.length === 0 ? (
            <p className="muted">集群中未发现 Deployment。</p>
          ) : (
            <table className="table">
              <thead>
                <tr>
                  <th>命名空间</th>
                  <th>类型</th>
                  <th>名称</th>
                  <th>副本</th>
                  <th>声明镜像</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {data.items.map((item) => {
                  const selectedRow = isSelected(item)
                  const label = `${item.workload_ref.namespace}/${item.workload_ref.name}`

                  return (
                    <tr
                      key={label}
                      className={selectedRow ? 'row-selected' : undefined}
                      // aria-selected 让辅助技术也能知道当前选中的是哪一行。
                      aria-selected={selectedRow}
                    >
                      <td>{item.workload_ref.namespace}</td>
                      <td>{item.workload_ref.kind}</td>
                      <td>
                        <strong>{item.workload_ref.name}</strong>
                        {item.service_account_name && (
                          <div className="muted small">
                            服务账号：{item.service_account_name}
                          </div>
                        )}
                      </td>
                      <td>
                        {item.replicas_ready ?? 0}/{item.replicas_desired ?? 0}
                      </td>
                      <td className="mono small">
                        {item.requested_images && item.requested_images.length > 0
                          ? item.requested_images.join('、')
                          : '—'}
                      </td>
                      <td>
                        {/*
                          选中状态由 React selection state 通过 aria-pressed 驱动。
                          不使用 :active —— 它只代表鼠标正在按下，鼠标移开就消失。
                        */}
                        <button
                          type="button"
                          aria-pressed={selectedRow}
                          aria-label={
                            selectedRow ? `已选择工作负载 ${label}` : `选择工作负载 ${label}`
                          }
                          onClick={() => onSelect(item)}
                        >
                          {selectedRow ? '已选择' : '选择'}
                        </button>
                      </td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          )}
        </>
      )}
    </section>
  )
}
