import { useEffect, useState } from 'react'
import type { ListWorkloadsResponse, WorkloadRef, WorkloadSummary } from '../api/types'
import { ApiError, fetchWorkloads } from '../api/client'
import { filterWorkloads, isWorkloadSelected, WORKLOAD_PAGE_SIZE } from '../workloadListState'

interface Props {
  /** 当前选中的 Workload。 */
  selected?: WorkloadRef
  /** 点击某个 Workload 时回调。 */
  onSelect: (workload: WorkloadSummary) => void
  /** 触发重新加载（例如分析完成后）。 */
  refreshToken: number
  replay?: boolean
  archive?: boolean
  unconfigured?: boolean
  onOpenSettings?: () => void
}
/**
 * WorkloadList 展示从真实集群发现的 Deployment。
 *
 * 只展示本阶段支持的 kind，并显式说明“当前仅支持 Deployment”，
 * 避免用户以为其他 kind 被静默忽略了。
 *
 * 注意：列表只负责发现与选择，不改变 WorkloadRef 的任何字段；
 * 传给后端的 cluster/namespace/kind/name 始终来自 API 原始响应。
 */
export function WorkloadList({ selected, onSelect, refreshToken, replay = false, archive = false, unconfigured = false, onOpenSettings }: Props) {
  const [data, setData] = useState<ListWorkloadsResponse | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [search, setSearch] = useState('')
  const [page, setPage] = useState(1)
  const [retry, setRetry] = useState(0)
  // Associate loading with the current refresh or local retry.
  const requestKey = `${refreshToken}:${retry}`
  const [loadedToken, setLoadedToken] = useState<string>()

  useEffect(() => {
    if (unconfigured) return
    let cancelled = false

    fetchWorkloads(undefined, archive)
      .then((response) => {
        if (!cancelled) {
          setData(response)
          setError(null)
          setLoadedToken(requestKey)
        }
      })
      .catch((err: unknown) => {
        if (!cancelled) {
          // 读不到集群时必须报错，不能显示空列表让人误以为“没有 Workload”。
          if (err instanceof ApiError && err.code === 'AUTHENTICATION_FAILED') {
            setError('AUTHENTICATION_FAILED · Kubernetes 拒绝当前凭据（HTTP 401），请在集群设置更新。')
          } else if (err instanceof ApiError && err.code === 'PERMISSION_INCOMPLETE') {
            setError('PERMISSION_INCOMPLETE · Kubernetes 拒绝读取工作负载（HTTP 403），请在集群设置查看权限覆盖。')
          } else {
            setError(err instanceof Error ? err.message : '无法获取 Workload 列表')
          }
          setData(null)
          setLoadedToken(requestKey)
        }
      })

    return () => {
      cancelled = true
    }
  }, [requestKey, unconfigured, archive])

  const loading = loadedToken !== requestKey

  return (
    <section className="panel workload-panel">
      <div className="row row-between row-wrap workload-panel-heading">
        <h2>工作负载 Workload</h2>
      </div>

      {unconfigured && <div>
        <p className="muted">尚未连接 Kubernetes 集群。</p>
        {onOpenSettings && <button type="button" className="secondary" onClick={onOpenSettings}>打开集群连接设置</button>}
      </div>}
      {!unconfigured && loading && !data && <p className="muted">{replay ? '正在读取历史归档…' : '正在读取集群…'}</p>}
      {!unconfigured && !loading && error && <div>
        <p className="error-text" role="alert">{error === 'kubernetes read plane is unavailable' ? 'Kubernetes 读取平面不可用，暂时无法读取工作负载。' : error}</p>
        <div className="row row-wrap">
          <button type="button" className="secondary" onClick={() => setRetry((value) => value + 1)}>重试读取</button>
          {onOpenSettings && <button type="button" className="secondary" onClick={onOpenSettings}>打开集群连接设置</button>}
        </div>
      </div>}

      <WorkloadListBody
        data={unconfigured ? null : data}
        selected={selected}
        onSelect={onSelect}
        search={search}
        page={page}
        replay={replay}
        onSearchChange={(value) => { setSearch(value); setPage(1) }}
        onPageChange={setPage}
      />
    </section>
  )
}

/**
 * 窄侧栏使用的紧凑列表主体。
 *
 * 独立导出以便在无 DOM / 无 useEffect 的 SSR 测试中直接验证：
 * 身份字段完整、长文本具备完整内容入口、选中状态可访问。
 */
export function WorkloadListBody({
  data,
  selected,
  onSelect,
  search = '',
  page = 1,
  replay = false,
  onSearchChange = () => {},
  onPageChange = () => {},
}: {
  data: ListWorkloadsResponse | null
  selected?: WorkloadRef
  onSelect: (workload: WorkloadSummary) => void
  search?: string
  page?: number
  replay?: boolean
  onSearchChange?: (value: string) => void
  onPageChange?: (page: number) => void
}) {
  const filteredItems = filterWorkloads(data?.items ?? [], search)
  const pageCount = Math.max(1, Math.ceil(filteredItems.length / WORKLOAD_PAGE_SIZE))
  const currentPage = Math.min(Math.max(page, 1), pageCount)
  const visibleItems = filteredItems.slice((currentPage - 1) * WORKLOAD_PAGE_SIZE, currentPage * WORKLOAD_PAGE_SIZE)

  const searchField = (
    <label className="workload-search">
      <span className="muted small">搜索 Namespace 或 Deployment</span>
      <input
        type="search"
        aria-label="搜索 Namespace 或 Deployment"
        value={search}
        onChange={(event) => onSearchChange(event.target.value)}
        placeholder="输入名称或 Namespace"
      />
    </label>
  )
  if (!data) return searchField
  if (data.items.length === 0) {
    return <>{searchField}<p className="muted">{replay ? '归档中没有 Deployment 记录。' : '集群中未发现 Deployment。'}</p></>
  }

  return (
    <>
      <p className="muted small workload-hint">
        当前支持的类型：
        {data.supported_kinds.map((kind) => (
          <span key={kind} className="badge badge-neutral">
            {kind}
          </span>
        ))}
      </p>
      {searchField}
      <div className="row row-between row-wrap workload-results-meta">
        <span className="muted small">{search.trim() ? `筛选结果 ${filteredItems.length} / ${data.items.length} 个` : `共 ${data.items.length} 个`}</span>
        <span className="muted small">第 {currentPage} / {pageCount} 页</span>
      </div>

      {filteredItems.length === 0 ? <p className="muted workload-empty">没有符合条件的 Workload。</p> : <>

      <ul className="workload-list">
        {visibleItems.map((item) => {
          const selectedRow = isWorkloadSelected(item, selected)
          const ref = item.workload_ref
          const label = `${ref.namespace}/${ref.name}`
          const identityKey = `${label}/${item.uid ?? ref.uid ?? 'uid-unknown'}`
          const images = item.requested_images ?? []
          const extraImages = images.length > 1 ? ` +${images.length - 1}` : ''

          return (
            <li key={identityKey}>
              <button
                type="button"
                className={selectedRow ? 'workload-item workload-item-selected' : 'workload-item'}
                // 整行可点击；选择状态由 aria-pressed 驱动（不依赖 :active）。
                aria-pressed={selectedRow}
                aria-label={selectedRow ? `已选择工作负载 ${label}` : `选择工作负载 ${label}`}
                onClick={() => onSelect(item)}
              >
                <span className="workload-item-head">
                  {/* title 提供完整名称；视觉上折行，不牺牲身份信息。 */}
                  <span className="workload-item-name" title={ref.name}>
                    {ref.name}
                  </span>
                  <span className={selectedRow ? 'badge badge-ok workload-item-action' : 'workload-item-action'}>
                    {selectedRow ? '已选择' : '选择'}
                  </span>
                </span>

                <span className="workload-item-meta">
                  <span className="mono">{ref.namespace}</span>
                  <span>{ref.kind}</span>
                  <span>
                    {item.replicas_ready ?? 0}/{item.replicas_desired ?? 0} 副本
                  </span>
                </span>

                <span className="workload-item-sub mono" title={`集群：${ref.cluster}`}>
                  集群 {ref.cluster}
                </span>

                {item.service_account_name && (
                  <span className="workload-item-sub" title={`ServiceAccount：${item.service_account_name}`}>
                    SA {item.service_account_name}
                  </span>
                )}

                {images.length > 0 && (
                  <span className="workload-item-sub mono" title={images.join('\n')}>
                    {images[0]}
                    {extraImages}
                  </span>
                )}
              </button>
            </li>
          )
        })}
      </ul>
      <div className="row row-between workload-pager" aria-label="工作负载分页">
        <button type="button" className="secondary" onClick={() => onPageChange(currentPage - 1)} disabled={currentPage <= 1} aria-label="上一页工作负载">上一页</button>
        <span className="muted small">{currentPage} / {pageCount}</span>
        <button type="button" className="secondary" onClick={() => onPageChange(currentPage + 1)} disabled={currentPage >= pageCount} aria-label="下一页工作负载">下一页</button>
      </div>
      </>}
    </>
  )
}
