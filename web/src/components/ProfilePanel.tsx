import type { AnalysisRunResponse, ProfileSkeleton, RiskLevel, WorkloadSummary } from '../api/types'
import {
  NO_RISK_CONCLUSION,
  NO_RISK_CONCLUSION_NOTE,
  freshnessLabel,
  hasRiskConclusion,
  imageLabel,
  riskLevelLabel,
  runStatusLabel,
  shortDigest,
  stageStateClass,
  stageStateLabel,
  formatTime,
} from '../format'
import { Q2SecurityPanel } from './Q2SecurityPanel'
import { Q1SecurityPanel } from './Q1SecurityPanel'

interface Props {
  workload: WorkloadSummary
  /** 当前分析运行（若已发起）。 */
  run?: AnalysisRunResponse
  /** 已加载的 Profile（若已产出）。 */
  profile?: ProfileSkeleton
  /** 是否正在分析。 */
  analyzing: boolean
  /** 错误消息。 */
  error?: string
  /** 点击“分析”按钮。 */
  onAnalyze: () => void
  /** 点击“刷新”按钮。 */
  onRefresh: () => void
}

/**
 * ProfilePanel 是 Workload Security Profile 的 M1 骨架视图。
 *
 * 核心语义约束（本任务第十二节）：
 *   Q1-Q5 尚未实现时，统一风险与各阶段必须显示“未分析 / 未知”；
 *   绝不能显示 LOW / SAFE。后端已经保证风险字段为空字符串，
 *   前端只负责如实呈现，不做任何默认值填充。
 */
export function ProfilePanel({
  workload,
  run,
  profile,
  analyzing,
  error,
  onAnalyze,
  onRefresh,
}: Props) {
  const context = profile?.context
  const basis = profile?.analysis_basis ?? run?.analysis_basis
  const q5StageState = profile?.stage_analysis.find((stage) => stage.stage === 'Q5')?.state
  const q5RunStatus = run?.stage_statuses.find((stage) => stage.stage === 'Q5')?.status
  const q5HasNotRun = q5StageState !== undefined
    ? q5StageState === 'NOT_ANALYZED' || q5StageState === 'SKIPPED'
    : q5RunStatus === 'NOT_ANALYZED' || q5RunStatus === 'SKIPPED'
  const executedStages = (run?.stage_statuses ?? [])
    .filter((stage) => ['Q1', 'Q2'].includes(stage.stage) && ['RUNNING', 'SUCCEEDED', 'FAILED', 'STALE'].includes(stage.status))
    .map((stage) => stage.stage)
  const q2IsStale = profile?.stage_analysis.some((stage) => stage.stage === 'Q2' && stage.state === 'STALE') ||
    run?.stage_statuses.some((stage) => stage.stage === 'Q2' && stage.freshness === 'STALE')

  return (
    <section className="panel">
      <div className="row row-between">
        <h2>工作负载安全画像 Workload Security Profile</h2>
        <div className="row">
          {/*
            分析按钮：
              - 分析进行中时为 disabled，并显示明确文案；
              - 非分析状态用 aria-busy 表达"正在忙"，不伪装成可点击。
          */}
          <button
            type="button"
            onClick={onAnalyze}
            disabled={analyzing}
            aria-busy={analyzing}
            title={analyzing ? '分析进行中，请稍候' : '对当前工作负载发起一次分析'}
          >
            {analyzing ? '分析中…' : '分析'}
          </button>
          <button
            type="button"
            className="secondary"
            onClick={onRefresh}
            disabled={analyzing}
            title={
              analyzing ? '分析进行中，刷新已暂时禁用' : '刷新工作负载列表与画像'
            }
          >
            刷新
          </button>
        </div>
      </div>

      {error && <p className="error-text">{error}</p>}

      {run && (
        <div className="row row-wrap">
          {/* 运行状态只有一份真相：canonical AnalysisRunStatus。 */}
          <span className="badge badge-neutral">
            分析状态：{runStatusLabel(run.status)}
          </span>
          <span className="badge badge-neutral mono">{run.analysis_run_id}</span>
        </div>
      )}

      {run?.failure_reason && run.status === 'FAILED' && (
        <p className="error-text">失败原因：{run.failure_reason}</p>
      )}

      {run?.status === 'PARTIAL' && (
        <p className="warn-text">
          {q2IsStale
            ? '分析依据在运行期间发生变化；已保存结果仅代表历史快照，请重新分析。'
            : `本次已执行阶段：${executedStages.join('、') || '无'}；其他未接入阶段保持未分析。整体 PARTIAL 不代表已执行阶段失败。`}
        </p>
      )}

      <Q2SecurityPanel workload={workload} run={run} profile={profile} analyzing={analyzing} />
      <Q1SecurityPanel workload={workload} run={run} profile={profile} analyzing={analyzing} />

      <h3>工作负载标识 Workload Identity</h3>
      <dl className="kv">
        <dt>集群 Cluster</dt>
        <dd>{workload.workload_ref.cluster}</dd>
        <dt>命名空间 Namespace</dt>
        <dd>{workload.workload_ref.namespace}</dd>
        <dt>类型 Kind</dt>
        <dd>{workload.workload_ref.kind}</dd>
        <dt>名称 Name</dt>
        <dd>{workload.workload_ref.name}</dd>
        <dt>UID</dt>
        <dd className="mono small">{workload.uid || workload.workload_ref.uid || '—'}</dd>
        <dt>Generation</dt>
        <dd>{workload.generation ?? '—'}</dd>
        <dt>ResourceVersion</dt>
        <dd className="mono small">{workload.resource_version || '—'}</dd>
        <dt>服务账号</dt>
        <dd>{context?.service_account_name || workload.service_account_name || '—'}</dd>
      </dl>

      <h3>Pod 与容器 Pods</h3>
      {context && context.pods.length > 0 ? (
        <div className="pod-table-scroll">
          <table className="table pod-table">
            <colgroup>
              <col className="pod-column" />
              <col className="phase-column" />
              <col className="node-column" />
              <col className="container-column" />
              <col className="image-column" />
              <col className="identity-column" />
            </colgroup>
            <thead>
              <tr>
                <th>Pod</th>
                <th>阶段</th>
                <th>节点</th>
                <th>容器</th>
                <th>声明镜像</th>
                <th>运行身份</th>
              </tr>
            </thead>
            <tbody>
              {context.pods.map((pod) => (
                <tr key={pod.uid || pod.name}>
                  <td className="mono small">{pod.name}</td>
                  <td>{pod.phase || '—'}</td>
                  <td>{pod.node_name || '—'}</td>
                  <td>
                    {pod.containers.map((container) => (
                      <div key={container.name}>
                        {container.name}
                        {container.ready ? '' : '（未就绪）'}
                      </div>
                    ))}
                  </td>
                  <td className="small pod-image-cell">
                    {pod.containers.map((container) => {
                      const requestedImage = imageLabel(container.requested_image_ref)
                      return (
                        <div key={`${container.name}-req`} className="mono pod-image-value" title={requestedImage}>
                          {requestedImage}
                        </div>
                      )
                    })}
                  </td>
                  <td className="small pod-image-cell">
                    {pod.containers.map((container) => {
                      const resolvedImage = imageLabel(container.resolved_image_ref)
                      const fullIdentity = [
                        resolvedImage,
                        container.resolved_image_id && `Image ID: ${container.resolved_image_id}`,
                      ].filter(Boolean).join('\n')
                      return (
                        <div
                          key={`${container.name}-res`}
                          className="mono pod-image-value"
                          title={fullIdentity}
                        >
                          {container.image_identity_resolved ? (
                            <>
                              {resolvedImage}
                              {container.resolved_image_ref.digest && (
                                <span className="muted">
                                  {' '}
                                  ({shortDigest(container.resolved_image_ref.digest)})
                                </span>
                              )}
                              {container.resolved_image_id && (
                                <span className="muted pod-image-id">
                                  Image ID: {container.resolved_image_id}
                                </span>
                              )}
                            </>
                          ) : (
                            <span className="warn-text">
                              未能解析 digest（身份未知
                              {container.resolved_image_id
                                ? `：${container.resolved_image_id}`
                                : ''}
                              ）
                            </span>
                          )}
                        </div>
                      )
                    })}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        <p className="muted">未发现属于该 Workload 的 Pod。</p>
      )}

      {context && (
        <div className="row row-wrap">
          <span className="badge badge-neutral">
            活动镜像 digest：{context.resolved_digests.digests.length}
          </span>
          {context.resolved_digests.unresolved_count > 0 && (
            <span className="badge badge-warn">
              未能确认身份的容器：{context.resolved_digests.unresolved_count}
            </span>
          )}
          {context.unresolved_pod_count > 0 && (
            <span className="badge badge-warn">
              无法归属的 Pod：{context.unresolved_pod_count}
            </span>
          )}
        </div>
      )}

      <h3>分析依据 Analysis Basis</h3>
      {basis ? (
        <dl className="kv">
          <dt>Workload UID</dt>
          <dd className="mono small">{basis.workload_uid || '—'}</dd>
          <dt>Generation</dt>
          <dd>{basis.workload_generation ?? '—'}</dd>
          <dt>ResourceVersion</dt>
          <dd className="mono small">{basis.workload_resource_version || '—'}</dd>
          <dt>采集时间</dt>
          <dd>{formatTime(basis.collected_at)}</dd>
          <dt>镜像 digest</dt>
          <dd className="mono small">
            {basis.image_digests && basis.image_digests.length > 0
              ? basis.image_digests.join('、')
              : '未确认'}
          </dd>
        </dl>
      ) : (
        <p className="muted">尚未执行分析，没有 Analysis Basis。</p>
      )}

      <h3>统一风险 Unified Risk</h3>
      <div className="row row-wrap">
        <span className="badge badge-neutral">
          {riskLevelLabel(profile?.profile.unified_risk_level)}
        </span>
        <span className="badge badge-neutral">
          数据当前性：{freshnessLabel(profile?.profile.freshness ?? 'UNKNOWN')}
        </span>
      </div>
      {/* 尚无风险结论时必须明确说明，避免被读成"安全"。 */}
      {!hasRiskConclusion(profile?.profile.unified_risk_level) && (
        <p className="muted">{NO_RISK_CONCLUSION_NOTE}</p>
      )}

      <h3>阶段分析 Stage Analysis</h3>
      <div className="stage-grid">
        {(profile?.stage_analysis ?? defaultStages()).map((stage) => (
          <div key={stage.stage} className={`stage-card ${stageStateClass(stage.state)}`}>
            <div className="stage-title">
              {stage.stage} {stage.label}
            </div>
            <div className="stage-state">{stageStateLabel(stage.state)}</div>
            {hasRiskConclusion(stage.risk_level) ? (
              <div className="stage-risk">阶段风险结论：{riskLevelLabel(stage.risk_level)}</div>
            ) : stage.stage === 'Q2' ? (
              <div className="muted small">
                融合风险决策：未生成{q5HasNotRun ? '（Q5 尚未执行）' : ''}
              </div>
            ) : (
              <div className="muted small">{NO_RISK_CONCLUSION}</div>
            )}
            {stage.note && <div className="muted small">{stage.note}</div>}
          </div>
        ))}
      </div>

      {profile && profile.not_analyzed_stages.length > 0 && (
        <p className="muted small">
          尚未分析的阶段：{profile.not_analyzed_stages.join('、')}
          （M1 阶段尚未接入对应的分析器）
        </p>
      )}
    </section>
  )
}

/** 兜底占位阶段：在 Profile 尚未返回时也明确显示“未分析”。 */
interface PlaceholderStage {
  stage: string
  label?: string
  state: 'NOT_ANALYZED'
  /** 尚无结论时为 undefined；类型与 StageAnalysis 保持一致。 */
  risk_level?: RiskLevel
  note?: string
}

function defaultStages(): PlaceholderStage[] {
  return [
    { stage: 'Q1', label: '供应链 Supply Chain', state: 'NOT_ANALYZED' },
    { stage: 'Q2', label: '部署安全 Deployment', state: 'NOT_ANALYZED' },
    { stage: 'Q3', label: '攻击面 Attack Surface', state: 'NOT_ANALYZED' },
    { stage: 'Q4', label: '运行时 Runtime', state: 'NOT_ANALYZED' },
    { stage: 'Q5', label: '统一风险 Unified Risk', state: 'NOT_ANALYZED' },
  ]
}
