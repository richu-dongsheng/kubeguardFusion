import { useState } from 'react'
import type { AnalysisRunResponse, ProfileSkeleton, Q3HubbleCaptureProfile, Q3HubbleEndpointProfile, StageAnalysisState, WorkloadSummary } from '../api/types'
import {
  confidenceLabel,
  freshnessLabel,
  formatTime,
  imageLabel,
  riskConclusionForProfile,
  riskLevelLabel,
  runStatusLabel,
  shortDigest,
  stageStateClass,
  stageStateFromRunStatus,
  stageStateLabel,
} from '../format'
import { Q1SecurityPanel } from './Q1SecurityPanel'
import { Q2SecurityPanel } from './Q2SecurityPanel'

interface Props {
  workload: WorkloadSummary
  run?: AnalysisRunResponse
  profile?: ProfileSkeleton
  profileLoadState: 'idle' | 'loading' | 'ready' | 'not-found' | 'error'
  profileLoadError?: string
  analyzing: boolean
  otherAnalysisRunning?: boolean
  error?: string
  onAnalyze?: () => void
  onRefresh: () => void
  historical?: { startedAt: string; analysisRunID: string }
  initialTab?: StageTab
}

type StageTab = 'overview' | 'Q1' | 'Q2' | 'Q3' | 'Q4' | 'Q5'

const stageOrder: Array<{ id: Exclude<StageTab, 'overview'>; title: string; subtitle: string }> = [
  { id: 'Q1', title: '供应链', subtitle: 'Supply Chain' },
  { id: 'Q2', title: '部署安全', subtitle: 'Deployment' },
  { id: 'Q3', title: '攻击面', subtitle: 'Attack Surface' },
  { id: 'Q4', title: '运行时', subtitle: 'Runtime' },
  { id: 'Q5', title: '统一风险', subtitle: 'Unified Risk' },
]

type StageCoverage = 'COMPLETE' | 'INCOMPLETE' | 'UNKNOWN'

interface StageFacts {
  /** 覆盖状态：只在后端明确返回时才是 COMPLETE / INCOMPLETE。 */
  coverage: StageCoverage
  /** 阶段卡片第二行文案。 */
  summary: string
  /** 悬停说明，包含来源状态细节。 */
  detail: string
  /** 是否需要告警色。 */
  warn: boolean
}

const coverageWord: Record<StageCoverage, string> = {
  COMPLETE: '覆盖完整',
  INCOMPLETE: '覆盖不足',
  UNKNOWN: '覆盖未知',
}

function coverageOf(complete?: boolean | null): StageCoverage {
  if (complete === true) return 'COMPLETE'
  if (complete === false) return 'INCOMPLETE'
  return 'UNKNOWN'
}

function findingsText(count: number | undefined): string {
  return count === undefined ? 'Finding 未知' : `Finding ${count}`
}

/**
 * 从 Profile 投影中提取每个阶段的“执行状态之外”的事实。
 *
 * 语义约束（不得违反）：
 *   - SUCCEEDED 只表示阶段执行完成，不表示覆盖完整；
 *   - 后端未返回对应投影时一律显示“覆盖未知”，不猜测、不推断为安全；
 *   - Q5 只描述“是否已评估 / 是否权威”，不在此处生成任何风险等级。
 */
function stageFactsFor(profile?: ProfileSkeleton): Record<'Q1' | 'Q2' | 'Q3' | 'Q4' | 'Q5', StageFacts> {
  const q1 = profile?.q1_scan
  const q2 = profile?.q2_scan
  const q3 = profile?.q3_scan
  const q4 = profile?.q4_scan
  const q5 = profile?.q5_risk

  const q1Findings = Array.isArray(q1?.findings) ? q1.findings.length : undefined
  const q2Findings = Array.isArray(q2?.findings) ? q2.findings.length : undefined
  const q3Findings = (() => {
    const rbac = Array.isArray(q3?.findings) ? q3.findings.length : undefined
    const network = Array.isArray(q3?.network_findings) ? q3.network_findings.length : undefined
    if (rbac === undefined && network === undefined) return undefined
    return (rbac ?? 0) + (network ?? 0)
  })()
  const q4Incidents = Array.isArray(q4?.incidents) ? q4.incidents.length : undefined
  const referenceScore = q5?.reference_score
  const q5DecisionLevel = q5?.decision?.unified_risk_level
  const q5Authoritative = Boolean(q5?.authoritative &&
    (q5DecisionLevel === 'LOW' || q5DecisionLevel === 'MEDIUM' || q5DecisionLevel === 'HIGH' || q5DecisionLevel === 'CRITICAL'))
  const referenceRunEligible = profile?.run_status === 'PARTIAL' || profile?.run_status === 'SUCCEEDED'
  const showQ5ReferenceScore = Boolean(referenceScore && q5?.authoritative === false && referenceRunEligible)

  // 新鲜度只来自 Q5 的阶段摘要（本次 Run 对 Q1–Q4 的评估输入），
  // 没有该摘要时不做任何推断。
  const freshnessSuffix = (stage: string): string => {
    const summary = q5?.stage_summaries?.find((item) => item.stage === stage)
    if (!summary) return ''
    if (summary.freshness === 'STALE') return ' · 已过期'
    if (summary.freshness === 'UNKNOWN') return ' · 新鲜度未知'
    return ''
  }

  const q1Coverage: StageCoverage = q1 ? coverageOf(q1.complete_coverage) : 'UNKNOWN'
  const q2Coverage: StageCoverage = q2 ? coverageOf(q2.complete_coverage) : 'UNKNOWN'
  const q3Coverage: StageCoverage = q3 ? coverageOf(q3.complete_coverage) : 'UNKNOWN'
  const q4Coverage: StageCoverage = q4 ? coverageOf(q4.complete_coverage) : 'UNKNOWN'

  const q5Summary = (() => {
    if (!q5) return { summary: '未返回 Q5 评估', detail: '当前 Profile 没有 Q5 Risk/Gate 投影，统一风险未知。' }
    if (q5Authoritative) return { summary: '已评估 · 权威结论', detail: 'Q5 已生成权威 RiskDecision。' }
    const blockers = Array.isArray(q5.blockers) ? q5.blockers.length : 0
    if (showQ5ReferenceScore && referenceScore) {
      return {
        summary: `参考风险 ${referenceScore.score}/100 · 非权威`,
        detail: `已分析事实风险为 ${referenceScore.risk_level}，算法 ${referenceScore.algorithm_version}；覆盖不足仍阻止完整权威结论。`,
      }
    }
    return {
      summary: blockers > 0 ? `已评估 · 非权威（${blockers} 项阻塞）` : '已评估 · 非权威',
      detail: 'Q5 已执行风险评估，但 Gate 未通过，因此不生成权威 RiskDecision。',
    }
  })()

  return {
    Q1: {
      coverage: q1Coverage,
      summary: `${coverageWord[q1Coverage]} · ${findingsText(q1Findings)}${freshnessSuffix('Q1')}`,
      detail: q1
        ? `Q1 供应链：Trivy 状态 ${q1.scan_status}，${coverageWord[q1Coverage]}，${findingsText(q1Findings)}。`
        : '当前 Profile 没有 Q1 扫描投影；覆盖与 Finding 均未知，不代表无漏洞。',
      warn: q1Coverage !== 'COMPLETE',
    },
    Q2: {
      coverage: q2Coverage,
      summary: `${coverageWord[q2Coverage]} · ${findingsText(q2Findings)}${freshnessSuffix('Q2')}`,
      detail: q2
        ? `Q2 部署安全：KubeGuard-Lite 状态 ${q2.scanner_status}，${coverageWord[q2Coverage]}，${findingsText(q2Findings)}。`
        : '当前 Profile 没有 Q2 扫描投影；覆盖与 Finding 均未知，不代表无风险。',
      warn: q2Coverage !== 'COMPLETE',
    },
    Q3: {
      coverage: q3Coverage,
      summary: `${coverageWord[q3Coverage]} · ${findingsText(q3Findings)}${freshnessSuffix('Q3')}`,
      detail: q3
        ? `Q3 攻击面：${coverageWord[q3Coverage]}（RBAC ${q3.rbac_complete_coverage ? '完整' : '不完整'}），${findingsText(q3Findings)}。`
        : '当前 Profile 没有 Q3 投影；权限与网络覆盖未知，不代表无暴露。',
      warn: q3Coverage !== 'COMPLETE',
    },
    Q4: {
      coverage: q4Coverage,
      summary: `${coverageWord[q4Coverage]} · ${q4Incidents === undefined ? 'Incident 未知' : `Incident ${q4Incidents}`}${freshnessSuffix('Q4')}`,
      detail: q4
        ? `Q4 运行时：${coverageWord[q4Coverage]}，关联 Incident ${q4Incidents ?? '未知'}；无事件不代表无风险。`
        : '当前 Profile 没有 Q4 投影；运行时覆盖未知。',
      warn: q4Coverage !== 'COMPLETE',
    },
    Q5: {
      coverage: q5Authoritative ? 'COMPLETE' : 'UNKNOWN',
      summary: q5Summary.summary,
      detail: q5Summary.detail,
      warn: !q5Authoritative,
    },
  }
}

export function ProfilePanel({
  workload,
  run,
  profile,
  profileLoadState,
  profileLoadError,
  analyzing,
  otherAnalysisRunning = false,
  error,
  onAnalyze,
  onRefresh,
  historical,
  initialTab = 'overview',
}: Props) {
  const [activeTab, setActiveTab] = useState<StageTab>(initialTab)
  const context = profile?.context ?? undefined
  const pods = Array.isArray(context?.pods) ? context.pods : undefined
  const visiblePods = (pods ?? []).slice(0, 20)
  const digests = Array.isArray(context?.resolved_digests?.digests)
    ? context.resolved_digests.digests
    : undefined
  const basis = profile?.analysis_basis ?? run?.analysis_basis
  const profileStages = Array.isArray(profile?.stage_analysis) ? profile.stage_analysis : undefined
  const runStages = Array.isArray(run?.stage_statuses) ? run.stage_statuses : undefined
  const shownRunStatus = run?.status ?? profile?.run_status
  const analysisRunID = run?.analysis_run_id ?? profile?.analysis_run_id
  const failureReason = run?.failure_reason ?? profile?.failure_reason
  // 风险结论的唯一推导入口：概览卡与 Q5 详情页共用，避免“尚未分析”与
  // “暂不可判定”在同一页面出现两种说法。
  const riskConclusion = riskConclusionForProfile(profile, shownRunStatus)
  const referenceScore = profile?.q5_risk?.reference_score
  const showReferenceScore = Boolean(referenceScore && profile?.q5_risk?.authoritative === false &&
    (shownRunStatus === 'PARTIAL' || shownRunStatus === 'SUCCEEDED'))
  const showNoReferenceScore = Boolean(profile?.q5_risk?.evaluated && profile?.q5_risk?.authoritative === false && !referenceScore &&
    (shownRunStatus === 'PARTIAL' || shownRunStatus === 'SUCCEEDED'))
  const stageFacts = stageFactsFor(profile)

  const stageState = (stage: string): StageAnalysisState | 'UNKNOWN' => {
    const profileStage = profileStages?.find((item) => item.stage === stage)
    if (profileStage) return profileStage.state
    const runStage = runStages?.find((item) => item.stage === stage)
    if (runStage) return stageStateFromRunStatus(runStage.status)
    return 'UNKNOWN'
  }

  return (
    <section className="panel profile-console" aria-labelledby="profile-heading">
      <div className="profile-heading row row-between row-wrap">
        <div>
          <p className="eyebrow">WORKLOAD SECURITY PROFILE</p>
          <h2 id="profile-heading">{workload.workload_ref.namespace}/{workload.workload_ref.name}</h2>
          <p className="muted small">{workload.workload_ref.cluster} · {workload.workload_ref.kind} · UID {workload.uid || workload.workload_ref.uid || '未知'}</p>
        </div>
        {!historical && <div className="row row-wrap">
          {onAnalyze && <button type="button" onClick={onAnalyze} disabled={analyzing || otherAnalysisRunning} aria-busy={analyzing}>
            {analyzing ? '分析运行中…' : otherAnalysisRunning ? '等待其他工作负载分析结束…' : '运行安全分析'}
          </button>}
          <button type="button" className="secondary" onClick={onRefresh} disabled={analyzing}>刷新快照</button>
        </div>}
      </div>

      {historical && <div className="history-snapshot-banner" role="note">
        <strong>历史快照 · 只读</strong>
        <span className="mono break-word">Run ID：{historical.analysisRunID}</span>
        <span>分析时间：{formatTime(historical.startedAt)}</span>
      </div>}

      <div className="profile-status-strip" aria-live="polite">
        {shownRunStatus ? <span className="badge badge-neutral">AnalysisRun：{runStatusLabel(shownRunStatus)}</span> : null}
        {analysisRunID ? <span className="badge badge-neutral mono">{analysisRunID}</span> : null}
        {profile?.profile?.freshness ? <span className="badge badge-neutral">快照新鲜度：{freshnessLabel(profile.profile.freshness)}</span> : null}
        {analyzing ? <span className="badge badge-warn">Q1–Q5 分析中</span> : null}
      </div>

      {error && <p className="error-text" role="alert">{error}</p>}
      {failureReason && shownRunStatus === 'FAILED' && <p className="error-text">失败原因：{failureReason}</p>}
      {shownRunStatus === 'PARTIAL' && (
        <p className="warn-text" role="status">分析部分完成。未返回或覆盖不足的阶段按 UNKNOWN 处理，不代表安全或零风险。</p>
      )}
      {profileLoadState === 'loading' && !analyzing && <p className="muted" role="status">{historical ? '正在读取所选 AnalysisRun 的历史快照…' : '正在读取当前 Workload 的最新 Profile…'}</p>}
      {profileLoadState === 'not-found' && historical && (
        <p className="warn-text" role="status">此 AnalysisRun 的历史详情不可恢复；未使用最新 Profile 替代。</p>
      )}
      {profileLoadState === 'not-found' && !historical && !run && (
        <p className="muted" role="status">尚无可显示的历史 AnalysisRun Profile。请运行分析；当前未发现历史结果不代表安全。</p>
      )}
      {profileLoadState === 'not-found' && run && !historical && (
        <p className="warn-text" role="status">当前运行没有附带可显示 Profile，风险结论与覆盖状态未知。</p>
      )}
      {profileLoadState === 'error' && <p className="error-text" role="alert">Profile 暂时无法读取：{profileLoadError ?? '请稍后刷新。'}</p>}

      <section className="overview-risk-card" aria-label="可信风险概览">
        <div>
          <p className="eyebrow">{showReferenceScore ? '已分析事实风险评分 · 非权威参考' : showNoReferenceScore ? '已分析事实 · 参考评分不可用' : '可信安全分析 · 后端确定性结果'}</p>
          <strong className="risk-overview-value">
            {showReferenceScore && referenceScore
              ? `${referenceScore.score}/100 · ${riskLevelLabel(referenceScore.risk_level)}`
              : showNoReferenceScore
                ? '当前证据不足以形成参考评分'
                : riskConclusion.title}
          </strong>
          <p className="muted small">
            {showReferenceScore && referenceScore
              ? `非权威参考 · 基于本次已验证分析证据；置信度 ${confidenceLabel(referenceScore.confidence)}。工作负载完整安全结论仍受覆盖与 Gate 限制。`
              : showNoReferenceScore
                ? `${riskConclusion.title}：${riskConclusion.note}`
              : riskConclusion.authoritative
              ? `决策状态：${profile?.profile?.decision_state ?? '未知'} · 置信度：${confidenceLabel(profile?.profile?.confidence)}`
              : riskConclusion.note}
          </p>
        </div>
        <div className="stage-grid stage-grid-compact" aria-label="Q1 到 Q5 阶段状态">
          {stageOrder.map((stage) => {
            const state = stageState(stage.id)
            const facts = stageFacts[stage.id]
            return (
              <button
                key={stage.id}
                type="button"
                className={`stage-card stage-card-button ${stageStateClass(state)}`}
                onClick={() => setActiveTab(stage.id)}
                title={facts.detail}
                aria-label={`${stage.id} ${stage.title}：${stageStateLabel(state)}，${facts.summary}`}
              >
                <span className="stage-title">{stage.id} · {stage.title}</span>
                <span className="stage-state">{stageStateLabel(state)}</span>
                {/* 执行状态之外的第二行：覆盖 / Finding / 权威性，均来自后端投影。 */}
                <span className={facts.warn ? 'stage-sub stage-sub-warn' : 'stage-sub'}>{facts.summary}</span>
              </button>
            )
          })}
        </div>
      </section>
      <p className="muted small stage-grid-note">
        阶段状态表示“是否执行完成”；覆盖范围、Finding 数量与权威性独立标注——SUCCEEDED 不代表完整覆盖，没有 Finding 也不代表安全。
      </p>

      <nav className="stage-tabs" role="tablist" aria-label="安全分析阶段">
        <button type="button" role="tab" aria-selected={activeTab === 'overview'} onClick={() => setActiveTab('overview')}>概览</button>
        {stageOrder.map((stage) => (
          <button key={stage.id} type="button" role="tab" aria-selected={activeTab === stage.id} onClick={() => setActiveTab(stage.id)}>
            <span>{stage.id}</span><small>{stage.title}</small>
          </button>
        ))}
      </nav>

      {activeTab === 'overview' && (
        <div className="detail-grid" role="tabpanel">
          <section className="detail-card">
            <h3>工作负载身份</h3>
            <dl className="kv">
              <dt>集群</dt><dd>{workload.workload_ref.cluster}</dd>
              <dt>命名空间</dt><dd>{workload.workload_ref.namespace}</dd>
              <dt>类型 / 名称</dt><dd>{workload.workload_ref.kind} / {workload.workload_ref.name}</dd>
              <dt>UID</dt><dd className="mono small">{workload.uid || workload.workload_ref.uid || '未知'}</dd>
              <dt>Generation</dt><dd>{workload.generation ?? '未知'}</dd>
              <dt>ResourceVersion</dt><dd className="mono small">{workload.resource_version || '未知'}</dd>
              <dt>ServiceAccount</dt><dd>{context?.service_account_name || workload.service_account_name || '未知'}</dd>
            </dl>
          </section>
          <section className="detail-card">
            <h3>快照与覆盖</h3>
            {basis ? (
              <dl className="kv">
                <dt>采集时间</dt><dd>{basis.collected_at}</dd>
                <dt>镜像 Digest</dt>
                <dd>{Array.isArray(basis.image_digests) ? basis.image_digests.map((digest) => <div className="mono small break-word" key={digest}>{shortDigest(digest)}</div>) : <span className="warn-text">未知</span>}</dd>
                <dt>活动镜像 Digest</dt><dd>{digests ? digests.length : '未知'}</dd>
              </dl>
            ) : <p className="warn-text">当前没有可展示的 AnalysisBasis，覆盖状态未知。</p>}
            {profile?.not_analyzed_stages && profile.not_analyzed_stages.length > 0 && (
              <p className="warn-text">尚未分析阶段：{profile.not_analyzed_stages.join('、')}</p>
            )}
          </section>
          <section className="detail-card detail-card-wide">
            <h3>运行中的 Pod 与容器</h3>
            {!context ? <p className="muted">当前 Profile 未包含 Workload Context，Pod 状态未知。</p> : !pods ? (
              <p className="warn-text">Pod 列表未返回（UNKNOWN），不能据此判断没有运行中的 Pod。</p>
            ) : pods.length === 0 ? <p className="muted">本次快照未发现属于该 Workload 的 Pod。</p> : (
              <div className="table-scroll">
                <table className="table">
                  <thead><tr><th>Pod</th><th>阶段</th><th>节点</th><th>容器 / 镜像</th></tr></thead>
                  <tbody>{visiblePods.map((pod) => (
                    <tr key={pod.uid || pod.name}>
                      <td className="mono small break-word">{pod.name}</td><td>{pod.phase || '未知'}</td><td>{pod.node_name || '未知'}</td>
                      <td>{Array.isArray(pod.containers) ? pod.containers.slice(0, 10).map((container) => (
                        <div key={container.name} className="pod-container-summary">
                          <strong>{container.name}</strong> · {imageLabel(container.resolved_image_ref)}
                          {!container.ready && <span className="warn-text"> · 未就绪</span>}
                        </div>
                      )) : <span className="warn-text">容器列表未知</span>}{Array.isArray(pod.containers) && pod.containers.length > 10 && <p className="muted small">容器仅显示前 10 / {pod.containers.length} 个。</p>}</td>
                    </tr>
                  ))}</tbody>
                </table>
              </div>
            )}
            {pods && pods.length > visiblePods.length && <p className="muted small">仅显示前 {visiblePods.length} / {pods.length} 个 Pod。</p>}
          </section>
        </div>
      )}

      {activeTab === 'Q1' && <Q1SecurityPanel workload={workload} run={run} profile={profile} analyzing={analyzing} />}
      {activeTab === 'Q2' && <Q2SecurityPanel workload={workload} run={run} profile={profile} analyzing={analyzing} />}
      {activeTab === 'Q3' && <Q3Details profile={profile} state={stageState('Q3')} />}
      {activeTab === 'Q4' && <Q4Details profile={profile} state={stageState('Q4')} />}
      {activeTab === 'Q5' && <Q5Details profile={profile} state={stageState('Q5')} runStatus={shownRunStatus} />}
    </section>
  )
}

export function Q3Details({ profile, state }: { profile?: ProfileSkeleton; state: StageAnalysisState | 'UNKNOWN' }) {
  const q3 = profile?.q3_scan
  const permissions = Array.isArray(q3?.effective_permissions) ? q3.effective_permissions : undefined
  const findings = Array.isArray(q3?.findings) ? q3.findings : undefined
  const networkFindings = Array.isArray(q3?.network_findings) ? q3.network_findings : undefined
  const diagnostics = Array.isArray(q3?.diagnostics) ? q3.diagnostics : undefined
  const network = q3?.network ?? undefined
  const networkDiagnostics = Array.isArray(network?.diagnostics) ? network.diagnostics : undefined
  const services = Array.isArray(network?.services) ? network.services : undefined
  const paths = Array.isArray(network?.potential_paths) ? network.potential_paths : undefined
  const policies = Array.isArray(network?.policies) ? network.policies : undefined
  const readStatus = Array.isArray(network?.read_status) ? network.read_status : undefined
  const visiblePolicies = (policies ?? []).slice(0, 10)
  const visiblePermissions = (permissions ?? []).slice(0, 10)
  const visibleFindings = (findings ?? []).slice(0, 10)
  const visibleNetworkFindings = (networkFindings ?? []).slice(0, 10)
  const visibleServices = (services ?? []).slice(0, 10)
  const visiblePaths = (paths ?? []).slice(0, 10)
  const visibleReadStatus = (readStatus ?? []).slice(0, 10)

  return (
    <div className="stage-detail" role="tabpanel">
      <StageHeading title="Q3 · Attack Surface" state={state} note="展示 RBAC、服务暴露、NetworkPolicy 及现有路径分析结果；静态推导不等于运行时攻击。" />
      {!q3 ? <UnknownPanel message="当前 Profile 没有 Q3 详细投影。阶段状态不能解释为无风险。" /> : <>
        <div className="metric-grid">
          <Metric label="整体覆盖" value={q3.complete_coverage ? '完整' : '不完整 / 未知'} />
          <Metric label="RBAC 覆盖" value={q3.rbac_complete_coverage ? '完整' : '不完整 / 未知'} />
          <Metric label="有效权限条目" value={String(q3.effective_permission_count)} />
          <Metric label="ServiceAccount" value={`${q3.service_account_namespace}/${q3.service_account_name}`} />
        </div>
        {diagnostics && diagnostics.length > 0 && <DiagnosticList title="Q3 诊断" values={diagnostics} />}
        <div className="detail-grid">
          <section className="detail-card">
            <h3>RBAC / ServiceAccount 权限</h3>
            {permissions ? permissions.length === 0 ? <p className="muted">本次 Q3 投影没有列出有效权限条目；请结合覆盖状态解读。</p> : (
              <div className="table-scroll"><table className="table"><thead><tr><th>Binding / Role</th><th>Namespace</th><th>资源</th><th>Verbs</th></tr></thead><tbody>
                {visiblePermissions.map((permission, index) => <tr key={`${permission.binding}-${permission.role}-${index}`}>
                  <td>{permission.binding_kind} {permission.binding}<br /><span className="muted">{permission.role}</span></td>
                  <td>{permission.namespace || '集群范围 / 未指定'}</td>
                  <td>{listOrUnknown(permission.resources)}</td><td>{listOrUnknown(permission.verbs)}</td>
                </tr>)}
              </tbody></table></div>
            ) : <UnknownPanel message="Effective permissions 数组为空或未返回，权限结果未知。" />}
            {permissions && permissions.length > visiblePermissions.length && <p className="muted small">仅显示前 {visiblePermissions.length} / {permissions.length} 条权限；总权限数以 Q3 统计为准。</p>}
          </section>
          <section className="detail-card">
            <h3>RBAC Findings</h3>
            {findings ? findings.length === 0 ? <p className="muted">当前投影没有列出 RBAC Finding；这不替代覆盖状态。</p> : <FindingList findings={visibleFindings} /> : <UnknownPanel message="Finding 列表未返回。" />}
            {findings && findings.length > visibleFindings.length && <p className="muted small">仅显示前 {visibleFindings.length} / {findings.length} 条 Finding。</p>}
          </section>
        </div>
        <section className="detail-card">
          <div className="row row-between row-wrap"><h3>网络暴露与 NetworkPolicy</h3><span className="badge badge-neutral">Hubble：{network?.hubble_observed ? '存在观测数据' : '未观察到数据 / 未知'}</span></div>
          {!network ? <UnknownPanel message="没有 Q3 网络投影；不能推断网络安全。" /> : <>
            <div className="metric-grid">
              <Metric label="网络覆盖" value={network.complete_coverage ? '完整' : '不完整 / 未知'} />
              <Metric label="Cilium Policy" value={String(network.cilium_policy_count)} />
              <Metric label="Service" value={services ? String(services.length) : '未知'} />
              <Metric label="Potential Path" value={paths ? String(paths.length) : '未知'} />
            </div>
            {networkDiagnostics && networkDiagnostics.some((code) => !diagnostics?.includes(code)) && <DiagnosticList title="网络采集诊断" values={networkDiagnostics.filter((code) => !diagnostics?.includes(code))} />}
            <HubbleFlowPanel capture={network.hubble} observed={network.hubble_observed} />
            {readStatus && readStatus.length > 0 && <div className="chip-list">{visibleReadStatus.map((item) => <span className="badge badge-neutral" key={item.resource}>{item.resource}: {item.complete ? '已读取' : item.code || '不完整'}</span>)}</div>}
            {readStatus && readStatus.length > visibleReadStatus.length && <p className="muted small">仅显示前 {visibleReadStatus.length} / {readStatus.length} 项资源读取状态。</p>}
            {policies ? policies.length === 0 ? <p className="muted">本次投影未列出 NetworkPolicy；请结合网络覆盖状态判断，列表为空不代表网络隔离有效。</p> : <>
              <h4>NetworkPolicy</h4>
              <ul className="compact-list">{visiblePolicies.map((policy) => <li key={`${policy.namespace}/${policy.name}`}><span className="mono">{policy.namespace}/{policy.name}</span> · 选择 Pod {policy.selected_pod_count} · 类型 {listOrUnknown(policy.policy_types)}</li>)}</ul>
              {policies.length > visiblePolicies.length && <p className="muted small">仅显示前 {visiblePolicies.length} / {policies.length} 条 NetworkPolicy。</p>}
            </> : <UnknownPanel message="NetworkPolicy 列表未返回；当前状态未知。" />}
            {services ? services.length === 0 ? <p className="muted">未返回 Service 详情。</p> : <div className="detail-grid">{visibleServices.map((service) => <article className="nested-card" key={`${service.namespace}/${service.service_name}`}>
              <h4>{service.namespace}/{service.service_name}</h4>
              <p>{service.type} · 暴露分类：{service.exposure_class} · Endpoint：{service.endpoint_count}</p>
              <p className="muted">Ingress 策略：{service.ingress_policy_state} · 外部地址：{service.external_address_set ? '已设置' : '未设置'}</p>
              {service.ports && service.ports.length > 0 && <ul className="compact-list">{service.ports.map((port, index) => <li key={`${port.service_port}-${index}`}>{port.protocol}/{port.service_port}{port.service_port_name ? ` (${port.service_port_name})` : ''} · EndpointSlice {port.endpoint_slice_count} {port.diagnostic ? `· ${port.diagnostic}` : ''}</li>)}</ul>}
              {service.ingress_reasons && service.ingress_reasons.length > 0 && <p className="muted small">{service.ingress_reasons.join('；')}</p>}
            </article>)}</div> : <UnknownPanel message="Service 列表未返回。" />}
            {services && services.length > visibleServices.length && <p className="muted small">仅显示前 {visibleServices.length} / {services.length} 个 Service。</p>}
            {networkFindings && networkFindings.length > 0 && <><h4>网络分析 Findings</h4><FindingList findings={visibleNetworkFindings} />{networkFindings.length > visibleNetworkFindings.length && <p className="muted small">仅显示前 {visibleNetworkFindings.length} / {networkFindings.length} 条 Finding。</p>}</>}
            <h4>Attack Path</h4>
            {paths ? paths.length === 0 ? <p className="muted">{attackPathEmptyMessage(state, network.complete_coverage)}</p> : <div className="detail-grid">{visiblePaths.map((path) => <article className="nested-card" key={path.path_id}>
              <div className="row row-between row-wrap"><strong className="mono">{path.path_id}</strong><span className="badge badge-neutral">{path.assertion_level} · {path.reachability}</span></div>
              <p>规则：{path.sensitive_rule}</p>
              {path.nodes && path.nodes.length > 0 && <>
                <p className="small">路径节点：{path.nodes.slice(0, 8).map((node) => `${node.kind}:${node.namespace ? `${node.namespace}/` : ''}${node.name}`).join(' → ')}</p>
                {path.nodes.length > 8 && <p className="muted small">节点仅显示前 8 / {path.nodes.length} 个。</p>}
              </>}
              {path.edges && path.edges.length > 0 && <>
                <ul className="compact-list">{path.edges.slice(0, 8).map((edge, index) => <li key={`${edge.from}-${edge.to}-${index}`}><span className="mono">{edge.from} → {edge.to}</span> · {edge.relation} · {edge.state} · {edge.assertion}{edge.reason ? ` · ${edge.reason}` : ''}</li>)}</ul>
                {path.edges.length > 8 && <p className="muted small">路径边仅显示前 8 / {path.edges.length} 条。</p>}
              </>}
              {path.unverified && path.unverified.length > 0 && <p className="warn-text small">未验证：{path.unverified.join('；')}</p>}
            </article>)}</div> : <UnknownPanel message="Attack Path 列表未返回。" />}
            {paths && paths.length > visiblePaths.length && <p className="muted small">仅显示前 {visiblePaths.length} / {paths.length} 条路径。</p>}
          </>}
        </section>
      </>}
    </div>
  )
}

function attackPathEmptyMessage(state: StageAnalysisState | 'UNKNOWN', completeCoverage: boolean): string {
  switch (state) {
    case 'NOT_ANALYZED':
      return 'Q3 静态网络分析尚未执行；当前没有攻击路径结论。'
    case 'PENDING':
      return 'Q3 静态网络分析等待执行；当前没有攻击路径结论。'
    case 'RUNNING':
      return 'Q3 静态网络分析仍在执行；当前没有最终攻击路径结论。'
    case 'FAILED':
      return 'Q3 静态网络分析失败；当前没有可用的攻击路径结论。'
    case 'STALE':
      return '当前 Q3 网络结果已过期；不能据此判断攻击路径。'
    case 'SKIPPED':
      return 'Q3 静态网络分析本次未运行；当前没有攻击路径结论。'
    case 'SUCCEEDED':
      return completeCoverage
        ? '当前快照未生成符合规则的静态潜在攻击路径，不代表不存在其他攻击路径。'
        : '当前 Q3 网络覆盖不足，未形成符合规则的静态路径结论；未生成路径不代表不存在其他攻击路径。'
    default:
      return 'Q3 静态网络分析状态未知；当前没有可确认的攻击路径结论。'
  }
}

function HubbleFlowPanel({ capture, observed }: { capture?: Q3HubbleCaptureProfile | null; observed: boolean }) {
  const flows = Array.isArray(capture?.flows) ? capture.flows : undefined
  const nodes = Array.isArray(capture?.nodes) ? capture.nodes : undefined
  const diagnostics = Array.isArray(capture?.diagnostic_codes) ? capture.diagnostic_codes : undefined
  const visibleFlows = (flows ?? []).slice(0, 20)
  const endpointLabel = (endpoint: Q3HubbleEndpointProfile) => {
    const pod = endpoint.pod_name ? `${endpoint.namespace ? `${endpoint.namespace}/` : ''}${endpoint.pod_name}` : 'Pod 未解析'
    const port = endpoint.port ? `:${endpoint.port}` : ''
    return `${pod} (${endpoint.ip || 'IP 未知'}${port}) · ${endpoint.assignment}`
  }

  return (
    <section className="nested-card" aria-label="Hubble 流量观测">
      <div className="row row-between row-wrap"><h4>Hubble 实际流量观测</h4><span className="badge badge-neutral">状态：{capture?.status ?? (observed ? 'OBSERVED' : 'UNKNOWN')}</span></div>
      {!capture ? <p className="muted">本次没有 Hubble 采集投影；这不代表没有流量或策略安全。</p> : <>
        <div className="metric-grid">
          <Metric label="Flow 数量" value={String(capture.flow_count)} />
          <Metric label="丢失事件" value={String(capture.lost_events)} />
          <Metric label="去重数量" value={String(capture.deduplicated_count)} />
          <Metric label="范围外事件" value={String(capture.out_of_scope_count)} />
        </div>
        {capture.window_start && capture.window_end && <p className="muted small">查询窗口：{capture.window_start} 至 {capture.window_end}{capture.truncated ? ' · 结果已截断' : ''}</p>}
        {nodes && nodes.length > 0 && <div className="chip-list">{nodes.slice(0, 20).map((node) => <span className="badge badge-neutral" key={node.node_name}>{node.node_name}: {node.status}{node.code ? ` · ${node.code}` : ''}</span>)}</div>}
        {diagnostics && diagnostics.length > 0 && <DiagnosticList title="Hubble 采集诊断" values={diagnostics} />}
        {!flows ? <UnknownPanel message="Flow 列表未返回；不能据此判断网络安全。" /> : flows.length === 0 ? <p className="muted">该时间窗口没有返回可展示的 Flow；空结果不代表策略允许或网络安全。</p> : <>
          <div className="table-scroll"><table className="table"><thead><tr><th>时间</th><th>来源</th><th>目标</th><th>协议</th><th>Verdict</th></tr></thead><tbody>
            {visibleFlows.map((flow) => <tr key={flow.flow_id}>
              <td>{flow.observed_at || '时间未知'}</td><td>{endpointLabel(flow.source)}</td><td>{endpointLabel(flow.destination)}</td>
              <td>{flow.protocol || '未知'}</td><td>{flow.verdict}{flow.drop_reason ? ` · ${flow.drop_reason}` : ''}</td>
            </tr>)}
          </tbody></table></div>
          {flows.length > visibleFlows.length && <p className="muted small">仅显示前 {visibleFlows.length} / {flows.length} 条 Flow。</p>}
        </>}
        <p className="muted small">FORWARDED / DROPPED 仅描述对应的实测 Flow，不代表全局策略结论。UNRESOLVED 事件不会绑定到当前 Workload。</p>
      </>}
    </section>
  )
}

export function Q4Details({ profile, state }: { profile?: ProfileSkeleton; state: StageAnalysisState | 'UNKNOWN' }) {
  const q4 = profile?.q4_scan
  const sources = Array.isArray(q4?.source_coverage) ? q4.source_coverage : undefined
  const incidents = Array.isArray(q4?.incidents) ? q4.incidents : undefined
  const diagnostics = Array.isArray(q4?.diagnostics) ? q4.diagnostics : undefined
  const visibleSources = (sources ?? []).slice(0, 10)
  const visibleIncidents = (incidents ?? []).slice(0, 10)
  return (
    <div className="stage-detail" role="tabpanel">
      <StageHeading title="Q4 · Runtime" state={state} note="Runtime Incident、来源覆盖和归属状态来自 Q4 只读投影；Observed / Confirmed 依据其结构化等级与真实性字段。" />
      {!q4 ? <UnknownPanel message="当前没有 Q4 Runtime 投影，不能据此判断没有运行时事件。" /> : <>
        <div className="metric-grid">
          <Metric label="Runtime 覆盖" value={q4.complete_coverage ? '完整' : '不完整 / 未知'} />
          <Metric label="数据源" value={sources ? String(sources.length) : '未知'} />
          <Metric label="关联 Incident" value={incidents ? String(incidents.length) : '未知'} />
          <Metric label="分析窗口" value={`${q4.analysis_window.start} – ${q4.analysis_window.end}`} />
        </div>
        {diagnostics && diagnostics.length > 0 && <DiagnosticList title="Q4 诊断" values={diagnostics} />}
        <section className="detail-card">
          <h3>Falco / Tetragon 数据源覆盖</h3>
          {!sources ? <UnknownPanel message="SourceCoverage 未返回。" /> : sources.length === 0 ? <p className="muted">没有返回 Runtime 数据源覆盖记录。</p> : (
            <div className="table-scroll"><table className="table"><thead><tr><th>来源</th><th>事件</th><th>未归属</th><th>窗口</th><th>真实性</th><th>覆盖</th><th>诊断</th></tr></thead><tbody>
              {visibleSources.map((source) => <tr key={source.source}>
                <td>{source.source}</td><td>{source.event_count}</td><td>{source.unresolved_event_count}</td>
                <td>{source.window_covered ? '覆盖' : '未覆盖 / 未知'}</td><td>{source.authenticity_verified ? '已验证' : '未验证'}</td>
                <td>{source.complete ? '完整' : '不完整'}</td><td>{listOrUnknown(source.diagnostics)}</td>
              </tr>)}
            </tbody></table></div>
          )}
          {sources && sources.length > visibleSources.length && <p className="muted small">仅显示前 {visibleSources.length} / {sources.length} 个数据源。</p>}
        </section>
        <section className="detail-card">
          <h3>Runtime Incidents</h3>
          {!incidents ? <UnknownPanel message="Incident 列表未返回。" /> : incidents.length === 0 ? (
            <p className={q4.complete_coverage ? 'muted' : 'warn-text'}>
              {q4.complete_coverage ? '当前 Q4 投影没有关联 Incident。' : '当前没有返回关联 Incident，且 Runtime 覆盖不完整；不能据此判断没有运行时风险。'}
            </p>
          ) : <div className="detail-grid">{visibleIncidents.map((record) => (
            <article className="nested-card" key={record.incident.incident_id}>
              <div className="row row-between row-wrap"><h4>{record.incident.title || record.incident.incident_type}</h4><span className="badge badge-neutral">{record.assertion_level}</span></div>
              <p>{record.incident.incident_type} · {record.incident.runtime_threat_severity} · {record.incident.incident_state} · 置信度 {record.incident.confidence}</p>
              <p className="muted small">Pod UID：<span className="mono">{record.pod_uid || '未知'}</span> · 版本归属：{record.workload_version_relation}</p>
              <p>真实性来源：{record.provenance && record.provenance.length > 0 ? record.provenance.map((item) => `${item.source}/${item.kind}: ${item.authenticity_verified ? '已验证' : '未验证'}`).join('；') : '未返回 / 未验证'}</p>
              {record.diagnostics && record.diagnostics.length > 0 && <p className="warn-text small">{record.diagnostics.join('；')}</p>}
              <h5>事件证据时间线</h5>
              {record.timeline ? record.timeline.length === 0 ? <p className="muted">没有返回时间线条目。</p> : <ul className="compact-list">{record.timeline.slice(0, 10).map((entry, index) => <li key={`${entry.event_key}-${index}`}>
                {entry.observed_at} · {entry.source} · {entry.event_type}{entry.rule_name ? ` · ${entry.rule_name}` : ''}{entry.process?.binary ? ` · ${entry.process.binary}` : ''}
                <div className="mono small break-word">Evidence: {entry.evidence_id}</div>
                {entry.attribution_resolution && <div className="muted small">归属：{entry.attribution_resolution}</div>}
              </li>)}</ul> : <UnknownPanel message="Incident 时间线未返回。" />}
              {record.timeline && record.timeline.length > 10 && <p className="muted small">仅显示前 10 / {record.timeline.length} 条时间线记录。</p>}
            </article>
          ))}</div>}
          {incidents && incidents.length > visibleIncidents.length && <p className="muted small">仅显示前 {visibleIncidents.length} / {incidents.length} 个 Incident。</p>}
        </section>
      </>}
    </div>
  )
}

export function Q5Details({ profile, state, runStatus }: { profile?: ProfileSkeleton; state: StageAnalysisState | 'UNKNOWN'; runStatus?: string | null }) {
  const q5 = profile?.q5_risk
  const referenceScore = q5?.reference_score
  const referenceRunStatus = runStatus ?? profile?.run_status
  const showReferenceScore = Boolean(
    referenceScore && q5?.authoritative === false &&
      (referenceRunStatus === 'PARTIAL' || referenceRunStatus === 'SUCCEEDED'),
  )
  const blockers = Array.isArray(q5?.blockers) ? q5.blockers : undefined
  const summaries = Array.isArray(q5?.stage_summaries) ? q5.stage_summaries : undefined
  const referenceDrivers = Array.isArray(referenceScore?.driver_refs) ? referenceScore.driver_refs : []
  const referenceStages = Array.isArray(referenceScore?.stages) ? referenceScore.stages : []
  const refreshRecommendations = Array.isArray(q5?.refresh_recommendations) ? q5.refresh_recommendations : undefined
  const visibleBlockers = (blockers ?? []).slice(0, 10)
  const visibleRefreshRecommendations = (refreshRecommendations ?? []).slice(0, 5)
  // 与概览卡共用同一推导：只有 q5.authoritative 且存在 Decision 时才展示真实等级。
  const riskConclusion = riskConclusionForProfile(profile, runStatus ?? profile?.run_status)
  const decision =
    q5?.authoritative && riskConclusion.state === 'AUTHORITATIVE' ? q5.decision : undefined
  return (
    <div className="stage-detail" role="tabpanel">
      <StageHeading title="Q5 · Unified Risk" state={state} note="只有权威 RiskDecision 可显示统一风险等级；Gate 未通过时明确展示不可判定原因。" />
      {!q5 ? <UnknownPanel message={`${riskConclusion.title}：${riskConclusion.note}`} /> : <>
        {decision ? <section className="detail-card q5-decision-card">
          <div className="row row-between row-wrap"><div><p className="eyebrow">权威风险决策</p><h3>{riskConclusion.title}</h3></div>
            <span className="badge badge-ok">AUTHORITATIVE</span>
          </div>
          <p>Posture：{riskLevelLabel(decision.posture_risk)} · Runtime：{riskLevelLabel(decision.runtime_threat)} · 优先级分数：{decision.priority_score} · 置信度：{confidenceLabel(decision.confidence)} · 状态：{decision.decision_state}</p>
          {q5.risk_decision_id && <p className="mono small">RiskDecision ID：{q5.risk_decision_id}</p>}
        </section> : showReferenceScore && referenceScore ? <>
          <section className={`detail-card q5-reference-card risk-${referenceScore.risk_level.toLowerCase()}`}>
            <div className="row row-between row-wrap">
              <div><p className="eyebrow">已分析事实风险评分</p><h3><strong className="reference-score-value">{referenceScore.score}</strong><span className="reference-score-out-of"> / 100 · {riskLevelLabel(referenceScore.risk_level)}</span></h3></div>
              <span className="badge badge-warn">非权威参考</span>
            </div>
            <p className="warn-text">非权威参考 · 基于本次已验证分析证据。完整安全结论仍受分析覆盖和 Gate 限制。</p>
            <p>置信度：{confidenceLabel(referenceScore.confidence)} · 有效去重驱动：{referenceScore.qualifying_driver_count} · 阶段：{referenceStages.join('、') || '未知'}</p>
            <p className="muted small">算法：<span className="mono">{referenceScore.algorithm_version}</span> · 分数取有效 Finding/Incident 中最高 Severity；不对不完整上下文执行跨阶段放大。</p>
            {referenceDrivers.length > 0 && <div><h4>最高分依据</h4><ul className="compact-list">{referenceDrivers.map((ref) => <li key={`${ref.type}-${ref.id}`}><span className="mono">{ref.type} · {ref.id}</span></li>)}</ul></div>}
          </section>
          <section className="detail-card q5-authority-note">
            <p className="eyebrow">完整工作负载安全结论</p><h3>{riskConclusion.title}</h3>
            <p className="warn-text">{riskConclusion.note}</p>
          </section>
        </> : <section className="detail-card q5-decision-card">
          <div className="row row-between row-wrap"><div><p className="eyebrow">完整工作负载安全结论</p><h3>{riskConclusion.title}</h3></div>
            <span className="badge badge-warn">NON-AUTHORITATIVE / UNKNOWN</span>
          </div>
          <p className="warn-text">{riskConclusion.note}</p>
          {q5.evaluated && (runStatus ?? profile?.run_status) !== 'FAILED' &&
            <p className="muted">当前证据不足以形成参考评分；未覆盖或未知阶段不计为零风险。</p>}
        </section>}
        <div className="detail-grid">
          <section className="detail-card"><h3>Gate Blockers</h3>
            {blockers ? blockers.length === 0 ? <p className="muted">没有返回 Gate Blocker。</p> : <ul className="compact-list">{visibleBlockers.map((blocker, index) => <li key={`${blocker.code}-${blocker.stage}-${index}`}><strong>{blocker.code}</strong>{blocker.stage ? ` · ${blocker.stage}` : ''}<p>{blocker.detail}</p></li>)}</ul> : <UnknownPanel message="Blocker 列表未返回。" />}
            {blockers && blockers.length > visibleBlockers.length && <p className="muted small">仅显示前 {visibleBlockers.length} / {blockers.length} 个 Blocker。</p>}
          </section>
          <section className="detail-card"><h3>阶段风险输入摘要</h3>
            {summaries ? summaries.length === 0 ? <p className="muted">没有返回阶段风险摘要。</p> : <div className="table-scroll"><table className="table"><thead><tr><th>阶段</th><th>状态</th><th>新鲜度</th><th>覆盖</th><th>Finding</th><th>Incident</th></tr></thead><tbody>
              {summaries.map((stage) => <tr key={stage.stage}><td>{stage.stage}</td><td>{stage.status}</td><td>{freshnessLabel(stage.freshness)}</td><td>{stage.complete_coverage ? '完整' : '不完整'}</td><td>{stage.finding_count}</td><td>{stage.incident_count ?? '未知'}</td></tr>)}
            </tbody></table></div> : <UnknownPanel message="阶段风险摘要未返回。" />}
            {refreshRecommendations && refreshRecommendations.length > 0 && <><h4>刷新建议</h4><ul className="compact-list">{visibleRefreshRecommendations.map((recommendation, index) => <li key={index}>{recommendation}</li>)}</ul>{refreshRecommendations.length > visibleRefreshRecommendations.length && <p className="muted small">仅显示前 {visibleRefreshRecommendations.length} / {refreshRecommendations.length} 条建议。</p>}</>}
          </section>
        </div>
      </>}
    </div>
  )
}

function StageHeading({ title, state, note }: { title: string; state: StageAnalysisState | 'UNKNOWN'; note: string }) {
  return <div className="stage-detail-heading"><div className="row row-between row-wrap"><h3>{title}</h3><span className={`badge ${stageStateClass(state)}`}>{stageStateLabel(state)}</span></div><p className="muted">{note}</p></div>
}

function Metric({ label, value }: { label: string; value: string }) {
  return <div className="metric-card"><span className="muted small">{label}</span><strong>{value}</strong></div>
}

function UnknownPanel({ message }: { message: string }) {
  return <p className="unknown-panel" role="status">{message}</p>
}

function DiagnosticList({ title, values }: { title: string; values: string[] }) {
  return <section className="detail-card diagnostic-card"><h3>{title}</h3><ul className="compact-list">{values.map((value, index) => <li key={`${value}-${index}`}>{value}</li>)}</ul></section>
}

function FindingList({ findings }: { findings: Array<{ finding_id: string; evidence_id: string; rule_id: string; severity: string; title: string; message: string; assertion_level: string }> }) {
  return <ul className="finding-list">{findings.map((finding) => <li className="finding-item" key={finding.finding_id}>
    <div className="row row-between row-wrap"><strong>{finding.title}</strong><span className="badge badge-neutral">{finding.severity} · {finding.assertion_level}</span></div>
    <p>{finding.message}</p><p className="muted small">Rule: <span className="mono">{finding.rule_id}</span> · Finding: <span className="mono break-word">{finding.finding_id}</span> · Evidence: <span className="mono break-word">{finding.evidence_id}</span></p>
  </li>)}</ul>
}

function listOrUnknown(values?: string[] | null): string {
  return Array.isArray(values) ? values.length > 0 ? values.join(', ') : '无条目' : '未知'
}
