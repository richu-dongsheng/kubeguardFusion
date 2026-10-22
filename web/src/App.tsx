import { useRef, useState } from 'react'
import './App.css'
import { ApiError, createAnalysis, fetchProfile, pollAnalysis } from './api/client'
import type { AnalysisRunResponse, ProfileSkeleton, WorkloadSummary } from './api/types'
import { AgentAdvisoryPanel } from './components/AgentAdvisoryPanel'
import { ProfilePanel } from './components/ProfilePanel'
import { SourceHealthPanel } from './components/SourceHealthPanel'
import { WorkloadList } from './components/WorkloadList'
import {
  isCurrentWorkloadResponse,
  profileStateFromCompletedRun,
  workloadKey,
  type ProfileLoadState,
} from './profileRequestState'

type MainSection = 'workloads' | 'history' | 'ai' | 'settings'

const navigation: Array<{ id: MainSection; label: string }> = [
  { id: 'workloads', label: '工作负载' },
  { id: 'history', label: '分析历史' },
  { id: 'ai', label: 'AI 分析' },
  { id: 'settings', label: '设置' },
]

function isTerminal(status?: string): boolean {
  return status === 'SUCCEEDED' || status === 'PARTIAL' || status === 'FAILED' || status === 'INVALIDATED'
}

function App() {
  const [selected, setSelected] = useState<WorkloadSummary | undefined>()
  const [run, setRun] = useState<AnalysisRunResponse | undefined>()
  const [profile, setProfile] = useState<ProfileSkeleton | undefined>()
  const [analyzing, setAnalyzing] = useState(false)
  const [error, setError] = useState<string | undefined>()
  const [profileLoadState, setProfileLoadState] = useState<ProfileLoadState>('idle')
  const [profileLoadError, setProfileLoadError] = useState<string | undefined>()
  const [refreshToken, setRefreshToken] = useState(0)
  const [activeSection, setActiveSection] = useState<MainSection>('workloads')
  // BYOK and platform API authentication live only in React memory. A page
  // reload clears both values; neither is copied to browser storage.
  const [providerAPIKey, setProviderAPIKey] = useState('')
  const [agentToken, setAgentToken] = useState('')
  const profileRequest = useRef(0)
  const analysisRequest = useRef(0)
  const selectedKey = useRef<string | undefined>(undefined)

  const loadProfile = async (workload: WorkloadSummary) => {
    const requestID = ++profileRequest.current
    const requestKey = workloadKey(workload)
    setProfileLoadState('loading')
    setProfileLoadError(undefined)
    try {
      const loaded = await fetchProfile(workload.workload_ref)
      if (!isCurrentWorkloadResponse(requestID, profileRequest.current, requestKey, selectedKey.current)) return
      setProfile(loaded)
      setProfileLoadState('ready')
    } catch (err: unknown) {
      if (!isCurrentWorkloadResponse(requestID, profileRequest.current, requestKey, selectedKey.current)) return
      setProfile(undefined)
      if (err instanceof ApiError && err.status === 404) {
        setProfileLoadState('not-found')
      } else {
        setProfileLoadState('error')
        setProfileLoadError(err instanceof Error ? err.message : '无法读取 Workload Profile')
      }
    }
  }

  const handleSelect = (workload: WorkloadSummary) => {
    selectedKey.current = workloadKey(workload)
    analysisRequest.current += 1
    setSelected(workload)
    setRun(undefined)
    setProfile(undefined)
    setError(undefined)
    setAnalyzing(false)
    void loadProfile(workload)
  }

  const handleRefresh = () => {
    setRefreshToken((token) => token + 1)
    if (selected) void loadProfile(selected)
  }

  const handleAnalyze = async () => {
    if (!selected) return
    const analyzedWorkload = selected
    const analyzedKey = workloadKey(analyzedWorkload)
    const requestID = ++analysisRequest.current
    profileRequest.current += 1
    setAnalyzing(true)
    setError(undefined)
    setRun(undefined)
    setProfile(undefined)
    setProfileLoadState('loading')
    setProfileLoadError(undefined)

    try {
      const created = await createAnalysis(analyzedWorkload.workload_ref)
      if (isCurrentWorkloadResponse(requestID, analysisRequest.current, analyzedKey, selectedKey.current)) {
        setRun({
          analysis_run_id: created.analysis_run_id,
          run_type: 'FULL_ANALYSIS',
          workload_ref: created.workload_ref,
          status: created.status,
          started_at: created.started_at,
          stage_statuses: [],
        })
      }

      const finished = await pollAnalysis(created.analysis_run_id, (update) => {
        if (isCurrentWorkloadResponse(requestID, analysisRequest.current, analyzedKey, selectedKey.current)) setRun(update)
      })

      if (isCurrentWorkloadResponse(requestID, analysisRequest.current, analyzedKey, selectedKey.current)) {
        setRun(finished)
        const completedProfile = profileStateFromCompletedRun(finished.profile)
        setProfile(completedProfile.profile)
        setProfileLoadState(completedProfile.state)
        if (finished.status === 'FAILED') setError(finished.failure_reason ?? '分析失败')
      }
      setRefreshToken((token) => token + 1)
    } catch (err: unknown) {
      if (isCurrentWorkloadResponse(requestID, analysisRequest.current, analyzedKey, selectedKey.current)) {
        setProfileLoadState('error')
        setError(err instanceof Error ? err.message : '分析请求失败')
      }
    } finally {
      if (isCurrentWorkloadResponse(requestID, analysisRequest.current, analyzedKey, selectedKey.current)) setAnalyzing(false)
    }
  }

  const runStatus = run?.status ?? profile?.run_status
  const currentRunID = run && isTerminal(run.status) ? run.analysis_run_id : profile?.analysis_run_id

  return (
    <main className="app product-console">
      <header className="app-header console-header">
        <div className="brand-lockup">
          <div className="brand-mark" aria-hidden="true">KG</div>
          <div><h1>KubeGuard Fusion</h1><p className="muted">Kubernetes 全生命周期安全控制台</p></div>
        </div>
        <div className="system-status"><span className="status-dot" />只读安全分析 · AI 建议需人工确认</div>
      </header>

      <nav className="primary-navigation" aria-label="主导航">
        {navigation.map((item) => <button
          key={item.id}
          type="button"
          className="nav-button"
          aria-current={activeSection === item.id ? 'page' : undefined}
          onClick={() => setActiveSection(item.id)}
        >{item.label}{item.id === 'ai' && <span className="nav-status">AI</span>}</button>)}
      </nav>

      <div className="console-layout">
        <aside className="console-sidebar">
          <WorkloadList selected={selected?.workload_ref} onSelect={handleSelect} refreshToken={refreshToken} />
          <SourceHealthPanel sourceHealth={profile?.source_health} />
        </aside>

        <section className="console-main" aria-live="polite">
          {activeSection === 'workloads' && (selected ? <ProfilePanel
            key={workloadKey(selected)}
            workload={selected}
            run={run}
            profile={profile}
            profileLoadState={profileLoadState}
            profileLoadError={profileLoadError}
            analyzing={analyzing}
            error={error}
            onAnalyze={handleAnalyze}
            onRefresh={handleRefresh}
          /> : <section className="welcome-panel panel">
            <p className="eyebrow">READ-ONLY KUBERNETES SECURITY</p>
            <h2>工作负载安全总览</h2>
            <p>从左侧选择 Workload，查看 Q1–Q5 可信扫描、覆盖状态与统一风险结论。</p>
            <p className="muted">没有历史结果、阶段失败或覆盖未知时，平台会明确显示 UNKNOWN；未知不代表安全。</p>
          </section>)}

          {activeSection === 'history' && <HistoryPanel selected={selected} run={run} profile={profile} loadState={profileLoadState} />}

          <section className="panel ai-workspace" hidden={activeSection !== 'ai'}>
            <AgentAdvisoryPanel
              key={`${selected ? workloadKey(selected) : 'no-workload'}:${currentRunID ?? 'no-run'}`}
              analysisRunId={currentRunID}
              analysisRunStatus={runStatus}
              hasWorkload={Boolean(selected)}
              agentToken={agentToken}
              providerAPIKey={providerAPIKey}
              onOpenSettings={() => setActiveSection('settings')}
            />
          </section>

          {activeSection === 'settings' && <SettingsPanel
            agentToken={agentToken}
            providerAPIKey={providerAPIKey}
            onAgentTokenChange={setAgentToken}
            onProviderAPIKeyChange={setProviderAPIKey}
            onClear={() => { setAgentToken(''); setProviderAPIKey('') }}
          />}
        </section>
      </div>

      <footer className="app-footer muted small">
        <p>权威风险与 Gate 状态由平台确定性分析产生。AI 文本未经事实审核；任何真实 Kubernetes 写操作仍受独立 Policy Gateway 授权。</p>
        {runStatus && <p>当前 AnalysisRun：{runStatus}</p>}
      </footer>
    </main>
  )
}

export function HistoryPanel({
  selected,
  run,
  profile,
  loadState,
}: {
  selected?: WorkloadSummary
  run?: AnalysisRunResponse
  profile?: ProfileSkeleton
  loadState: ProfileLoadState
}) {
  const id = run?.analysis_run_id ?? profile?.analysis_run_id
  const status = run?.status ?? profile?.run_status
  const profileMatchesRun = !run?.analysis_run_id || run.analysis_run_id === profile?.analysis_run_id
  const stages = profileMatchesRun && Array.isArray(profile?.stage_analysis) ? profile.stage_analysis : []
  const q5 = profileMatchesRun ? profile?.q5_risk : undefined
  const historyReferenceScore = q5?.reference_score
  const showHistoryReferenceScore = Boolean(
    historyReferenceScore && q5?.authoritative === false && (status === 'PARTIAL' || status === 'SUCCEEDED'),
  )
  const stageSummaries = Array.isArray(q5?.stage_summaries) ? q5.stage_summaries : []
  const blockers = Array.isArray(q5?.blockers) ? q5.blockers : []
  const referenceDrivers = showHistoryReferenceScore && Array.isArray(historyReferenceScore?.driver_refs)
    ? historyReferenceScore.driver_refs
    : []
  const findingCount = stageSummaries.reduce((sum, stage) => sum + (Number.isFinite(stage.finding_count) ? stage.finding_count : 0), 0)
  if (!selected) return <section className="panel"><h2>分析历史</h2><p className="muted">请先选择 Workload。</p></section>
  return <section className="panel history-panel">
    <p className="eyebrow">ANALYSIS HISTORY</p><h2>{selected.workload_ref.namespace}/{selected.workload_ref.name}</h2>
    <p className="muted">当前后端 Profile 接口提供每个 Workload 的最新快照；未提供历史运行列表。本页只展示当前运行或最新快照，不会合成历史记录。</p>
    {loadState === 'loading' && <p role="status">正在读取最新快照…</p>}
    {loadState === 'not-found' && !run && <p className="warn-text">没有历史 AnalysisRun Profile。此状态不表示 Workload 安全。</p>}
    {loadState === 'error' && <p className="error-text">最新 Profile 读取失败。</p>}
    {id ? <>
      <div className="history-run-card"><span className="muted small">最新已知 AnalysisRun</span><strong className="mono break-word">{id}</strong><span className={`badge ${status === 'FAILED' ? 'badge-bad' : status === 'PARTIAL' ? 'badge-warn' : 'badge-neutral'}`}>{status === 'PARTIAL' ? '分析部分完成（PARTIAL）' : status ?? 'UNKNOWN'}</span></div>
      {run?.failure_reason || profile?.failure_reason ? <p className="error-text">失败原因：{run?.failure_reason ?? profile?.failure_reason}</p> : null}
      {status === 'FAILED' ? <section className="history-risk-summary"><strong>分析失败</strong><span>本次未生成可展示的参考风险评分。</span></section>
        : q5?.authoritative && q5.decision ? <section className="history-risk-summary"><strong>权威风险结论</strong><span>{q5.decision.unified_risk_level} · {q5.decision.priority_score}/100</span></section>
        : showHistoryReferenceScore && historyReferenceScore ? <section className="history-risk-summary history-reference-summary"><strong>已分析事实风险评分 · 非权威参考</strong><span>{historyReferenceScore.score}/100 · {historyReferenceScore.risk_level}</span><p>基于当前快照中符合资格的 Finding/Incident；不代表工作负载完整安全结论。</p></section>
        : <section className="history-risk-summary"><strong>风险评分</strong><span>{q5?.evaluated ? '当前证据不足以形成参考评分。' : 'Q5 评估未完成，未生成参考评分。'}</span></section>}
      {referenceDrivers.length > 0 && <section className="history-driver-refs"><strong>参考分最高分依据</strong><ul className="compact-list">{referenceDrivers.map((ref) => <li key={`${ref.type}-${ref.id}`}><span className="mono break-word">{ref.type} · {ref.id}</span></li>)}</ul></section>}
      {blockers.length > 0 && <section className="history-blockers"><strong>权威决策受阻原因</strong><ul className="compact-list">{blockers.slice(0, 5).map((blocker, index) => <li key={`${blocker.code}-${blocker.stage}-${index}`}><span className="mono">{blocker.code}</span>{blocker.stage ? ` · ${blocker.stage}` : ''}<p>{blocker.detail}</p></li>)}</ul></section>}
      <p className="muted small">Finding 与 Evidence 的完整详情可在对应 Q1–Q4 阶段页查看；此处仅显示最新快照摘要。</p>
      {stageSummaries.length > 0 && <>
        <p className="muted small">当前快照包含 {findingCount} 条阶段 Finding 记录；阶段执行状态与覆盖范围分别展示。</p>
        <div className="table-scroll"><table className="table history-coverage-table"><thead><tr><th>阶段</th><th>执行</th><th>覆盖</th><th>Finding</th><th>Incident</th></tr></thead><tbody>
          {stageSummaries.map((stage) => <tr key={stage.stage}><td>{stage.stage}</td><td>{stage.status}</td><td>{stage.complete_coverage ? '完整' : '不完整 / 未知'}</td><td>{stage.finding_count}</td><td>{stage.incident_count ?? '未知'}</td></tr>)}
        </tbody></table></div>
      </>}
      {stages.length > 0 ? <div className="stage-grid">{stages.map((stage) => <article className="stage-card" key={stage.stage}><strong>{stage.stage} · {stage.label}</strong><div className="stage-state">{stage.state}</div>{stage.note && <p className="muted small">{stage.note}</p>}</article>)}</div> : <p className="warn-text">阶段详情未返回，覆盖状态未知。</p>}
    </> : <p className="muted">尚无可显示的 AnalysisRun。</p>}
  </section>
}

function SettingsPanel({
  agentToken,
  providerAPIKey,
  onAgentTokenChange,
  onProviderAPIKeyChange,
  onClear,
}: {
  agentToken: string
  providerAPIKey: string
  onAgentTokenChange: (value: string) => void
  onProviderAPIKeyChange: (value: string) => void
  onClear: () => void
}) {
  return <section className="panel settings-panel">
    <p className="eyebrow">APPLICATION SETTINGS</p><h2>设置 · AI 模型接入</h2>
    <p className="muted">密钥仅保存在当前页面会话的 React 内存状态，不写入 localStorage、sessionStorage、SQLite 或日志。刷新页面或关闭页面后需要重新输入。</p>
    <section className="settings-card">
      <div className="row row-between row-wrap"><div><h3>模型提供方</h3><p className="muted">AI 模型 API Key（当前支持 DeepSeek）</p></div><span className="badge badge-ok">DeepSeek · 可用</span></div>
      <label htmlFor="provider-api-key">AI 模型 API Key（当前支持 DeepSeek）</label>
      <input id="provider-api-key" type="password" autoComplete="new-password" spellCheck={false} value={providerAPIKey} onChange={(event) => onProviderAPIKeyChange(event.target.value)} placeholder="粘贴模型提供方 API Key" />
      <p className="muted small">OpenAI、Claude、Gemini 当前暂未适配。服务端仍使用既有 HTTPS 与 Provider URL 域名白名单。</p>
    </section>
    <section className="settings-card">
      <h3>平台会话认证</h3>
      <p className="muted">Agent API Token 用于平台接口身份认证，不是每次分析的业务参数。比赛版使用应用级内存会话复用；这不是独立用户登录或会话交换服务。</p>
      <label htmlFor="agent-session-token">平台 Agent API Token</label>
      <input id="agent-session-token" type="password" autoComplete="off" spellCheck={false} value={agentToken} onChange={(event) => onAgentTokenChange(event.target.value)} placeholder="输入由平台安全配置的 Token" />
    </section>
    <div className="row row-wrap"><span className={`badge ${providerAPIKey.trim() && agentToken.trim() ? 'badge-ok' : 'badge-neutral'}`}>{providerAPIKey.trim() && agentToken.trim() ? '本会话凭据已配置' : '本会话凭据未完整配置'}</span><button type="button" className="secondary" onClick={onClear}>清除本会话凭据</button></div>
  </section>
}

export default App
