import { useEffect, useMemo, useRef, useState } from 'react'
import './App.css'
import { ApiError, createAnalysis, fetchAnalysisRunHistory, fetchHealth, fetchProfile, isTerminalRunStatus, pollAnalysis } from './api/client'
import type { AnalysisRunHistoryItem, AnalysisRunHistoryResponse, AnalysisRunResponse, HealthResponse, ProfileSkeleton, WorkloadSummary } from './api/types'
import { AgentAdvisoryPanel } from './components/AgentAdvisoryPanel'
import { ConnectionSettings } from './components/ConnectionSettings'
import { ProfilePanel } from './components/ProfilePanel'
import { ReplayCases } from './components/ReplayCases'
import { SourceHealthPanel } from './components/SourceHealthPanel'
import { WorkloadList } from './components/WorkloadList'
import {
  isCurrentWorkloadResponse,
  profileStateFromCompletedRun,
  workloadKey,
  type ProfileLoadState,
} from './profileRequestState'

type MainSection = 'cases' | 'workloads' | 'history' | 'ai' | 'settings'

const navigation: Array<{ id: MainSection; label: string }> = [
  { id: 'cases', label: '实验案例' },
  { id: 'workloads', label: '工作负载' },
  { id: 'history', label: '分析历史' },
  { id: 'ai', label: 'AI 分析' },
  { id: 'settings', label: '设置' },
]

function App() {
  const [selected, setSelected] = useState<WorkloadSummary | undefined>()
  const [run, setRun] = useState<AnalysisRunResponse | undefined>()
  const [profile, setProfile] = useState<ProfileSkeleton | undefined>()
  const [activeAnalysisKey, setActiveAnalysisKey] = useState<string>()
  const analyzing = activeAnalysisKey !== undefined && activeAnalysisKey === (selected && workloadKey(selected))
  const otherAnalysisRunning = activeAnalysisKey !== undefined && !analyzing
  const [error, setError] = useState<string | undefined>()
  const [profileLoadState, setProfileLoadState] = useState<ProfileLoadState>('idle')
  const [profileLoadError, setProfileLoadError] = useState<string | undefined>()
  const [refreshToken, setRefreshToken] = useState(0)
  const [chosenSection, setActiveSection] = useState<MainSection>()
  const [health, setHealth] = useState<HealthResponse>()
  const [useArchive, setUseArchive] = useState(false)
  const mode = health && (health.mode ?? 'LIVE')
  const connectionManagement = health?.connection_management === true &&
    (!health.live_address || health.live_address === window.location.origin)
  const replay = mode === 'REPLAY'
  const live = mode === 'LIVE'
  const archive = live && health?.archive_available === true && useArchive
  const readOnly = replay || archive
  const activeSection = chosenSection ?? (replay ? 'cases' : 'workloads')
  const [agentSnapshot, setAgentSnapshot] = useState<{ id?: string; status: string }>()
  // The user-supplied Provider key lives only in React memory and is cleared
  // on reload. Platform authentication stays server-side / same-origin.
  const [providerAPIKey, setProviderAPIKey] = useState('')
  const profileRequest = useRef(0)
  const analysisRequest = useRef(0)
  const selectedKey = useRef<string | undefined>(undefined)
  // 分析启动的同步互斥：React 状态更新前连点两次也不会创建两个 AnalysisRun。
  const analysisStarting = useRef(false)
  const lastConnection = useRef<string | undefined>(undefined)
  const localSwitch = useRef(false)

  useEffect(() => {
    let active = true
    let timer: ReturnType<typeof setTimeout>
    async function readMode() {
      try {
        const health = await fetchHealth()
        if (!active) return
        const version = health.connection?.config_version ?? ''
        if (!localSwitch.current && lastConnection.current !== undefined && lastConnection.current !== version) {
          window.location.reload()
          return
        }
        if (lastConnection.current === undefined && health.archive_available) {
          setUseArchive(health.read_plane !== 'AVAILABLE')
        }
        if (!localSwitch.current) lastConnection.current = version
        setHealth(health)
        if (!health.connection_management) return
      } catch {
        if (!active || lastConnection.current === undefined) return
      }
      timer = setTimeout(readMode, 2500)
    }
    void readMode()
    return () => { active = false; clearTimeout(timer) }
  }, [refreshToken])

  const loadProfile = async (workload: WorkloadSummary) => {
    const requestID = ++profileRequest.current
    const requestKey = workloadKey(workload)
    setProfileLoadState('loading')
    setProfileLoadError(undefined)
    try {
      const loaded = await fetchProfile({ ...workload.workload_ref, uid: workload.uid || workload.workload_ref.uid }, undefined, archive)
      if (!isCurrentWorkloadResponse(requestID, profileRequest.current, requestKey, selectedKey.current)) return
      // A latest-Profile refresh may return a newer Run created elsewhere.
      // Its status and ID must replace any completed local analysis state.
      setRun(undefined)
      setError(undefined)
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
    setAgentSnapshot(undefined)
    setProfile(undefined)
    setError(undefined)
    void loadProfile(workload)
  }

  const handleRefresh = () => {
    setRefreshToken((token) => token + 1)
    if (selected) void loadProfile(selected)
  }

  const selectSource = (nextArchive: boolean) => {
    if (nextArchive === useArchive) return
    profileRequest.current += 1
    analysisRequest.current += 1
    selectedKey.current = undefined
    setSelected(undefined)
    setRun(undefined)
    setProfile(undefined)
    setProfileLoadState('idle')
    setProfileLoadError(undefined)
    setAgentSnapshot(undefined)
    setError(undefined)
    setUseArchive(nextArchive)
    setActiveSection('workloads')
  }

  const handleAnalyze = async () => {
    if (!live || archive || !selected || analysisStarting.current) return
    analysisStarting.current = true
    const analyzedWorkload = selected
    const analyzedKey = workloadKey(analyzedWorkload)
    const requestID = ++analysisRequest.current
    profileRequest.current += 1
    setActiveAnalysisKey(analyzedKey)
    setError(undefined)
    setRun(undefined)
    setAgentSnapshot(undefined)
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
      analysisStarting.current = false
      setActiveAnalysisKey(undefined)
    }
  }

  const runStatus = run?.status ?? profile?.run_status
  // 终态判定统一走 canonical 实现（与后端 IsTerminal 对齐），不在此处重复枚举。
  const currentRunID = run && isTerminalRunStatus(run.status) ? run.analysis_run_id : profile?.analysis_run_id
  // An unavailable selected historical snapshot must not fall back to latest.
  const agentRunID = agentSnapshot ? agentSnapshot.id : currentRunID
  const agentRunStatus = agentSnapshot?.status ?? runStatus

  return (
    <main className="app product-console">
      <header className="app-header console-header">
        <div className="brand-lockup">
          <div className="brand-mark" aria-hidden="true">KG</div>
          <div><h1>KubeGuard Fusion</h1><p className="muted">Kubernetes 全生命周期安全控制台</p></div>
        </div>
        <div>
          <div className="system-status"><span className="status-dot" />{replay ? 'Replay Mode · 历史回放 · 非实时集群状态' : archive ? '历史归档 · 只读快照' : live ? 'Live Mode · 只读安全分析' : '正在识别运行模式'}</div>
          {health && <div className="muted small" title={health.revision}>版本 {health.version || '旧版'} · Build ID {health.revision?.slice(0, 12) || '未报告'}</div>}
        </div>
      </header>
      {live && !connectionManagement && window.location.port === '5173' &&
        <p className="panel">当前是开发工作台。双击新版运行包内的「启动 Live.cmd」管理集群，或
          <a href="http://127.0.0.1:18087/" rel="noreferrer">切换到已启动的 Live 工作台</a>。
        </p>}

      <nav className="primary-navigation" aria-label="主导航">
        {navigation.filter((item) => item.id === 'cases' ? replay : live || (item.id !== 'ai' && item.id !== 'settings')).map((item) => <button
          key={item.id}
          type="button"
          className="nav-button"
          aria-current={activeSection === item.id ? 'page' : undefined}
          onClick={() => {
            // These pages open with the latest Profile; do not retain a
            // historical Agent binding after its HistoryPanel has unmounted.
            if (item.id === 'workloads' || item.id === 'history') setAgentSnapshot(undefined)
            setActiveSection(item.id)
          }}
        >{item.label}{item.id === 'ai' && <span className="nav-status">AI</span>}</button>)}
      </nav>

      {live && health?.archive_available && <div className="row row-wrap" role="group" aria-label="工作台数据来源">
        <button type="button" className="secondary" aria-pressed={archive} onClick={() => selectSource(true)}>历史归档</button>
        <button type="button" className="secondary" aria-pressed={!archive} onClick={() => selectSource(false)}>实时集群</button>
        {archive && <button type="button" className="secondary" onClick={() => setActiveSection('cases')}>查看实验案例与审计</button>}
      </div>}

      <div className={activeSection === 'cases' ? 'replay-layout' : 'console-layout'}>
        {activeSection !== 'cases' && <aside className="console-sidebar">
          <WorkloadList
            key={archive ? 'archive' : 'primary'}
            selected={selected ? { ...selected.workload_ref, uid: selected.uid || selected.workload_ref.uid } : undefined}
            onSelect={handleSelect}
            refreshToken={refreshToken}
            replay={readOnly}
            archive={archive}
            unconfigured={live && !archive && connectionManagement && health?.read_plane_configured === false}
            onOpenSettings={live ? () => setActiveSection('settings') : undefined}
          />
          {activeSection !== 'history' && <SourceHealthPanel sourceHealth={profile?.source_health} refreshToken={refreshToken} archive={archive} />}
        </aside>}

        <section className="console-main" aria-live="polite">
          {activeSection === 'cases' && <ReplayCases archive={archive} />}
          {activeSection === 'workloads' && (selected ? <ProfilePanel
            key={workloadKey(selected)}
            workload={selected}
            run={run}
            profile={profile}
            profileLoadState={profileLoadState}
            profileLoadError={profileLoadError}
            analyzing={analyzing}
            otherAnalysisRunning={otherAnalysisRunning}
            error={error}
            onAnalyze={live && !archive ? handleAnalyze : undefined}
            historical={readOnly && profile ? { startedAt: profile.started_at, analysisRunID: profile.analysis_run_id } : undefined}
            onRefresh={handleRefresh}
          /> : <section className="welcome-panel panel">
            <p className="eyebrow">READ-ONLY KUBERNETES SECURITY</p>
            <h2>工作负载安全总览</h2>
            <p>从左侧选择 Workload，查看 Q1–Q5 可信扫描、覆盖状态与统一风险结论。</p>
            <p className="muted">没有历史结果、阶段失败或覆盖未知时，平台会明确显示 UNKNOWN；未知不代表安全。</p>
          </section>)}

          {activeSection === 'history' && <HistoryPanel
            key={`${archive ? 'archive' : 'primary'}:${selected ? workloadKey(selected) : 'no-workload'}`}
            archive={archive}
            readOnly={readOnly}
            selected={selected}
            run={run}
            profile={profile}
            loadState={profileLoadState}
            profileLoadError={profileLoadError}
            analyzing={analyzing}
            otherAnalysisRunning={otherAnalysisRunning}
            error={error}
            onAnalyze={live && !archive ? handleAnalyze : undefined}
            onRefresh={handleRefresh}
            onHistorySelectionChange={(item) => setAgentSnapshot(item ? {
              id: item.snapshot_available ? item.analysis_run_id : undefined,
              status: item.status,
            } : undefined)}
            onAnalyzeSnapshot={live && !archive ? (snapshot) => {
              setAgentSnapshot({ id: snapshot.analysis_run_id, status: snapshot.run_status })
              setActiveSection('ai')
            } : undefined}
          />}

          {live && archive && activeSection === 'ai' && <section className="panel">
            <h2>历史 AI 分析</h2>
            <p>可查看归档的 Agent 回答、引用及对应的 AnalysisRun。</p>
            <ReplayCases archive onlyAgent />
          </section>}
          {live && !archive && <section className="panel ai-workspace" hidden={activeSection !== 'ai'}>
            <AgentAdvisoryPanel
              key={`${selected ? workloadKey(selected) : 'no-workload'}:${agentRunID ?? 'no-run'}`}
              analysisRunId={agentRunID}
              analysisRunStatus={agentRunStatus}
              hasWorkload={Boolean(selected)}
              providerAPIKey={providerAPIKey}
              onOpenSettings={() => setActiveSection('settings')}
            />
            {agentSnapshot && <button type="button" className="secondary" onClick={() => setAgentSnapshot(undefined)}>改用当前最新快照</button>}
          </section>}

          {live && activeSection === 'settings' && <SettingsPanel
            localSwitch={localSwitch}
            connectionManagement={connectionManagement}
            agentAvailable={health?.agent === 'AVAILABLE'}
            providerAPIKey={providerAPIKey}
            onProviderAPIKeyChange={setProviderAPIKey}
            onClear={() => setProviderAPIKey('')}
          />}
        </section>
      </div>

      <footer className="app-footer muted small">
        <p>权威风险与 Gate 状态由平台确定性分析产生。AI 文本未经事实审核；任何真实 Kubernetes 写操作仍受独立 Policy Gateway 授权。</p>
        {activeSection === 'history'
          ? <p>历史视图只读取已持久化快照，不触发 Kubernetes 采集或写入。</p>
          : runStatus && <p>当前 AnalysisRun：{runStatus}</p>}
      </footer>
    </main>
  )
}

export function HistoryPanel({
  selected,
  archive = false,
  readOnly = false,
  run,
  profile,
  loadState,
  profileLoadError,
  analyzing = false,
  otherAnalysisRunning = false,
  error,
  onAnalyze,
  onRefresh = () => {},
  onAnalyzeSnapshot,
  onHistorySelectionChange,
}: {
  selected?: WorkloadSummary
  archive?: boolean
  readOnly?: boolean
  run?: AnalysisRunResponse
  profile?: ProfileSkeleton
  loadState: ProfileLoadState
  profileLoadError?: string
  analyzing?: boolean
  otherAnalysisRunning?: boolean
  error?: string
  onAnalyze?: () => void
  onRefresh?: () => void
  onAnalyzeSnapshot?: (snapshot: ProfileSkeleton) => void
  onHistorySelectionChange?: (item?: AnalysisRunHistoryItem) => void
}) {
  const [search, setSearch] = useState('')
  const [page, setPage] = useState(1)
  const [historyData, setHistoryData] = useState<{ key: string; data: AnalysisRunHistoryResponse }>()
  const [historyError, setHistoryError] = useState<{ key: string; message: string }>()
  const [historyLoadedKey, setHistoryLoadedKey] = useState<string>()
  const [selectedHistory, setSelectedHistory] = useState<AnalysisRunHistoryItem>()
  const [historicalProfile, setHistoricalProfile] = useState<ProfileSkeleton>()
  const [historicalLoadState, setHistoricalLoadState] = useState<ProfileLoadState>('idle')
  const [historicalError, setHistoricalError] = useState<string>()
  const [view, setView] = useState<'latest' | 'historical'>('latest')
  const historyDetailRequest = useRef(0)
  const historyRef = useMemo(() => selected ? {
    ...selected.workload_ref,
    uid: selected.uid || selected.workload_ref.uid,
  } : undefined, [selected])
  const workloadIdentity = historyRef ? JSON.stringify([
    historyRef.cluster, historyRef.namespace, historyRef.kind, historyRef.name, historyRef.uid || '',
  ]) : ''
  const prefix = search.trim()
  const historyRequestKey = `${workloadIdentity}|${prefix}|${page}`
  const currentHistory = historyData?.key === historyRequestKey ? historyData.data : undefined
  const currentHistoryError = historyError?.key === historyRequestKey ? historyError.message : undefined
  const historyLoading = Boolean(historyRef?.uid) && historyLoadedKey !== historyRequestKey && !currentHistoryError

  useEffect(() => {
    if (!historyRef?.uid) return
    let cancelled = false
    const timer = window.setTimeout(() => {
      fetchAnalysisRunHistory(historyRef, { runIDPrefix: prefix, page, pageSize: 10 }, archive)
        .then((response) => {
          if (cancelled) return
          const lastPage = Math.max(1, Math.ceil(response.total_count / 10))
          if (page > lastPage) {
            setPage(lastPage)
            return
          }
          setHistoryData({ key: historyRequestKey, data: response })
          setHistoryError(undefined)
          setHistoryLoadedKey(historyRequestKey)
        })
        .catch((err: unknown) => {
          if (cancelled) return
          setHistoryError({ key: historyRequestKey, message: err instanceof Error ? err.message : '无法读取 AnalysisRun 历史' })
          setHistoryLoadedKey(historyRequestKey)
        })
    }, 180)
    return () => {
      cancelled = true
      window.clearTimeout(timer)
    }
  }, [historyRef, historyRequestKey, prefix, page, archive])

  const selectHistory = async (item: AnalysisRunHistoryItem) => {
    const requestID = ++historyDetailRequest.current
    setSelectedHistory(item)
    onHistorySelectionChange?.(item)
    setHistoricalProfile(undefined)
    setHistoricalError(undefined)
    setView('historical')
    if (!item.snapshot_available || !historyRef?.uid) {
      setHistoricalLoadState('not-found')
      return
    }
    setHistoricalLoadState('loading')
    try {
      const loaded = await fetchProfile(historyRef, item.analysis_run_id, archive)
      const loadedUID = loaded.analysis_basis?.workload_uid || loaded.profile.workload_ref.uid
      if (loaded.analysis_run_id !== item.analysis_run_id || loaded.profile.workload_ref.cluster !== historyRef.cluster ||
        loaded.profile.workload_ref.namespace !== historyRef.namespace || loaded.profile.workload_ref.kind !== historyRef.kind ||
        loaded.profile.workload_ref.name !== historyRef.name || loadedUID !== historyRef.uid) {
        throw new Error('历史 Profile 身份与所选 Workload 不一致')
      }
      if (requestID !== historyDetailRequest.current) return
      setHistoricalProfile(loaded)
      setHistoricalLoadState('ready')
    } catch (err: unknown) {
      if (requestID !== historyDetailRequest.current) return
      if (err instanceof ApiError && err.status === 404) {
        setHistoricalLoadState('not-found')
      } else {
        setHistoricalLoadState('error')
        setHistoricalError(err instanceof Error ? err.message : '无法读取历史 Profile')
      }
    }
  }

  const showLatest = () => {
    onHistorySelectionChange?.(undefined)
    historyDetailRequest.current += 1
    setView('latest')
    setSelectedHistory(undefined)
    setHistoricalProfile(undefined)
    setHistoricalLoadState('idle')
    setHistoricalError(undefined)
  }

  const clearSearch = (value: string) => {
    onHistorySelectionChange?.(undefined)
    setSearch(value)
    setPage(1)
    historyDetailRequest.current += 1
    setSelectedHistory(undefined)
    setHistoricalProfile(undefined)
    setHistoricalLoadState('idle')
    setHistoricalError(undefined)
    setView('latest')
  }

  const currentPage = currentHistory?.page ?? page
  const pageCount = Math.max(1, Math.ceil((currentHistory?.total_count ?? 0) / 10))
  const selectedRun = selectedHistory ? {
    analysis_run_id: selectedHistory.analysis_run_id,
    run_type: selectedHistory.run_type,
    workload_ref: selectedHistory.workload_ref,
    status: selectedHistory.status,
    started_at: selectedHistory.started_at,
    completed_at: selectedHistory.completed_at,
    failure_reason: selectedHistory.failure_reason,
    stage_statuses: selectedHistory.stage_statuses,
  } satisfies AnalysisRunResponse : undefined
  const selectedProfileUID = profile?.analysis_basis?.workload_uid || profile?.profile.workload_ref.uid
  const latestRunMatches = !run || Boolean(historyRef && run.workload_ref.cluster === historyRef.cluster &&
    run.workload_ref.namespace === historyRef.namespace && run.workload_ref.kind === historyRef.kind &&
    run.workload_ref.name === historyRef.name && (!historyRef.uid || !run.workload_ref.uid || run.workload_ref.uid === historyRef.uid))
  const latestProfile = profile && historyRef && (!run || !latestRunMatches || run.analysis_run_id === profile.analysis_run_id) &&
    profile.profile.workload_ref.cluster === historyRef.cluster && profile.profile.workload_ref.namespace === historyRef.namespace &&
    profile.profile.workload_ref.kind === historyRef.kind && profile.profile.workload_ref.name === historyRef.name &&
    (!historyRef.uid || selectedProfileUID === historyRef.uid) ? profile : undefined

  if (!selected) return <section className="panel"><h2>分析历史</h2><p className="muted">请先选择 Workload。</p></section>
  return <section className="history-page">
    <p className="eyebrow">ANALYSIS HISTORY</p><h2>{selected.workload_ref.namespace}/{selected.workload_ref.name}</h2>
    <p className="muted small">身份：{historyRef?.cluster} · {historyRef?.kind} · UID {historyRef?.uid || '未知'}</p>
    <p className="muted small">历史只包含持久化身份可与当前 UID 核对的 AnalysisRun；缺少快照的旧记录会明确标记，不会用当前结果补齐。</p>

    <section className="history-list-section" aria-label="AnalysisRun 历史列表">
      <label className="history-search">
        <span className="muted small">按 Run ID 精确或前缀搜索</span>
        <input type="search" aria-label="搜索 AnalysisRun ID" value={search} onChange={(event) => clearSearch(event.target.value)} placeholder="输入 Run ID" />
      </label>
      {!historyRef?.uid && <p className="warn-text">当前 Workload 未提供 UID，无法安全隔离其 AnalysisRun 历史。</p>}
      {historyLoading && <p className="muted" role="status">正在读取历史 AnalysisRun…</p>}
      {currentHistoryError && <p className="error-text" role="alert">AnalysisRun 历史读取失败：{currentHistoryError}</p>}
      {historyRef?.uid && currentHistory && <>
        <div className="row row-between row-wrap history-results-meta">
          <span className="muted small">共 {currentHistory.total_count} 条记录</span>
          <span className="muted small">第 {currentPage} / {pageCount} 页</span>
        </div>
        {currentHistory.items.length === 0 ? <p className="muted">没有符合条件的 AnalysisRun 历史记录。</p> : <ul className="analysis-history-list">
          {currentHistory.items.map((item) => {
            const active = view === 'historical' && selectedHistory?.analysis_run_id === item.analysis_run_id
            const stageSummary = item.stage_statuses?.length
              ? item.stage_statuses.map((stage) => `${stage.stage} ${stage.status}`).join(' · ')
              : '未保存阶段摘要'
            return <li key={item.analysis_run_id}>
              <button type="button" className={active ? 'analysis-history-item selected' : 'analysis-history-item'} onClick={() => void selectHistory(item)} aria-pressed={active}>
                <span className="analysis-history-item-top"><strong className="mono break-word">{item.analysis_run_id}</strong><span className={`badge ${item.status === 'FAILED' ? 'badge-bad' : item.status === 'PARTIAL' || item.status === 'INVALIDATED' ? 'badge-warn' : 'badge-neutral'}`}>{historyStatusLabel(item.status)}</span></span>
                <span className="muted small">{formatHistoryTime(item.started_at)} · {stageSummary}</span>
                <span className={item.snapshot_available ? 'history-snapshot-state available' : 'history-snapshot-state unavailable'}>{item.snapshot_available ? '历史 Profile 快照已保存' : '历史 Profile 快照不存在'}</span>
              </button>
            </li>
          })}
        </ul>}
        <div className="row row-between history-pager" aria-label="AnalysisRun 历史分页">
          <button type="button" className="secondary" onClick={() => setPage((value) => Math.max(1, value - 1))} disabled={currentPage <= 1 || historyLoading}>上一页</button>
          <span className="muted small">{currentPage} / {pageCount}</span>
          <button type="button" className="secondary" onClick={() => setPage((value) => Math.min(pageCount, value + 1))} disabled={currentPage >= pageCount || historyLoading}>下一页</button>
        </div>
      </>}
    </section>

    <section className="history-detail-section" aria-label="AnalysisRun 历史详情">
      <div className="row row-between row-wrap">
        <h3>{view === 'historical' ? '所选历史快照' : readOnly ? '归档内最新 Profile' : '当前最新 Profile'}</h3>
        {view === 'historical' && historicalLoadState === 'ready' && historicalProfile && onAnalyzeSnapshot &&
          <button type="button" onClick={() => onAnalyzeSnapshot(historicalProfile)}>用此历史快照进行 AI 分析</button>}
        {view === 'historical' && <button type="button" className="secondary" onClick={showLatest}>{readOnly ? '返回归档内最新 Profile' : '返回当前最新 Profile'}</button>}
      </div>
      {view === 'historical' && selectedHistory ? <ProfilePanel
        key={`historical:${selectedHistory.analysis_run_id}`}
        workload={selected}
        run={selectedRun}
        profile={historicalProfile}
        profileLoadState={historicalLoadState}
        profileLoadError={historicalError}
        analyzing={false}
        error={undefined}
        onAnalyze={() => {}}
        onRefresh={() => {}}
        historical={{ startedAt: selectedHistory.started_at, analysisRunID: selectedHistory.analysis_run_id }}
      /> : view === 'latest' ? <ProfilePanel
        key={`latest:${latestProfile?.analysis_run_id ?? 'empty'}`}
        workload={selected}
        run={latestRunMatches ? run : undefined}
        profile={latestProfile}
        profileLoadState={loadState}
        profileLoadError={profileLoadError}
        analyzing={analyzing}
        otherAnalysisRunning={otherAnalysisRunning}
        error={error}
        onAnalyze={onAnalyze}
        onRefresh={onRefresh}
        historical={readOnly && latestProfile ? { startedAt: latestProfile.started_at, analysisRunID: latestProfile.analysis_run_id } : undefined}
      /> : <p className="muted">请选择一条历史 AnalysisRun。</p>}
    </section>
  </section>
}

function historyStatusLabel(status?: string): string {
  switch (status) {
    case 'PARTIAL': return '分析部分完成（PARTIAL）'
    case 'FAILED': return '分析失败（FAILED）'
    case 'SUCCEEDED': return '分析已完成（SUCCEEDED）'
    case 'INVALIDATED': return '结果已失效（INVALIDATED）'
    case 'PENDING': return '等待执行（PENDING）'
    case 'RUNNING': return '正在执行（RUNNING）'
    default: return status ?? '状态未知'
  }
}

function formatHistoryTime(value: string): string {
  const date = new Date(value)
  return Number.isNaN(date.getTime()) ? '分析时间未知' : date.toLocaleString('zh-CN')
}

function SettingsPanel({
  connectionManagement,
  agentAvailable,
  localSwitch,
  providerAPIKey,
  onProviderAPIKeyChange,
  onClear,
}: {
  connectionManagement: boolean
  agentAvailable: boolean
  localSwitch: { current: boolean }
  providerAPIKey: string
  onProviderAPIKeyChange: (value: string) => void
  onClear: () => void
}) {
  return <section className="panel settings-panel">
    <h2>系统设置</h2>
    <ConnectionSettings available={connectionManagement} localSwitch={localSwitch} />
    <h3>AI Provider</h3>
    <p className="muted">密钥仅保存在当前页面会话的 React 内存状态，不写入 localStorage、sessionStorage、SQLite 或日志。刷新页面或关闭页面后需要重新输入。</p>
    <section className="settings-card">
      <div className="row row-between row-wrap"><h3>模型提供方</h3><span className={`badge ${agentAvailable ? 'badge-ok' : 'badge-neutral'}`}>{agentAvailable ? 'DeepSeek · 可配置' : '当前实例未启用 AI Agent'}</span></div>
      <label htmlFor="provider-api-key">AI 模型 API Key（当前支持 DeepSeek）</label>
      <input id="provider-api-key" type="password" autoComplete="new-password" spellCheck={false} value={providerAPIKey} onChange={(event) => onProviderAPIKeyChange(event.target.value)} placeholder="粘贴模型提供方 API Key" />
      <p className="muted small">OpenAI、Claude、Gemini 当前暂未适配。服务端仍使用既有 HTTPS 与 Provider URL 域名白名单。</p>
    </section>
    <p className="muted small">Agent 本机模式继续使用 loopback 和同源校验。</p>
    <div className="row row-wrap"><span className={`badge ${providerAPIKey.trim() ? 'badge-ok' : 'badge-neutral'}`}>{providerAPIKey.trim() ? '模型 API Key 已在本会话配置' : '模型 API Key 尚未配置'}</span><button type="button" className="secondary" onClick={onClear}>清除本会话 API Key</button></div>
  </section>
}

export default App
