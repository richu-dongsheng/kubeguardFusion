import { useEffect, useState } from 'react'
import { fetchAnalysis, fetchReplayAgent, fetchReplayCatalog, fetchReplayResponse } from '../api/client'
import type { AnalysisRunResponse, ReplayAgentRecord, ReplayCase, ReplayEntry, ReplayResponseRecord } from '../api/types'
import { formatTime } from '../format'
import { ProfilePanel } from './ProfilePanel'

type Detail =
  | { kind: 'profile'; run: AnalysisRunResponse }
  | { kind: 'agent'; record: ReplayAgentRecord }
  | { kind: 'response'; record: ReplayResponseRecord }

async function readEntry(entry: ReplayEntry, archive: boolean): Promise<Detail> {
  if (entry.agent_id && entry.analysis_run_id) {
    const record = await fetchReplayAgent(entry.agent_id, entry.analysis_run_id, archive)
    if (record.request_id !== entry.agent_id || record.analysis_run_id !== entry.analysis_run_id) {
      throw new Error('Agent 存档的请求 ID 或 Run ID 与所选案例不一致。')
    }
    return { kind: 'agent', record }
  }
  if (entry.action_id) {
    const record = await fetchReplayResponse(entry.action_id, archive)
    if (record.action_id !== entry.action_id) throw new Error('Response 存档的 Action ID 不一致。')
    return { kind: 'response', record }
  }
  if (!entry.analysis_run_id) throw new Error('案例没有可用的 Run ID。')
  const run = await fetchAnalysis(entry.analysis_run_id, archive)
  if (run.analysis_run_id !== entry.analysis_run_id || run.profile?.analysis_run_id !== entry.analysis_run_id) {
    throw new Error('所选 AnalysisRun 的 Profile 未收录或身份不一致。')
  }
  return { kind: 'profile', run }
}

function EntryFacts({ entry }: { entry: ReplayEntry }) {
  return <>
    <p>{entry.result}</p>
    <dl className="replay-facts">
      <dt>实验性质</dt><dd>{entry.kind}</dd>
      <dt>采集时间</dt><dd>{formatTime(entry.acquisition_at)}</dd>
      {entry.analysis_run_id && <><dt>AnalysisRun ID</dt><dd className="mono">{entry.analysis_run_id}</dd></>}
      {entry.action_id && <><dt>Action ID</dt><dd className="mono">{entry.action_id}</dd></>}
      {entry.agent_id && <><dt>Agent 请求 ID</dt><dd className="mono">{entry.agent_id}</dd></>}
      {entry.first_event_at && <><dt>原始事件窗口</dt><dd>{formatTime(entry.first_event_at)} – {formatTime(entry.last_event_at)}</dd></>}
      {entry.historical_analysis_at && <><dt>原实验分析时间</dt><dd>{formatTime(entry.historical_analysis_at)}</dd></>}
      {entry.reproduced_at && <><dt>本次离线复现时间</dt><dd>{formatTime(entry.reproduced_at)}</dd></>}
      <dt>Evidence 引用</dt>
      <dd className="mono">{entry.evidence_ids.length ? entry.evidence_ids.join(' · ') : '该存档未记录独立 Evidence ID'}</dd>
    </dl>
  </>
}

export function ReplayCases({ archive = false, onlyAgent = false }: { archive?: boolean; onlyAgent?: boolean }) {
  const [catalog, setCatalog] = useState<ReplayCase[]>()
  const [catalogError, setCatalogError] = useState('')
  const [selection, setSelection] = useState<{ item: ReplayCase; entry: ReplayEntry }>()

  useEffect(() => {
    let active = true
    fetchReplayCatalog(archive)
      .then(({ cases }) => { if (active) setCatalog(onlyAgent ? cases.filter((item) => item.id === 'agent') : cases) })
      .catch(() => { if (active) setCatalogError('实验索引不可读取。请检查是否已完整解压历史数据包。') })
    return () => { active = false }
  }, [archive, onlyAgent])

  if (selection) {
    const { item, entry } = selection
    return <section className="replay-cases" aria-label="实验详情">
      <button type="button" className="secondary" onClick={() => setSelection(undefined)}>{onlyAgent ? '返回存档列表' : '返回实验案例'}</button>
      <article className="panel replay-case-meta">
        <h2>{item.title} · {entry.label}</h2>
        <EntryFacts entry={entry} />
        <p className="muted">{item.boundary}</p>
      </article>
      <ReplayDetail key={entry.agent_id ?? entry.action_id ?? entry.analysis_run_id} item={item} entry={entry} archive={archive} />
    </section>
  }
  return <section className="replay-cases" aria-labelledby="replay-cases-heading">
    <h2 id="replay-cases-heading">{onlyAgent ? '存档 Agent 记录' : '实验案例'}</h2>
    {!onlyAgent && <p className="muted">每个案例打开其原始历史记录或独立复现记录。案例之间使用各自的采集时间与分析身份。</p>}
    {catalogError && <p role="alert" className="error-text">{catalogError}</p>}
    {!catalog && !catalogError && <p role="status">正在读取实验索引…</p>}
    <div className="replay-case-grid">
      {catalog?.map((item) => <article key={item.id} className="panel replay-case-card" data-case={item.id}>
        <h3>{item.title}</h3>
        <p>{item.purpose}</p>
        {item.entries.map((entry) => <div key={entry.label} className="replay-entry">
          <h4>{entry.label}</h4>
          <EntryFacts entry={entry} />
          <button type="button" onClick={() => setSelection({ item, entry })}>查看{entry.label}</button>
        </div>)}
        <p className="muted">{item.boundary}</p>
      </article>)}
    </div>
  </section>
}

function ReplayDetail({ item, entry, archive }: { item: ReplayCase; entry: ReplayEntry; archive: boolean }) {
  const [detail, setDetail] = useState<Detail>()
  const [error, setError] = useState('')
  const [showBoundRun, setShowBoundRun] = useState(false)
  useEffect(() => {
    let active = true
    readEntry(entry, archive)
      .then((value) => { if (active) setDetail(value) })
      .catch((err: unknown) => { if (active) setError(err instanceof Error ? err.message : '无法读取实验记录。') })
    return () => { active = false }
  }, [entry, archive])
  if (error) return <p className="error-text" role="alert">{error}</p>
  if (!detail) return <p role="status">正在根据记录 ID 加载实验详情…</p>
  if (detail.kind === 'agent') {
    const { record } = detail
    const advisory = record.result.ai_advisory
    return <section className="panel">
      <h3>存档 Agent 结果</h3>
      <p>{record.result.summary}</p>
      {advisory && <><span className="badge badge-warn">{advisory.status}</span>
        <p className="replay-advisory">{advisory.text}</p>
        {advisory.citations?.length ? <ul>{advisory.citations.map((citation) =>
          <li className="mono break-word" key={citation.kind + citation.id}>{citation.kind} {citation.id}</li>
        )}</ul> : null}
      </>}
      {showBoundRun
        ? <ReplayDetail item={item} entry={{ ...entry, agent_id: undefined }} archive={archive} />
        : <button type="button" onClick={() => setShowBoundRun(true)}>查看同一 Run 的 Q5 快照</button>}
    </section>
  }
  if (detail.kind === 'response') {
    const { record } = detail
    return <section className="panel">
      <h3>Response Gateway 审计</h3>
      <p>{record.action_type} · {record.risk_class} · {record.action_state}</p>
      <ol className="replay-audit">{record.audit.map((step) => <li key={step.event + step.at}>
        <strong>{step.event}</strong> <time dateTime={step.at}>{formatTime(step.at)}</time>
      </li>)}</ol>
    </section>
  }
  const { run } = detail
  return <ProfilePanel
    workload={{ workload_ref: run.workload_ref }}
    run={run}
    profile={run.profile ?? undefined}
    profileLoadState="ready"
    analyzing={false}
    historical={{ analysisRunID: run.analysis_run_id, startedAt: run.started_at }}
    initialTab={item.stage}
    onRefresh={() => {}}
  />
}
