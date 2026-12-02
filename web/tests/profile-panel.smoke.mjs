import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import { after, before, test } from 'node:test'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { createServer } from 'vite'

const workloadRef = { cluster: 'lab', namespace: 'kgf-test', kind: 'Deployment', name: 'web', uid: 'uid-1' }
const workload = { workload_ref: workloadRef, uid: 'uid-1' }

let vite
let ProfilePanel
let HistoryPanel
let Q1SecurityPanel
let Q2SecurityPanel
let Q3Details
let Q4Details
let Q5Details
let AgentAdvisoryPanel
let AIAdvisoryText
let WorkloadListBody
let filterWorkloads
let isWorkloadSelected
let SourceHealthPanel
let isCurrentWorkloadResponse
let profileStateFromCompletedRun
let workloadKey
let shouldSubmitChatOnEnter
let pollAnalysis

before(async () => {
  vite = await createServer({ server: { middlewareMode: true }, appType: 'custom' })
  ;({ ProfilePanel, Q3Details, Q4Details, Q5Details } = await vite.ssrLoadModule('/src/components/ProfilePanel.tsx'))
  ;({ HistoryPanel } = await vite.ssrLoadModule('/src/App.tsx'))
  ;({ Q1SecurityPanel } = await vite.ssrLoadModule('/src/components/Q1SecurityPanel.tsx'))
  ;({ Q2SecurityPanel } = await vite.ssrLoadModule('/src/components/Q2SecurityPanel.tsx'))
  ;({ AgentAdvisoryPanel, AIAdvisoryText } = await vite.ssrLoadModule('/src/components/AgentAdvisoryPanel.tsx'))
  ;({ shouldSubmitChatOnEnter } = await vite.ssrLoadModule('/src/agentInput.ts'))
  ;({ pollAnalysis } = await vite.ssrLoadModule('/src/api/client.ts'))
  ;({ WorkloadListBody } = await vite.ssrLoadModule('/src/components/WorkloadList.tsx'))
  ;({ filterWorkloads, isWorkloadSelected } = await vite.ssrLoadModule('/src/workloadListState.ts'))
  ;({ SourceHealthPanel } = await vite.ssrLoadModule('/src/components/SourceHealthPanel.tsx'))
  ;({ isCurrentWorkloadResponse, profileStateFromCompletedRun, workloadKey } = await vite.ssrLoadModule('/src/profileRequestState.ts'))
})

after(async () => {
  await vite?.close()
})

test('Chinese IME confirmation and Shift+Enter do not send a paid Agent request', () => {
  const enter = { key: 'Enter', shiftKey: false, nativeEvent: { isComposing: false, keyCode: 13 } }
  assert.equal(shouldSubmitChatOnEnter(enter), true)
  assert.equal(shouldSubmitChatOnEnter({ ...enter, shiftKey: true }), false)
  assert.equal(shouldSubmitChatOnEnter({ ...enter, nativeEvent: { isComposing: true } }), false)
  assert.equal(shouldSubmitChatOnEnter({ ...enter, nativeEvent: { keyCode: 229 } }), false)
  assert.equal(shouldSubmitChatOnEnter({ ...enter, key: 'a' }), false)
})

test('long-running image analysis is still polled after one minute', async (t) => {
  let elapsed = 0
  let calls = 0
  t.mock.method(Date, 'now', () => elapsed)
  t.mock.method(globalThis, 'fetch', async () => {
    calls += 1
    elapsed = 61_000
    return new Response(JSON.stringify({ analysis_run_id: 'run-slow', status: calls === 1 ? 'RUNNING' : 'PARTIAL' }), { status: 200 })
  })
  const updates = []
  try {
    const result = await pollAnalysis('run-slow', (value) => updates.push(value.status), { intervalMs: 0 })
    assert.equal(result.status, 'PARTIAL')
    assert.deepEqual(updates, ['RUNNING', 'PARTIAL'])
  } finally {
    t.mock.restoreAll()
  }
})

test('polling timeout does not claim backend failure or encourage duplicate analysis', async (t) => {
  let elapsed = 0
  t.mock.method(Date, 'now', () => elapsed)
  t.mock.method(globalThis, 'fetch', async () => {
    elapsed = 100
    return new Response(JSON.stringify({ analysis_run_id: 'run-slow', status: 'RUNNING' }), { status: 200 })
  })
  try {
    await assert.rejects(pollAnalysis('run-slow', () => {}, { timeoutMs: 5 }), /后端分析可能仍在运行.*勿重复提交/)
  } finally {
    t.mock.restoreAll()
  }
})

function profile(overrides = {}) {
  return {
    schema_version: '1.0',
    profile: { schema_version: '1.0', workload_ref: workloadRef, stage_risks: [], freshness: 'UNKNOWN', last_updated_at: '2026-10-20T00:00:00Z' },
    run_status: 'PARTIAL', analysis_run_id: 'run-1', started_at: '2026-10-20T00:00:00Z',
    stage_analysis: [], not_analyzed_stages: [], last_updated_at: '2026-10-20T00:00:00Z',
    ...overrides,
  }
}

function renderPanel(overrides = {}) {
  return renderToStaticMarkup(createElement(ProfilePanel, {
    workload, analyzing: false, profileLoadState: 'ready', onAnalyze: () => {}, onRefresh: () => {}, ...overrides,
  }))
}

test('a run on another workload disables the analysis action without marking this profile as running', () => {
  const html = renderPanel({ otherAnalysisRunning: true })
  assert.match(html, /<button[^>]*disabled=""[^>]*>等待其他工作负载分析结束…<\/button>/)
  assert.doesNotMatch(html, /Q1–Q5 分析中/)
})

test('no historical Profile renders empty and unknown states with permanent Q1-Q5 navigation', () => {
  const html = renderPanel({ profile: undefined, profileLoadState: 'not-found' })
  assert.match(html, /尚无可显示的历史 AnalysisRun Profile/)
  assert.match(html, /未知/)
  for (const stage of ['Q1', 'Q2', 'Q3', 'Q4', 'Q5']) assert.match(html, new RegExp(stage))
})

test('unrecoverable historical Profile is explicitly read-only and never uses latest content', () => {
  const html = renderPanel({
    profile: undefined,
    run: { analysis_run_id: 'run-old', status: 'PARTIAL', stage_statuses: [] },
    profileLoadState: 'not-found',
    historical: { analysisRunID: 'run-old', startedAt: '2026-10-20T00:00:00Z' },
  })
  assert.match(html, /历史快照 · 只读/)
  assert.match(html, /此 AnalysisRun 的历史详情不可恢复/)
  assert.match(html, /run-old/)
  assert.doesNotMatch(html, /当前运行没有附带可显示 Profile|运行安全分析|刷新快照/)
})

test('null optional arrays are reported as unknown without crashing', () => {
  const html = renderPanel({ profile: profile({
    context: { ref: workloadRef, pods: null, resolved_digests: { digests: null, unresolved_count: 0 }, unresolved_pod_count: 0, collected_at: '2026-10-20T00:00:00Z' },
    stage_analysis: null,
    not_analyzed_stages: null,
  }) })
  assert.match(html, /Pod 列表未返回（UNKNOWN）/)
  assert.match(html, /不能据此判断没有运行中的 Pod/)
  // 存在 AnalysisRun 但没有 Q5 投影：这是“无法确认”，不是“尚未分析”。
  assert.match(html, /风险状态未知/)
  assert.doesNotMatch(html, /尚未分析/)
  assert.match(html, /未知不代表安全/)
})

test('empty arrays remain different from missing arrays', () => {
  const html = renderPanel({ profile: profile({
    context: { ref: workloadRef, pods: [], resolved_digests: { digests: [], unresolved_count: 0 }, unresolved_pod_count: 0, collected_at: '2026-10-20T00:00:00Z' },
    stage_analysis: [], not_analyzed_stages: [],
    analysis_basis: { collected_at: '2026-10-20T00:00:00Z', image_digests: [] },
  }) })
  assert.match(html, /本次快照未发现属于该 Workload 的 Pod/)
  assert.match(html, /活动镜像 Digest/)
})

test('workload overview bounds Pod and per-Pod container lists', () => {
  const pods = Array.from({ length: 23 }, (_, podIndex) => ({
    uid: `pod-${podIndex}`, name: `pod-${podIndex}`, phase: 'Running', node_name: 'node-1',
    containers: Array.from({ length: 12 }, (_, containerIndex) => ({
      name: `container-${containerIndex}`, resolved_image_ref: 'registry.example/app:v1', ready: true,
    })),
  }))
  const html = renderPanel({ profile: profile({
    context: { ref: workloadRef, pods, resolved_digests: { digests: [], unresolved_count: 0 }, unresolved_pod_count: 0, collected_at: '2026-10-20T00:00:00Z' },
  }) })
  assert.match(html, /仅显示前 20 \/ 23 个 Pod/)
  assert.match(html, /容器仅显示前 10 \/ 12 个/)
  assert.doesNotMatch(html, /pod-20/)
  assert.doesNotMatch(html, /container-10/)
})

test('Q1 and Q2 null arrays render UNKNOWN coverage without crashing', () => {
  const q1 = renderToStaticMarkup(createElement(Q1SecurityPanel, {
    workload, analyzing: false,
    profile: profile({ q1_scan: {
      analysis_run_id: 'run-q1', workload_uid: 'uid-1', workload_generation: 1, workload_resource_version: '10',
      scan_status: 'PARTIAL', scanner_version: 'trivy', complete_coverage: false, image_count: 1,
      vulnerability_count: 2, unknown_severity_count: 0, evidence_id: 'ev-q1', evidence_summary: 'partial',
      diagnostics: null, images: null, findings: null,
    } }),
  }))
  const q2 = renderToStaticMarkup(createElement(Q2SecurityPanel, {
    workload, analyzing: false,
    profile: profile({ q2_scan: {
      analysis_run_id: 'run-q2', workload_uid: 'uid-1', workload_generation: 1, workload_resource_version: '10',
      scanner_status: 'PARTIAL', scanner_version: 'kgf-lite', schema_version: '1.0', complete_coverage: false,
      total_resources: 3, scanned_resources: 2, skipped_resource_count: 1, finding_count: 1,
      unknown_severity_count: 0, evidence_id: 'ev-q2', evidence_summary: 'partial',
      findings: null, skipped_resources: null, diagnostics: null,
    } }),
  }))
  assert.match(q1, /镜像列表未返回（UNKNOWN）/)
  assert.match(q1, /Finding 列表未返回（UNKNOWN）/)
  assert.match(q2, /未覆盖资源列表未返回（UNKNOWN）/)
  assert.match(q2, /Q2 Fusion Finding 列表未返回（UNKNOWN）/)
})

test('PARTIAL and FAILED run states remain visible with UNKNOWN coverage', () => {
  const partial = renderPanel({ profile: undefined, profileLoadState: 'not-found', run: { analysis_run_id: 'run-partial', status: 'PARTIAL', stage_statuses: [{ stage: 'Q2', status: 'SUCCEEDED', freshness: 'FRESH' }] } })
  assert.match(partial, /部分完成（PARTIAL）/)
  assert.match(partial, /UNKNOWN/)
  const failed = renderPanel({ profile: undefined, profileLoadState: 'not-found', run: { analysis_run_id: 'run-failed', status: 'FAILED', failure_reason: 'Q2 scan failed', stage_statuses: null } })
  assert.match(failed, /失败（FAILED）/)
  assert.match(failed, /Q2 scan failed/)
  assert.match(failed, /UNKNOWN/)
})

test('Q3 view renders real RBAC/network projections and labels incomplete coverage', () => {
  const html = renderToStaticMarkup(createElement(Q3Details, {
    state: 'SUCCEEDED',
    profile: profile({ q3_scan: {
      complete_coverage: false, rbac_complete_coverage: true, effective_permission_count: 1,
      service_account_name: 'scanner', service_account_namespace: 'kgf-test', diagnostics: ['NETWORK_READ_INCOMPLETE'],
      effective_permissions: [{ binding_kind: 'RoleBinding', binding: 'view', role: 'reader', namespace: 'kgf-test', resources: ['secrets'], verbs: ['get'] }],
      findings: [{ finding_id: 'fnd-rbac', evidence_id: 'evd-rbac', rule_id: 'Q3-RBAC-1', severity: 'HIGH', title: '权限暴露', message: '静态授权可读取 Secret', assertion_level: 'DERIVED' }],
      network: { complete_coverage: false, hubble_observed: false, cilium_policy_count: 0, services: [], policies: [], potential_paths: [{ path_id: 'path-1', assertion_level: 'POTENTIAL', reachability: 'POTENTIAL', sensitive_rule: 'Q3-NET-1', nodes: [], edges: [], unverified: ['NetworkPolicy 读取不完整'] }] },
      network_findings: [],
    } }),
  }))
  assert.match(html, /RBAC \/ ServiceAccount 权限/)
  assert.match(html, /fnd-rbac/)
  assert.match(html, /NetworkPolicy/)
  assert.match(html, /POTENTIAL/)
  assert.match(html, /不完整 \/ 未知/)
})

test('Q3 NetworkPolicy and Attack Path lists are bounded with total counts', () => {
  const policies = Array.from({ length: 12 }, (_, index) => ({
    name: `policy-${index}`, namespace: 'kgf-test', selected_pod_count: 1, policy_types: ['Ingress'],
  }))
  const nodes = Array.from({ length: 10 }, (_, index) => ({ id: `node-${index}`, kind: 'Service', name: `service-${index}` }))
  const edges = Array.from({ length: 10 }, (_, index) => ({
    from: `node-${index}`, to: `node-${index + 1}`, relation: 'CONNECTS_TO', state: 'POTENTIAL', assertion: 'POTENTIAL', reason: 'policy projection',
  }))
  const html = renderToStaticMarkup(createElement(Q3Details, {
    state: 'SUCCEEDED',
    profile: profile({ q3_scan: {
      complete_coverage: true, rbac_complete_coverage: true, effective_permission_count: 0,
      service_account_name: 'default', service_account_namespace: 'kgf-test',
      network: {
        complete_coverage: true, hubble_observed: false, cilium_policy_count: 0, services: [], policies,
        potential_paths: [{ path_id: 'path-long', assertion_level: 'POTENTIAL', reachability: 'POTENTIAL', sensitive_rule: 'Q3-NET-1', nodes, edges }],
      },
    } }),
  }))
  assert.match(html, /仅显示前 10 \/ 12 条 NetworkPolicy/)
  assert.match(html, /节点仅显示前 8 \/ 10 个/)
  assert.match(html, /路径边仅显示前 8 \/ 10 条/)
})

test('Q3 empty Attack Path state distinguishes completion, incomplete coverage, and execution state', () => {
  const renderEmpty = (state, completeCoverage, diagnostics = []) => renderToStaticMarkup(createElement(Q3Details, {
    state,
    profile: profile({ q3_scan: {
      complete_coverage: completeCoverage, rbac_complete_coverage: true, effective_permission_count: 0,
      service_account_name: 'default', service_account_namespace: 'kgf-test',
      network: {
        complete_coverage: completeCoverage, hubble_observed: false, cilium_policy_count: 0,
        diagnostics, services: [], policies: [], potential_paths: [],
      },
    } }),
  }))

  const complete = renderEmpty('SUCCEEDED', true)
  assert.match(complete, /当前快照未生成符合规则的静态潜在攻击路径，不代表不存在其他攻击路径。/)

  const incomplete = renderEmpty('SUCCEEDED', false, ['HUBBLE_SOURCE_UNAVAILABLE'])
  assert.match(incomplete, /网络采集诊断/)
  assert.match(incomplete, /HUBBLE_SOURCE_UNAVAILABLE/)
  assert.match(incomplete, /网络覆盖不足，未形成符合规则的静态路径结论/)
  assert.doesNotMatch(incomplete, /当前快照未生成符合规则的静态潜在攻击路径，不代表不存在其他攻击路径。/)

  assert.match(renderEmpty('NOT_ANALYZED', false), /Q3 静态网络分析尚未执行/)
  assert.match(renderEmpty('FAILED', false), /Q3 静态网络分析失败/)
})

test('Q4 empty partial incident list does not imply no runtime risk', () => {
  const html = renderToStaticMarkup(createElement(Q4Details, {
    state: 'PARTIAL',
    profile: profile({ q4_scan: {
      complete_coverage: false, analysis_window: { start: '2026-10-19', end: '2026-10-20' },
      source_coverage: [{ source: 'FALCO', event_count: 0, unresolved_event_count: 1, window_covered: false, authenticity_verified: false, complete: false, diagnostics: ['UNRESOLVED_EVENTS_PRESENT'] }],
      diagnostics: ['UNRESOLVED_EVENTS_PRESENT'], incidents: [],
    } }),
  }))
  assert.match(html, /Falco \/ Tetragon 数据源覆盖/)
  assert.match(html, /不完整/)
  assert.match(html, /不能据此判断没有运行时风险/)
})

test('Q5 without authoritative Decision shows Gate blockers and no invented risk level', () => {
  const html = renderToStaticMarkup(createElement(Q5Details, {
    state: 'UNKNOWN',
    profile: profile({ q5_risk: { evaluated: true, authoritative: false, blockers: [{ code: 'Q4_COVERAGE_INCOMPLETE', stage: 'Q4', detail: 'Runtime coverage incomplete' }], stage_summaries: [], refresh_recommendations: Array.from({ length: 7 }, (_, index) => `refresh-${index}`) } }),
  }))
  assert.match(html, /NON-AUTHORITATIVE \/ UNKNOWN/)
  assert.match(html, /Q4_COVERAGE_INCOMPLETE/)
  assert.match(html, /当前证据不足以形成参考评分/)
  assert.doesNotMatch(html, />LOW</)
  assert.doesNotMatch(html, />SAFE</)
  assert.match(html, /仅显示前 5 \/ 7 条建议/)
  assert.doesNotMatch(html, /refresh-5/)
})

test('PARTIAL snapshot shows backend reference score separately from the unknown authoritative conclusion', () => {
  const scoredProfile = profile({
    run_status: 'PARTIAL',
    q5_risk: {
      evaluated: true,
      authoritative: false,
      reference_score: {
        algorithm_version: 'reference-max-v1', score: 70, risk_level: 'HIGH', confidence: 'LOW',
        qualifying_driver_count: 2, driver_refs: [{ type: 'FINDING', id: 'fnd-q2-high' }], stages: ['Q2'],
      },
      blockers: [{ code: 'Q1_COVERAGE_INCOMPLETE', stage: 'Q1', detail: 'Trivy coverage incomplete' }],
      stage_summaries: [
        { stage: 'Q1', status: 'SUCCEEDED', freshness: 'UNKNOWN', complete_coverage: false, evidence_count: 1, finding_count: 1 },
        { stage: 'Q2', status: 'SUCCEEDED', freshness: 'FRESH', complete_coverage: true, evidence_count: 1, finding_count: 1 },
      ],
      refresh_recommendations: [],
    },
  })
  const overview = renderPanel({ profile: scoredProfile })
  assert.match(overview, /已分析事实风险评分/)
  assert.match(overview, /70\/100/)
  assert.match(overview, /非权威参考/)
  assert.match(overview, /完整安全结论仍受覆盖与 Gate 限制/)

  const q5 = renderToStaticMarkup(createElement(Q5Details, { state: 'SUCCEEDED', runStatus: 'PARTIAL', profile: scoredProfile }))
  assert.match(q5, /reference-max-v1/)
  assert.match(q5, /fnd-q2-high/)
  assert.match(q5, /Q1_COVERAGE_INCOMPLETE/)
  assert.match(q5, /UNKNOWN/)
  assert.doesNotMatch(q5, />SAFE</)
})

test('history shows the latest Profile and controls for persisted, UID-scoped runs', () => {
  const current = profile({
    run_status: 'PARTIAL',
    failure_reason: 'analysis is partial: one or more stage coverage or freshness gates are incomplete',
    q5_risk: {
      evaluated: true, authoritative: false,
      reference_score: {
        algorithm_version: 'reference-max-v1', score: 90, risk_level: 'CRITICAL', confidence: 'MEDIUM',
        qualifying_driver_count: 1, driver_refs: [{ type: 'FINDING', id: 'fnd-current' }], stages: ['Q1'],
      },
      blockers: [{ code: 'Q4_SOURCE_COVERAGE_INCOMPLETE', stage: 'Q4', detail: 'coverage incomplete' }],
      stage_summaries: [
        { stage: 'Q1', status: 'SUCCEEDED', freshness: 'FRESH', complete_coverage: true, evidence_count: 1, finding_count: 1 },
        { stage: 'Q4', status: 'SUCCEEDED', freshness: 'UNKNOWN', complete_coverage: false, evidence_count: 0, finding_count: 0, incident_count: 0 },
      ],
      refresh_recommendations: [],
    },
    stage_analysis: [{ stage: 'Q1', label: 'Supply Chain', state: 'SUCCEEDED', note: 'finding available' }],
  })
  const html = renderToStaticMarkup(createElement(HistoryPanel, {
    selected: workload, profile: current, loadState: 'ready',
  }))
  assert.match(html, /AnalysisRun：部分完成（PARTIAL）/)
  assert.match(html, /当前最新 Profile/)
  assert.match(html, /正在读取历史 AnalysisRun/)
  assert.doesNotMatch(html, /失败原因：analysis is partial/)
  assert.match(html, /UNKNOWN/)
  assert.match(html, /已分析事实风险评分 · 非权威参考/)
  assert.match(html, /90\/100/)
  assert.match(html, /CRITICAL/)
  assert.match(html, /搜索 AnalysisRun ID/)
  assert.match(html, /UID uid-1/)
  assert.doesNotMatch(html, /未提供历史运行列表/)

  const otherWorkload = { ...workload, workload_ref: { ...workloadRef, name: 'other' } }
  const otherProfile = profile({
    profile: { schema_version: '1.0', workload_ref: otherWorkload.workload_ref, stage_risks: [], freshness: 'UNKNOWN', last_updated_at: '2026-10-20T00:00:00Z' },
    analysis_run_id: 'run-other',
  })
  const otherHtml = renderToStaticMarkup(createElement(HistoryPanel, {
    selected: otherWorkload, profile: otherProfile, loadState: 'ready',
  }))
  assert.match(otherHtml, /run-other/)
  assert.doesNotMatch(otherHtml, /fnd-current|90\/100/)

  const failed = renderToStaticMarkup(createElement(HistoryPanel, {
    selected: workload,
    run: { analysis_run_id: 'run-failed', workload_ref: workloadRef, status: 'FAILED', failure_reason: 'Q1 scan failed', stage_statuses: [] },
    profile: current,
    loadState: 'ready',
  }))
  assert.match(failed, /AnalysisRun：失败（FAILED）/)
  assert.match(failed, /失败原因：Q1 scan failed/)
  assert.doesNotMatch(failed, /覆盖限制：Q1 scan failed/)
  assert.doesNotMatch(failed, /90\/100/)
})

test('history maps current status from each canonical run without claiming an unavailable score', () => {
  const renderStatus = (status, failure_reason) => renderToStaticMarkup(createElement(HistoryPanel, {
    selected: workload,
    run: { analysis_run_id: `run-${status.toLowerCase()}`, workload_ref: workloadRef, status, failure_reason, stage_statuses: [] },
    loadState: 'ready',
  }))
  assert.match(renderStatus('SUCCEEDED'), /成功（SUCCEEDED）/)
  assert.match(renderStatus('INVALIDATED', 'basis changed'), /已失效（INVALIDATED）/)
  assert.match(renderStatus('PENDING'), /排队中（PENDING）/)
  assert.match(renderStatus('RUNNING'), /分析中（RUNNING）/)
})

test('history prioritizes authoritative state and hides stale reference scores', () => {
  const inconsistent = profile({
    run_status: 'SUCCEEDED',
    q5_risk: {
      evaluated: true, authoritative: true,
      reference_score: {
        algorithm_version: 'reference-max-v1', score: 70, risk_level: 'HIGH', confidence: 'LOW',
        qualifying_driver_count: 1, driver_refs: [{ type: 'FINDING', id: 'fnd-stale-history' }], stages: ['Q2'],
      },
      blockers: [], stage_summaries: [], refresh_recommendations: [],
    },
  })
  const html = renderToStaticMarkup(createElement(HistoryPanel, {
    selected: workload, profile: inconsistent, loadState: 'ready',
  }))
  assert.doesNotMatch(html, /fnd-stale-history|reference-max-v1|70\/100/)
})

test('AI entry remains discoverable before workload/run selection and does not request credentials per run', async () => {
  const html = renderToStaticMarkup(createElement(AgentAdvisoryPanel, {
    hasWorkload: false, providerAPIKey: '', onOpenSettings: () => {},
  }))
  assert.match(html, /AI 智能分析/)
  assert.match(html, /请先选择 Workload/)
  assert.match(html, /打开 AI 设置/)
  assert.doesNotMatch(html, /Agent API Token/)
  const component = await readFile(new URL('../src/components/AgentAdvisoryPanel.tsx', import.meta.url), 'utf8')
  assert.doesNotMatch(component, /dangerouslySetInnerHTML/)
  const app = await readFile(new URL('../src/App.tsx', import.meta.url), 'utf8')
  assert.equal((app.match(/AI 模型 API Key（当前支持 DeepSeek）/g) ?? []).length, 1)
  assert.match(app, /useState\(''\).*providerAPIKey/s)
  assert.doesNotMatch(app, /agentToken|Agent API Token/)
  assert.doesNotMatch(app, /\b(?:window\.)?(?:localStorage|sessionStorage)\s*(?:\.|\[)/)
  const client = await readFile(new URL('../src/api/client.ts', import.meta.url), 'utf8')
  assert.doesNotMatch(client, /Authorization:\s*`Bearer/)
  assert.match(client, /X-KGF-Agent-Request/)
  const viteConfig = await readFile(new URL('../vite.config.ts', import.meta.url), 'utf8')
  assert.match(viteConfig, /changeOrigin:\s*false/)
})

test('AI chat keeps bounded in-memory history and resets with Workload/Run scope', async () => {
  const html = renderToStaticMarkup(createElement(AgentAdvisoryPanel, {
    analysisRunId: 'run-chat', analysisRunStatus: 'PARTIAL', hasWorkload: true,
    providerAPIKey: 'memory-only-key', onOpenSettings: () => {},
  }))
  assert.match(html, /安全对话/)
  assert.match(html, /输入安全问题/)
  assert.match(html, /清空对话/)
  assert.match(html, /发送/)
  assert.match(html, /Shift\+Enter 换行/)
  assert.match(html, /对话历史仅保留在当前页面内存中/)
  assert.match(html, /安全使用声明/)
  assert.match(html, /禁止利用本工具从事未授权访问、网络攻击、窃取数据或其他违法行为/)
  const panel = await readFile(new URL('../src/components/AgentAdvisoryPanel.tsx', import.meta.url), 'utf8')
  assert.match(panel, /boundedChatHistory\(chatEntries, question\)/)
  assert.match(panel, /maxHistoryMessages = 8/)
  assert.match(panel, /retryHistory = useRef/)
  assert.match(panel, /onKeyDown={handleChatKeyDown}/)
  assert.match(panel, /UNVERIFIED · NON-AUTHORITATIVE/)
  assert.match(panel, /<details className="agent-snapshot-report">/)
  assert.doesNotMatch(panel, /<details className="agent-snapshot-report" open/)
  assert.ok(panel.indexOf('<section className="agent-chat"') < panel.indexOf("{record?.status === 'SUCCEEDED' && displayTrustedResult"))
  assert.doesNotMatch(panel, /dangerouslySetInnerHTML/)
  const app = await readFile(new URL('../src/App.tsx', import.meta.url), 'utf8')
  assert.match(app, /key=\{`\$\{selected \? workloadKey\(selected\) : 'no-workload'\}:\$\{agentRunID \?\? 'no-run'\}`\}/)
  assert.match(app, /const agentRunID = agentSnapshot \? agentSnapshot.id : currentRunID/)
  assert.match(app, /id: item.snapshot_available \? item.analysis_run_id : undefined/)
  assert.match(app, /onHistorySelectionChange\?\.\(item\)/)
  assert.match(app, /if \(item.id === 'workloads' \|\| item.id === 'history'\) setAgentSnapshot\(undefined\)/)
  assert.match(app, /用此历史快照进行 AI 分析/)
  const client = await readFile(new URL('../src/api/client.ts', import.meta.url), 'utf8')
  assert.match(client, /\/agent\/chat/)
  assert.doesNotMatch(client, /localStorage|sessionStorage/)
  const css = await readFile(new URL('../src/index.css', import.meta.url), 'utf8')
  assert.match(css, /flex:\s*0 0 clamp\(420px,\s*68vh,\s*780px\)/)
  assert.match(css, /\.agent-chat\s*\{[\s\S]*?display:\s*flex;[\s\S]*?flex-direction:\s*column/)
  assert.match(css, /\.agent-advisory-panel\s*\{[\s\S]*?display:\s*flex;[\s\S]*?flex-direction:\s*column/)
  const readme = await readFile(new URL('../README.md', import.meta.url), 'utf8')
  assert.match(readme, /KubeGuard-Fusion 面向合法授权的 Kubernetes 安全研究与防护分析/)
})

test('AI advisory content is rendered as escaped React text, not executable markup', () => {
  const html = renderToStaticMarkup(createElement(AIAdvisoryText, { text: '</p><script>window.pwned=true</script><b>analysis</b>' }))
  assert.doesNotMatch(html, /<script>/)
  assert.doesNotMatch(html, /<b>/)
  assert.match(html, /&lt;script&gt;/)
  const formatted = renderToStaticMarkup(createElement(AIAdvisoryText, { text: '# Summary\n\n**Bold text** with `inline code`.\n\n1. First item\n2. Second item\n\n```go\nfmt.Println("<script>")\n```\n\n<b>not HTML</b>' }))
  assert.match(formatted, /<h4>Summary<\/h4>/)
  assert.match(formatted, /<strong>Bold text<\/strong>/)
  assert.match(formatted, /<code>inline code<\/code>/)
  assert.match(formatted, /<ol><li>First item<\/li><li>Second item<\/li><\/ol>/)
  assert.match(formatted, /<pre><code>fmt\.Println\(&quot;&lt;script&gt;&quot;\)<\/code><\/pre>/)
  assert.match(formatted, /&lt;b&gt;not HTML&lt;\/b&gt;/)
  assert.doesNotMatch(formatted, /<script>/)
  assert.doesNotMatch(formatted, /<b>/)
})

test('late Profile responses from a previously selected Workload are ignored', () => {
  const workloadAKey = workloadKey(workload)
  const workloadBKey = workloadKey({ ...workload, workload_ref: { ...workloadRef, name: 'other' } })
  assert.notEqual(workloadAKey, workloadBKey)
  assert.equal(isCurrentWorkloadResponse(1, 2, workloadAKey, workloadBKey), false)
  assert.equal(isCurrentWorkloadResponse(2, 2, workloadBKey, workloadBKey), true)
})

test('completed analysis uses its attached Profile or explicit not-found state', () => {
  const completedProfile = profile()
  assert.deepEqual(profileStateFromCompletedRun(completedProfile), { profile: completedProfile, state: 'ready' })
  assert.deepEqual(profileStateFromCompletedRun(undefined), { state: 'not-found' })
})

test('Q1 shows the most severe findings before applying the display limit without mutating the snapshot', () => {
  const findings = Array.from({ length: 10 }, (_, i) => ({
    finding_id: `low-${i}`, cve: `LOW-CVE-${i}`, severity: 'LOW', package: 'pkg',
    installed_version: '1', image_digest: 'sha256:test',
  }))
  findings.push({ ...findings[0], finding_id: 'critical-last', cve: 'CRITICAL-LAST', severity: 'CRITICAL' })
  const snapshot = profile({ q1_scan: {
    analysis_run_id: 'run-q1-order', scan_status: 'PARTIAL', complete_coverage: false,
    findings, images: [], diagnostics: [], vulnerability_count: 11,
  } })
  const html = renderToStaticMarkup(createElement(Q1SecurityPanel, { workload, profile: snapshot, analyzing: false }))
  assert.match(html, /CRITICAL-LAST/)
  assert.ok(html.indexOf('CRITICAL-LAST') < html.indexOf('LOW-CVE-0'))
  assert.doesNotMatch(html, /LOW-CVE-9/)
  assert.equal(findings[10].finding_id, 'critical-last')
})

/* ------------------------------------------------------------------------- */
/* P0 regression: 风险等级缺失 ≠ 尚未分析                                      */
/* ------------------------------------------------------------------------- */

function q5Fixture(overrides = {}) {
  return {
    evaluated: true,
    authoritative: false,
    blockers: [{ code: 'Q4_SOURCE_COVERAGE_INCOMPLETE', stage: 'Q4', detail: 'Runtime coverage incomplete' }],
    stage_summaries: [],
    refresh_recommendations: ['补齐 Falco/Tetragon 来源后重新分析。'],
    ...overrides,
  }
}

function authoritativeProfile() {
  return profile({
    profile: {
      schema_version: '1.0',
      workload_ref: workloadRef,
      unified_risk_level: 'HIGH',
      priority_score: 72,
      confidence: 'MEDIUM',
      decision_state: 'INVESTIGATE',
      stage_risks: [],
      freshness: 'FRESH',
      last_updated_at: '2026-10-20T00:00:00Z',
    },
    q5_risk: q5Fixture({
      authoritative: true,
      risk_decision_id: 'rd-1',
      decision: {
        unified_risk_level: 'HIGH',
        posture_risk: 'MEDIUM',
        runtime_threat: 'HIGH',
        priority_score: 72,
        confidence: 'MEDIUM',
        decision_state: 'INVESTIGATE',
      },
    }),
  })
}

test('no AnalysisRun renders 尚未分析, and an executing Run does not', () => {
  const none = renderPanel({ profile: undefined, profileLoadState: 'not-found' })
  assert.match(none, /未知（尚未分析）/)

  const running = renderPanel({
    profile: undefined,
    profileLoadState: 'loading',
    analyzing: true,
    run: { analysis_run_id: 'run-running', status: 'RUNNING', stage_statuses: [] },
  })
  assert.match(running, /分析进行中/)
  assert.doesNotMatch(running, /尚未分析/)
})

test('Q5 evaluated but non-authoritative shows 风险等级暂不可判定 in both risk positions', () => {
  const evaluated = profile({ q5_risk: q5Fixture() })

  const overview = renderPanel({ profile: evaluated })
  const q5 = renderToStaticMarkup(createElement(Q5Details, { state: 'SUCCEEDED', profile: evaluated }))

  for (const [label, html] of [['overview', overview], ['q5', q5]]) {
    assert.match(html, /风险等级暂不可判定/, `${label} must state that the level is undeterminable`)
    assert.match(html, /已完成风险评估/, `${label} must state that evaluation already ran`)
    assert.match(html, /尚不能生成权威 RiskDecision/, `${label} must explain the authority gate`)
    assert.doesNotMatch(html, /尚未分析/, `${label} must not claim the run was never analyzed`)
  }

  // NON-AUTHORITATIVE 徽标保留在 Q5 详情页；概览卡不新增徽标，只沿用同一标题与说明。
  assert.match(q5, /NON-AUTHORITATIVE \/ UNKNOWN/)

  // Gate blockers 与刷新建议保持原样展示。
  assert.match(q5, /Q4_SOURCE_COVERAGE_INCOMPLETE/)
  assert.match(q5, /补齐 Falco\/Tetragon 来源后重新分析。/)
})

test('authoritative Decision shows the real risk level in both risk positions', () => {
  const resolved = authoritativeProfile()

  const overview = renderPanel({ profile: resolved })
  const q5 = renderToStaticMarkup(createElement(Q5Details, { state: 'SUCCEEDED', profile: resolved }))

  for (const [label, html] of [['overview', overview], ['q5', q5]]) {
    assert.match(html, /高风险（HIGH）/, `${label} must render the authoritative level`)
    assert.doesNotMatch(html, /暂不可判定/, `${label} must not show undeterminable when a Decision exists`)
    assert.doesNotMatch(html, /尚未分析/, `${label} must not claim no analysis`)
  }
  assert.match(overview, /决策状态：INVESTIGATE/)
  assert.match(q5, /AUTHORITATIVE/)
  assert.match(q5, /RiskDecision ID：rd-1/)
})

test('failed Run without Q5 assessment reports analysis failure, not 尚未分析', () => {
  const html = renderPanel({
    profile: undefined,
    profileLoadState: 'not-found',
    run: { analysis_run_id: 'run-failed', status: 'FAILED', failure_reason: 'Q2 scan failed', stage_statuses: null },
  })
  assert.match(html, /分析失败，未形成风险结论/)
  assert.match(html, /失败不代表没有风险/)
  assert.doesNotMatch(html, /尚未分析/)
})

test('missing Q5 projection stays UNKNOWN and never infers safety', () => {
  const noQ5 = profile({ q5_risk: null })
  const overview = renderPanel({ profile: noQ5 })
  assert.match(overview, /风险状态未知/)
  assert.doesNotMatch(overview, /尚未分析/)

  const q5 = renderToStaticMarkup(createElement(Q5Details, { state: 'UNKNOWN', profile: noQ5 }))
  assert.match(q5, /风险状态未知/)
  assert.doesNotMatch(q5, /尚未分析/)

  // Q5 字段整体缺失时同样不能回落成“尚未分析”。
  const undefinedQ5 = renderPanel({ profile: profile() })
  assert.match(undefinedQ5, /风险状态未知/)
  assert.doesNotMatch(undefinedQ5, /尚未分析/)
})

test('inconsistent authoritative flag without a Decision does not invent a level', () => {
  const inconsistent = profile({
    q5_risk: q5Fixture({ authoritative: true, decision: null, risk_decision_id: '' }),
  })
  const overview = renderPanel({ profile: inconsistent })
  const q5 = renderToStaticMarkup(createElement(Q5Details, { state: 'SUCCEEDED', profile: inconsistent }))
  for (const html of [overview, q5]) {
    assert.match(html, /风险等级暂不可判定/)
    assert.doesNotMatch(html, /低风险（LOW）/)
  }
})

/* ------------------------------------------------------------------------- */
/* Workload 侧栏：紧凑卡片布局（P0-1）                                         */
/* ------------------------------------------------------------------------- */

function workloadSummary(overrides = {}) {
  return {
    workload_ref: { cluster: 'default', namespace: 'kgf-q4-test', kind: 'Deployment', name: 'q4-test-app', uid: 'uid-1' },
    uid: 'uid-1',
    replicas_desired: 1,
    replicas_ready: 1,
    service_account_name: 'default',
    requested_images: ['docker.io/library/busybox:1.36.1'],
    ...overrides,
  }
}

function renderWorkloads(items, selectedRef) {
  return renderToStaticMarkup(createElement(WorkloadListBody, {
    data: { items, supported_kinds: ['Deployment'] },
    selected: selectedRef,
    onSelect: () => {},
  }))
}

test('workload search remains visible while the list is unavailable or empty', () => {
  const unavailable = renderToStaticMarkup(createElement(WorkloadListBody, {
    data: null,
    onSelect: () => {},
  }))
  assert.match(unavailable, /type="search"/)
  assert.doesNotMatch(unavailable, /集群中未发现 Deployment/)
  const empty = renderWorkloads([])
  assert.match(empty, /type="search"/)
  assert.match(empty, /集群中未发现 Deployment/)
})

test('workload list is a compact card list, not a horizontally scrolling table', () => {
  const html = renderWorkloads([workloadSummary()])
  assert.doesNotMatch(html, /<table/)
  assert.doesNotMatch(html, /workload-table/)
  assert.match(html, /class="workload-list"/)
  assert.match(html, /class="workload-item"/)
  // 整行即操作目标，不依赖横向滚动才能点到的按钮列。
  assert.match(html, /aria-pressed="false"/)
  assert.match(html, /aria-label="选择工作负载 kgf-q4-test\/q4-test-app"/)
})

test('workload card keeps full identity and exposes long text via title', () => {
  const longName = 'payment-api-canary-with-a-very-long-deployment-name'
  const longSA = 'payment-api-runtime-service-account-with-long-suffix'
  const html = renderWorkloads([
    workloadSummary({
      workload_ref: { ...workloadSummary().workload_ref, name: longName },
      service_account_name: longSA,
    }),
  ])
  // 身份四要素必须可见，且未被截短后传给后端。
  assert.match(html, /kgf-q4-test/)
  assert.match(html, new RegExp(`Deployment`))
  assert.match(html, new RegExp(longName))
  assert.match(html, /集群 default/)
  // 长 ServiceAccount 用 title 提供完整值，正文允许省略。
  assert.match(html, new RegExp(`title="ServiceAccount：${longSA}"`))
  assert.match(html, /workload-item-sub/)
})

test('selected workload row keeps selection state accessible and visible', () => {
  const item = workloadSummary()
  const html = renderWorkloads([item], { ...item.workload_ref })
  assert.match(html, /aria-pressed="true"/)
  assert.match(html, /workload-item-selected/)
  assert.match(html, /已选择/)
  assert.match(html, /aria-label="已选择工作负载 kgf-q4-test\/q4-test-app"/)

  // 身份不一致（同名不同 namespace）不得被误判为选中。
  const otherNamespace = renderWorkloads([item], { ...item.workload_ref, namespace: 'other' })
  assert.match(otherNamespace, /aria-pressed="false"/)
  assert.doesNotMatch(otherNamespace, /workload-item-selected/)
})

test('workload list searches Namespace and Deployment names case-insensitively and pages by ten', () => {
  const items = Array.from({ length: 40 }, (_, index) => workloadSummary({
    workload_ref: { ...workloadSummary().workload_ref, namespace: index < 12 ? 'Team-A' : 'Team-B', name: `app-${index}` },
  }))
  const html = renderWorkloads(items)
  const rendered = html.match(/workload-item-name/g) ?? []
  assert.equal(rendered.length, 10)
  assert.match(html, /共 40 个/)
  assert.match(html, /第 1 \/ 4 页/)
  assert.doesNotMatch(html, /app-10/)

  const secondPage = renderToStaticMarkup(createElement(WorkloadListBody, {
    data: { items, supported_kinds: ['Deployment'] }, selected: undefined, onSelect: () => {}, page: 2,
  }))
  assert.match(secondPage, /app-10/)
  assert.match(secondPage, /第 2 \/ 4 页/)

  const overPage = renderToStaticMarkup(createElement(WorkloadListBody, {
    data: { items, supported_kinds: ['Deployment'] }, selected: undefined, onSelect: () => {}, page: 99,
  }))
  assert.match(overPage, /app-39/)
  assert.match(overPage, /第 4 \/ 4 页/)

  const namespaceSearch = filterWorkloads(items, 'TEAM-A')
  assert.equal(namespaceSearch.length, 12)
  const nameSearch = filterWorkloads(items, 'APP-39')
  assert.equal(nameSearch.length, 1)
  assert.equal(nameSearch[0].workload_ref.name, 'app-39')
  const searchHTML = renderToStaticMarkup(createElement(WorkloadListBody, {
    data: { items, supported_kinds: ['Deployment'] }, selected: undefined, onSelect: () => {}, search: 'APP-39',
  }))
  assert.match(searchHTML, /筛选结果 1 \/ 40 个/)
  assert.match(searchHTML, /app-39/)
  assert.doesNotMatch(searchHTML, /app-38/)
  assert.match(renderToStaticMarkup(createElement(WorkloadListBody, {
    data: { items, supported_kinds: ['Deployment'] }, selected: undefined, onSelect: () => {}, search: 'missing',
  })), /没有符合条件的 Workload/)

  const empty = renderWorkloads([])
  assert.match(empty, /集群中未发现 Deployment/)
})

test('selection is stable across pages and requires the same UID when known', () => {
  const first = workloadSummary({ workload_ref: { ...workloadRef, uid: 'uid-old' }, uid: 'uid-old' })
  const recreated = workloadSummary({ workload_ref: { ...workloadRef, uid: 'uid-new' }, uid: 'uid-new' })
  assert.equal(isWorkloadSelected(first, first.workload_ref), true)
  assert.equal(isWorkloadSelected(recreated, first.workload_ref), false)
  const items = [first, ...Array.from({ length: 9 }, (_, index) => workloadSummary({
    workload_ref: { ...workloadRef, name: `other-${index}` },
  })), recreated]
  const pageTwoHTML = renderToStaticMarkup(createElement(WorkloadListBody, {
    data: { items, supported_kinds: ['Deployment'] },
    selected: first.workload_ref, onSelect: () => {}, page: 2,
  }))
  assert.match(pageTwoHTML, /aria-pressed="false"/)
  assert.doesNotMatch(pageTwoHTML, /aria-pressed="true"/)
})

/* ------------------------------------------------------------------------- */
/* 阶段卡片：执行状态 ≠ 覆盖 / Finding / 权威性（P0-2）                        */
/* ------------------------------------------------------------------------- */

test('stage cards separate execution state from coverage and findings', () => {
  const stageProfile = profile({
    q1_scan: {
      analysis_run_id: 'run-q1', workload_uid: 'uid-1', workload_generation: 1, workload_resource_version: '10',
      scan_status: 'PARTIAL', scanner_version: '0.75.0', complete_coverage: false, image_count: 1,
      vulnerability_count: 0, unknown_severity_count: 0, evidence_id: 'ev-q1', evidence_summary: 'partial',
      diagnostics: null, images: null, findings: [],
    },
    q2_scan: {
      analysis_run_id: 'run-q2', workload_uid: 'uid-1', workload_generation: 1, workload_resource_version: '10',
      scanner_status: 'COMPLETED', scanner_version: '0.2.0', schema_version: '1.0', complete_coverage: true,
      total_resources: 1, scanned_resources: 1, skipped_resource_count: 0, finding_count: 1,
      unknown_severity_count: 0, evidence_id: 'ev-q2', evidence_summary: 'ok',
      findings: [{ finding_id: 'f1' }], skipped_resources: [], diagnostics: [],
    },
    q5_risk: q5Fixture({ stage_summaries: [
      { stage: 'Q1', status: 'SUCCEEDED', freshness: 'FRESH', complete_coverage: false, evidence_count: 1, finding_count: 0 },
    ] }),
  })

  const html = renderPanel({ profile: stageProfile })
  // 阶段执行成功（SUCCEEDED）与覆盖不足同时可见。
  assert.match(html, /覆盖不足 · Finding 0/)
  assert.match(html, /覆盖完整 · Finding 1/)
  // 没有投影的阶段一律未知，不能假装完整。
  assert.match(html, /覆盖未知/)
  assert.match(html, /SUCCEEDED 不代表完整覆盖/)
  assert.match(html, /没有 Finding 也不代表安全/)
})

test('stage cards report Q4 freshness and non-authoritative Q5 without inventing a level', () => {
  const stageProfile = profile({
    q4_scan: {
      schema_version: '1.0', analysis_run_id: 'run-1', workload_ref: workloadRef,
      analysis_at: '2026-10-22T07:52:14Z', analysis_window: { start: '2026-10-21', end: '2026-10-22' },
      complete_coverage: false, source_coverage: [], diagnostics: [], incidents: [],
    },
    q5_risk: q5Fixture({ stage_summaries: [
      { stage: 'Q4', status: 'SUCCEEDED', freshness: 'UNKNOWN', complete_coverage: false, evidence_count: 0, finding_count: 0 },
    ] }),
  })

  const html = renderPanel({
    profile: stageProfile,
    run: { analysis_run_id: 'run-1', status: 'PARTIAL', stage_statuses: [{ stage: 'Q4', status: 'SUCCEEDED', freshness: 'UNKNOWN' }] },
  })
  assert.match(html, /stage-sub/)
  assert.match(html, /覆盖不足 · Incident 0 · 新鲜度未知/)
  assert.match(html, /非权威（1 项阻塞）/)
  // 权威性只由 Q5 评估结果表达，阶段卡不得出现风险等级。
  assert.doesNotMatch(html, /低风险（LOW）/)
})

test('authoritative Q5 stage card states authority without a coverage claim', () => {
  const html = renderPanel({ profile: authoritativeProfile() })
  assert.match(html, /已评估 · 权威结论/)
  assert.doesNotMatch(html, /非权威（/)
})

test('Q5 stage card hides stale reference score and requires an actual Decision for authority', () => {
  const stale = profile({
    run_status: 'RUNNING',
    q5_risk: q5Fixture({
      authoritative: true,
      decision: null,
      reference_score: {
        algorithm_version: 'reference-max-v1', score: 70, risk_level: 'HIGH', confidence: 'LOW',
        qualifying_driver_count: 1, driver_refs: [{ type: 'FINDING', id: 'fnd-stale-stage-card' }], stages: ['Q2'],
      },
    }),
  })
  const html = renderPanel({ profile: stale })
  assert.doesNotMatch(html, /fnd-stale-stage-card|reference-max-v1|参考风险 70\/100/)
  assert.doesNotMatch(html, /Q5 统一风险：.*已评估 · 权威结论/)
  assert.match(html, /Q5 统一风险：.*已评估 · 非权威/)
})

test('Q5 stage card requires a valid Decision and hides non-terminal reference scores', () => {
  const score = {
    algorithm_version: 'reference-max-v1', score: 70, risk_level: 'HIGH', confidence: 'LOW',
    qualifying_driver_count: 1, driver_refs: [{ type: 'FINDING', id: 'fnd-stale-stage-card' }], stages: ['Q2'],
  }
  const inconsistent = profile({
    run_status: 'SUCCEEDED',
    q5_risk: { evaluated: true, authoritative: true, decision: null, reference_score: score, blockers: [], stage_summaries: [], refresh_recommendations: [] },
  })
  const inconsistentHTML = renderPanel({ profile: inconsistent })
  assert.doesNotMatch(inconsistentHTML, /已评估 · 权威结论/)
  assert.match(inconsistentHTML, /已评估 · 非权威/)

  const running = profile({
    run_status: 'RUNNING',
    q5_risk: { evaluated: true, authoritative: false, reference_score: score, blockers: [], stage_summaries: [], refresh_recommendations: [] },
  })
  const runningHTML = renderPanel({ profile: running })
  assert.doesNotMatch(runningHTML, /fnd-stale-stage-card|reference-max-v1|70\/100/)
})

test('Q5 reference score is hidden for authoritative or non-terminal snapshots', () => {
  const inconsistentAuthoritative = profile({
    run_status: 'SUCCEEDED',
    q5_risk: q5Fixture({
      authoritative: true,
      reference_score: {
        algorithm_version: 'reference-max-v1', score: 70, risk_level: 'HIGH', confidence: 'LOW',
        qualifying_driver_count: 1, driver_refs: [{ type: 'FINDING', id: 'fnd-stale-reference' }], stages: ['Q2'],
      },
    }),
  })
  const authoritativeHTML = renderToStaticMarkup(createElement(Q5Details, {
    state: 'SUCCEEDED', profile: inconsistentAuthoritative, runStatus: 'SUCCEEDED',
  }))
  assert.doesNotMatch(authoritativeHTML, /fnd-stale-reference|reference-max-v1|70\/100/)

  const runningHTML = renderToStaticMarkup(createElement(Q5Details, {
    state: 'RUNNING', profile: profile({
      run_status: 'RUNNING',
      q5_risk: q5Fixture({ reference_score: {
        algorithm_version: 'reference-max-v1', score: 70, risk_level: 'HIGH', confidence: 'LOW',
        qualifying_driver_count: 1, driver_refs: [{ type: 'FINDING', id: 'fnd-not-terminal' }], stages: ['Q2'],
      } }),
    }), runStatus: 'RUNNING',
  }))
  assert.doesNotMatch(runningHTML, /fnd-not-terminal|reference-max-v1|70\/100/)
})

/* ------------------------------------------------------------------------- */
/* Source Health：当前服务状态 vs 分析时来源快照（§7）                         */
/* ------------------------------------------------------------------------- */

test('source health separates live service state from the analysis snapshot', () => {
  const html = renderToStaticMarkup(createElement(SourceHealthPanel, {
    sourceHealth: { KUBERNETES_API: 'HEALTHY', FALCO: 'UNKNOWN', TRIVY: 'UNKNOWN' },
  }))
  assert.match(html, /当前服务状态/)
  assert.match(html, /来自 \/health 的后台探测缓存/)
  assert.match(html, /分析时数据来源快照/)
  assert.match(html, /不会随 \/health 更新/)
  // 快照内的 UNKNOWN 保持未知，绝不因为服务可用就显示成正常。
  assert.match(html, /FALCO 未探测（UNKNOWN）/)
  assert.match(html, /TRIVY 未探测（UNKNOWN）/)
  assert.match(html, /扫描执行状态在各阶段单独展示/)
  assert.doesNotMatch(html, /FALCO 正常/)
})

test('source health states that a missing snapshot is unknown', () => {
  const html = renderToStaticMarkup(createElement(SourceHealthPanel, {}))
  assert.match(html, /当前没有 Profile 快照或未返回来源状态；来源状态未知。/)
  assert.doesNotMatch(html, /来源正常/)
})
