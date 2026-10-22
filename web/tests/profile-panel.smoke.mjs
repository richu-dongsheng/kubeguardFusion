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
let isCurrentWorkloadResponse
let profileStateFromCompletedRun
let workloadKey

before(async () => {
  vite = await createServer({ server: { middlewareMode: true }, appType: 'custom' })
  ;({ ProfilePanel, Q3Details, Q4Details, Q5Details } = await vite.ssrLoadModule('/src/components/ProfilePanel.tsx'))
  ;({ HistoryPanel } = await vite.ssrLoadModule('/src/App.tsx'))
  ;({ Q1SecurityPanel } = await vite.ssrLoadModule('/src/components/Q1SecurityPanel.tsx'))
  ;({ Q2SecurityPanel } = await vite.ssrLoadModule('/src/components/Q2SecurityPanel.tsx'))
  ;({ AgentAdvisoryPanel, AIAdvisoryText } = await vite.ssrLoadModule('/src/components/AgentAdvisoryPanel.tsx'))
  ;({ isCurrentWorkloadResponse, profileStateFromCompletedRun, workloadKey } = await vite.ssrLoadModule('/src/profileRequestState.ts'))
})

after(async () => {
  await vite?.close()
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

test('no historical Profile renders empty and unknown states with permanent Q1-Q5 navigation', () => {
  const html = renderPanel({ profile: undefined, profileLoadState: 'not-found' })
  assert.match(html, /尚无可显示的历史 AnalysisRun Profile/)
  assert.match(html, /未知/)
  for (const stage of ['Q1', 'Q2', 'Q3', 'Q4', 'Q5']) assert.match(html, new RegExp(stage))
})

test('null optional arrays are reported as unknown without crashing', () => {
  const html = renderPanel({ profile: profile({
    context: { ref: workloadRef, pods: null, resolved_digests: { digests: null, unresolved_count: 0 }, unresolved_pod_count: 0, collected_at: '2026-10-20T00:00:00Z' },
    stage_analysis: null,
    not_analyzed_stages: null,
  }) })
  assert.match(html, /Pod 列表未返回（UNKNOWN）/)
  assert.match(html, /不能据此判断没有运行中的 Pod/)
  assert.match(html, /未知（尚未分析）/)
  assert.match(html, /不代表安全/)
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
  assert.doesNotMatch(html, />LOW</)
  assert.doesNotMatch(html, />SAFE</)
  assert.match(html, /仅显示前 5 \/ 7 条建议/)
  assert.doesNotMatch(html, /refresh-5/)
})

test('AI entry remains discoverable before workload/run selection and does not request credentials per run', async () => {
  const html = renderToStaticMarkup(createElement(AgentAdvisoryPanel, {
    hasWorkload: false, agentToken: '', providerAPIKey: '', onOpenSettings: () => {},
  }))
  assert.match(html, /AI 智能分析/)
  assert.match(html, /请先选择 Workload/)
  assert.match(html, /打开 AI 设置/)
  assert.doesNotMatch(html, /Agent API Token/)
  const component = await readFile(new URL('../src/components/AgentAdvisoryPanel.tsx', import.meta.url), 'utf8')
  assert.doesNotMatch(component, /dangerouslySetInnerHTML/)
  const app = await readFile(new URL('../src/App.tsx', import.meta.url), 'utf8')
  assert.match(app, /useState\(''\).*providerAPIKey/s)
  assert.doesNotMatch(app, /\b(?:window\.)?(?:localStorage|sessionStorage)\s*(?:\.|\[)/)
})

test('AI advisory content is rendered as escaped React text, not executable markup', () => {
  const html = renderToStaticMarkup(createElement(AIAdvisoryText, { text: '</p><script>window.pwned=true</script><b>analysis</b>' }))
  assert.doesNotMatch(html, /<script>/)
  assert.doesNotMatch(html, /<b>/)
  assert.match(html, /&lt;script&gt;/)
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

test('history labels PARTIAL as useful work and reports only the current snapshot', () => {
  const current = profile({
    run_status: 'PARTIAL',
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
  assert.match(html, /分析部分完成（PARTIAL）/)
  assert.match(html, /90\/100 · CRITICAL/)
  assert.match(html, /当前快照包含 1 条阶段 Finding 记录/)
  assert.match(html, /不完整 \/ 未知/)
  assert.match(html, /Q4_SOURCE_COVERAGE_INCOMPLETE/)
  assert.match(html, /未提供历史运行列表/)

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
    run: { analysis_run_id: 'run-failed', status: 'FAILED', failure_reason: 'Q1 scan failed', stage_statuses: [] },
    profile: current,
    loadState: 'ready',
  }))
  assert.match(failed, /分析失败/)
  assert.match(failed, /Q1 scan failed/)
  assert.doesNotMatch(failed, /90\/100/)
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


test('Q5 reference score is hidden for authoritative or non-terminal snapshots', () => {
  const score = {
    algorithm_version: 'reference-max-v1', score: 70, risk_level: 'HIGH', confidence: 'LOW',
    qualifying_driver_count: 1, driver_refs: [{ type: 'FINDING', id: 'fnd-stale-reference' }], stages: ['Q2'],
  }
  const authoritativeHTML = renderToStaticMarkup(createElement(Q5Details, {
    state: 'SUCCEEDED', runStatus: 'SUCCEEDED',
    profile: profile({ run_status: 'SUCCEEDED', q5_risk: { evaluated: true, authoritative: true, reference_score: score, blockers: [], stage_summaries: [], refresh_recommendations: [] } }),
  }))
  assert.doesNotMatch(authoritativeHTML, /fnd-stale-reference|reference-max-v1|70\/100/)

  const runningHTML = renderToStaticMarkup(createElement(Q5Details, {
    state: 'RUNNING', runStatus: 'RUNNING',
    profile: profile({ run_status: 'RUNNING', q5_risk: { evaluated: true, authoritative: false, reference_score: score, blockers: [], stage_summaries: [], refresh_recommendations: [] } }),
  }))
  assert.doesNotMatch(runningHTML, /fnd-stale-reference|reference-max-v1|70\/100/)
})
