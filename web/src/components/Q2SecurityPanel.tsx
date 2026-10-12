import type {
  AnalysisRunResponse,
  ProfileSkeleton,
  Q2ScanProfile,
  StageAnalysisState,
  WorkloadSummary,
} from '../api/types'
import { riskLevelLabel, stageStateLabel } from '../format'

interface Props {
  workload: WorkloadSummary
  run?: AnalysisRunResponse
  profile?: ProfileSkeleton
  analyzing: boolean
}

const q2StageName = 'Q2'

export function Q2SecurityPanel({ workload, run, profile, analyzing }: Props) {
  const savedStage = profile?.stage_analysis.find((stage) => stage.stage === q2StageName)
  const runningStage = run?.stage_statuses.find((stage) => stage.stage === q2StageName)
  const stageState = (savedStage?.state ?? runningStage?.status ?? (analyzing ? 'RUNNING' : 'NOT_ANALYZED')) as StageAnalysisState
  const scan = profile?.q2_scan
  const currentUID = workload.uid || workload.workload_ref.uid
  const basisUID = scan?.workload_uid || profile?.analysis_basis?.workload_uid
  const identityChanged = Boolean(currentUID && basisUID && currentUID !== basisUID)

  return (
    <section className="q2-panel" aria-labelledby="q2-security-title">
      <div className="row row-between">
        <h3 id="q2-security-title">Q2 部署安全 Deployment Security</h3>
        <div className="row row-wrap">
          <span className={`badge ${stageBadgeClass(stageState)}`}>
            阶段：{stageStateLabel(stageState)}
          </span>
          {scan && <span className={`badge ${scannerStatusClass(scan)}`}>扫描器：{scan.scanner_status}</span>}
        </div>
      </div>

      {scan ? (
        <>
          <p className="muted small">
            这是 AnalysisRun 的历史扫描快照，不是实时风险评估。运行 ID：
            <span className="mono">{scan.analysis_run_id}</span>
          </p>
          {identityChanged && (
            <p className="warn-text">
              当前 Deployment UID 已变化；以下扫描属于先前对象实例，不能代表当前对象。
            </p>
          )}

          <div className="row row-wrap">
            <span className="badge badge-neutral">KubeGuard-Lite {scan.scanner_version}</span>
            <span className="badge badge-neutral">JSON Contract {scan.schema_version}</span>
            <span className="badge badge-neutral">Evidence {scan.evidence_id}</span>
          </div>
          <p className="small">{scan.evidence_summary}</p>
          <dl className="kv q2-kv">
            <dt>扫描覆盖</dt>
            <dd>
              {scan.scanned_resources}/{scan.total_resources} 个资源已扫描；跳过 {scan.skipped_resource_count}
              {scan.complete_coverage ? '（当前规则覆盖完整）' : '（覆盖不完整）'}
            </dd>
            <dt>扫描器 Finding 数</dt>
            <dd>{scan.finding_count}（其中 UNKNOWN Severity：{scan.unknown_severity_count}）</dd>
            <dt>Fusion Finding 数</dt>
            <dd>{scan.findings.length}</dd>
            <dt>绑定 Workload UID</dt>
            <dd className="mono small">{scan.workload_uid}</dd>
            <dt>Generation / ResourceVersion</dt>
            <dd>{scan.workload_generation} / <span className="mono">{scan.workload_resource_version}</span></dd>
          </dl>

          <ScanConclusion scan={scan} />

          {scan.skipped_resources.length > 0 && (
            <div className="q2-diagnostics">
              <strong>未覆盖资源</strong>
              <ul>
                {scan.skipped_resources.map((item, index) => (
                  <li key={`${item.kind ?? 'resource'}-${item.namespace ?? ''}-${item.name ?? index}`}>
                    {item.kind || '资源'} {item.namespace && `${item.namespace}/`}{item.name || ''}：{item.reason}
                  </li>
                ))}
              </ul>
            </div>
          )}

          {scan.diagnostics.length > 0 && (
            <div className="q2-diagnostics">
              <strong>安全诊断</strong>
              <ul>
                {scan.diagnostics.map((item, index) => (
                  <li key={`${item.source}-${item.code}-${index}`}>
                    <span className="mono">{item.code}</span>：{item.message}
                    {item.count ? `（${item.count} 条）` : ''}
                  </li>
                ))}
              </ul>
            </div>
          )}

          {scan.findings.length > 0 ? (
            <div className="q2-findings">
              <h4>发现的风险条件 Findings（不是最终风险决策）</h4>
              {scan.findings.map((finding) => (
                <article className="q2-finding" key={finding.finding_id}>
                  <div className="row row-wrap">
                    <span className={`badge ${severityClass(finding.severity)}`}>
                      {riskLevelLabel(finding.severity)}
                    </span>
                    <span className="badge badge-neutral mono">{finding.rule_id}</span>
                    <span className="badge badge-neutral mono">{finding.resource_kind} {finding.namespace}/{finding.resource_name}</span>
                  </div>
                  <strong>{finding.message}</strong>
                  {finding.reason && <p>{finding.reason}</p>}
                  {finding.path && <p className="mono small">来源位置：{finding.path}</p>}
                  {finding.container && (
                    <p className="small">
                      容器：{finding.container.type || 'container'} {finding.container.name || '—'}
                      {finding.container.index !== undefined ? `（索引 ${finding.container.index}）` : ''}
                    </p>
                  )}
                  {finding.suggestion && <p className="q2-suggestion">建议：{finding.suggestion}</p>}
                  <p className="muted small">Finding {finding.finding_id} ↔ Evidence {finding.evidence_id}</p>
                </article>
              ))}
            </div>
          ) : scan.finding_count > 0 ? (
            <p className="warn-text">
              来源扫描器报告了 Finding，但未生成可映射的 Fusion Finding；请按上方 UNKNOWN_SEVERITY 诊断审查。
            </p>
          ) : null}
        </>
      ) : stageState === 'NOT_ANALYZED' || stageState === 'SKIPPED' ? (
        <p className="muted">Q2 尚未运行（NOT_ANALYZED）。这不代表安全。</p>
      ) : stageState === 'PENDING' || stageState === 'RUNNING' ? (
        <p className="muted">正在读取 Deployment 并运行 KubeGuard-Lite…</p>
      ) : (
        <p className="error-text">
          Q2 未能产生可展示的扫描证据。{savedStage?.note || runningStage?.error || '不能据此判断为无风险。'}
        </p>
      )}
    </section>
  )
}

function ScanConclusion({ scan }: { scan: Q2ScanProfile }) {
  const hasUnknownSeverity = scan.unknown_severity_count > 0
  if (scan.scanner_status === 'FAILED') {
    return <p className="error-text">KubeGuard-Lite 返回 FAILED；本次结果不能解释为零风险。</p>
  }
  if (hasUnknownSeverity) {
    return <p className="warn-text">来源扫描包含 UNKNOWN Severity；该 Finding 批次未被映射，分析不得视为完整成功。</p>
  }
  if (scan.scanner_status === 'PARTIAL') {
    return <p className="warn-text">扫描覆盖不足；未覆盖资源不能解释为安全，即使当前 Finding 数为零。</p>
  }
  if (scan.scanner_status === 'COMPLETED' && scan.complete_coverage && scan.finding_count === 0) {
    return <p className="q2-complete-zero">本次规则覆盖范围内未发现风险；这不是 Fusion SAFE / LOW 风险决策。</p>
  }
  if (scan.scanner_status === 'COMPLETED' && scan.complete_coverage) {
    return <p className="q2-complete-findings">当前规则覆盖完整，发现 {scan.finding_count} 条来源 Finding。</p>
  }
  return <p className="warn-text">当前扫描结果没有完整覆盖，不能得出无风险结论。</p>
}

function scannerStatusClass(scan: Q2ScanProfile): string {
  if (scan.scanner_status === 'FAILED') return 'badge-bad'
  if (scan.scanner_status === 'PARTIAL' || !scan.complete_coverage || scan.unknown_severity_count > 0) return 'badge-warn'
  return 'badge-ok'
}

function stageBadgeClass(state: StageAnalysisState): string {
  if (state === 'SUCCEEDED') return 'badge-ok'
  if (state === 'FAILED') return 'badge-bad'
  if (state === 'STALE') return 'badge-warn'
  return 'badge-neutral'
}

function severityClass(severity: string): string {
  if (severity === 'CRITICAL' || severity === 'HIGH') return 'badge-bad'
  if (severity === 'MEDIUM') return 'badge-warn'
  return 'badge-neutral'
}
