import type { AnalysisRunResponse, ProfileSkeleton, Q1ImageProfile, WorkloadSummary } from '../api/types'
import { riskLevelLabel, stageStateClass, stageStateFromRunStatus, stageStateLabel } from '../format'

interface Props { workload: WorkloadSummary; run?: AnalysisRunResponse; profile?: ProfileSkeleton; analyzing: boolean }

export function Q1SecurityPanel({ workload, run, profile, analyzing }: Props) {
  const scan = profile?.q1_scan
  const profileStages = Array.isArray(profile?.stage_analysis) ? profile.stage_analysis : undefined
  const runStages = Array.isArray(run?.stage_statuses) ? run.stage_statuses : undefined
  const savedStage = profileStages?.find((stage) => stage.stage === 'Q1')
  const runningStage = runStages?.find((stage) => stage.stage === 'Q1')
  const runningState = stageStateFromRunStatus(runningStage?.status)
  const stageState = (() => {
    if (analyzing) return runningState === 'UNKNOWN' ? 'RUNNING' : runningState
    if (savedStage) return savedStage.state
    if (runningState !== 'UNKNOWN') return runningState
    if (run) return run.status === 'PENDING' || run.status === 'RUNNING' ? run.status : 'UNKNOWN'
    return profile ? 'UNKNOWN' : 'NOT_ANALYZED'
  })()
  const uid = workload.uid || workload.workload_ref.uid
  const identityChanged = Boolean(uid && scan?.workload_uid && uid !== scan.workload_uid)
  const images = Array.isArray(scan?.images) ? scan.images : undefined
  const findings = Array.isArray(scan?.findings) ? scan.findings : undefined
  const diagnostics = Array.isArray(scan?.diagnostics) ? scan.diagnostics : undefined
  const visibleImages = (images ?? []).slice(0, 6)
  const severityOrder: Record<string, number> = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1 }
  const visibleFindings = [...(findings ?? [])]
    .sort((a, b) => (severityOrder[b.severity] ?? 0) - (severityOrder[a.severity] ?? 0))
    .slice(0, 10)
  const visibleDiagnostics = (diagnostics ?? []).slice(0, 12)
  return (
    <section className="q2-panel q1-panel" aria-labelledby="q1-security-title">
      <div className="row row-between">
        <h3 id="q1-security-title">Q1 镜像供应链 Artifact Trust</h3>
        <div className="row row-wrap">
          <span className={`badge ${stageStateClass(stageState)}`}>Stage：{stageStateLabel(stageState)}</span>
          {scan && <span className={`badge ${scan.scan_status === 'FAILED' ? 'badge-bad' : scan.scan_status === 'PARTIAL' || !scan.complete_coverage ? 'badge-warn' : 'badge-ok'}`}>Trivy：{scan.scan_status}</span>}
        </div>
      </div>
      {!scan ? (
        stageState === 'PENDING' || stageState === 'RUNNING' ? (
          <p className="muted">Q1 正在解析镜像身份并运行 Trivy/Cosign。</p>
        ) : stageState === 'FAILED' || stageState === 'STALE' ? (
          <p className="error-text">Q1 未能产生可展示的扫描证据。{savedStage?.note || runningStage?.error || '不能据此判断镜像无漏洞。'}</p>
        ) : stageState === 'UNKNOWN' ? (
          <p className="warn-text">Q1 阶段状态未知且没有可展示的扫描证据；不能据此判断覆盖或镜像安全性。</p>
        ) : (
          <p className="muted">NOT_ANALYZED；当前 AnalysisRun 尚无 Q1 镜像扫描证据。</p>
        )
      ) : (
        <>
          <p className="muted small">AnalysisRun 历史扫描快照：<span className="mono">{scan.analysis_run_id}</span>。Finding 不等于融合 RiskDecision。</p>
          {identityChanged && <p className="warn-text">Workload UID 已变化，以下镜像证据属于历史对象实例。</p>}
          <div className="row row-wrap">
            {scan.scanner_version && <span className="badge badge-neutral">Trivy {scan.scanner_version}</span>}
            {scan.database_version && <span className="badge badge-neutral">DB Schema {scan.database_version}</span>}
            <span className="badge badge-neutral">Evidence {scan.evidence_id}</span>
          </div>
          <p className="small">{scan.evidence_summary}</p>
          <p className="muted small">漏洞 {scan.vulnerability_count} 条；Fusion Finding {findings ? `${findings.length} 条` : '未知'}；覆盖 {scan.complete_coverage ? '完整' : '不足'}。零 Finding 不代表 SAFE。</p>
          <div className="q1-images">
            {images ? visibleImages.map((image) => (
              <article className="q1-image" key={`${image.digest}-${image.identity_source}`}>
                <strong className="mono q1-reference">{image.reference}</strong>
                <div className="small">Digest：<span className="mono">{image.digest}</span></div>
                <div className="small">身份：{image.identity_source}{image.runtime_confirmed ? '（运行时已确认）' : '（未能确认运行时身份）'} · 扫描：{image.scan_status}</div>
                <div className="small">Cosign：<strong>{signatureLabel(image.signature_status)}</strong>{image.signature_reason ? ` · ${image.signature_reason}` : ''}</div>
                {(image.signature_identity || image.signature_issuer) && <div className="muted small">验证依据：{image.signature_identity || '—'} / {image.signature_issuer || '—'}</div>}
              </article>
            )) : <p className="warn-text">镜像列表未返回（UNKNOWN），不能据此判断扫描覆盖。</p>}
          </div>
          {images && images.length > visibleImages.length && <p className="muted small">仅显示前 {visibleImages.length} / {images.length} 个镜像。</p>}
          {findings === undefined ? (
            <p className="warn-text">Q1 Finding 列表未返回（UNKNOWN）；当前不能判断 Finding 数量。</p>
          ) : findings.length > 0 && (
            <div className="q1-findings">
              <strong>镜像漏洞 Findings</strong>
              <ul>
                {visibleFindings.map((finding) => (
                  <li key={finding.finding_id}>
                    <span className={`badge ${finding.severity === 'CRITICAL' || finding.severity === 'HIGH' ? 'badge-bad' : 'badge-warn'}`}>{riskLevelLabel(finding.severity)}</span>{' '}
                    <strong>{finding.cve}</strong> · {finding.package} {finding.installed_version}{finding.fixed_version ? ` → 修复版本 ${finding.fixed_version}` : ''}
                    <span className="muted small mono"> · {finding.image_digest}</span>
                  </li>
                ))}
              </ul>
              {findings.length > visibleFindings.length && <p className="muted small">仅展示最高严重度前 {visibleFindings.length} / {findings.length} 条 Finding；其余结果仍计入扫描总数。</p>}
            </div>
          )}
          {diagnostics === undefined ? (
            <p className="warn-text">Q1 诊断列表未返回（UNKNOWN）；覆盖状态需人工复核。</p>
          ) : diagnostics.length > 0 && <div className="q2-diagnostics"><strong>覆盖不足 / 安全诊断</strong><ul>{visibleDiagnostics.map((item, index) => <li key={`${item.code}-${index}`}>{item.message}</li>)}</ul>{diagnostics.length > visibleDiagnostics.length && <p className="muted small">仅显示前 {visibleDiagnostics.length} / {diagnostics.length} 条诊断。</p>}</div>}
          {scan.scan_status === 'COMPLETED' && scan.complete_coverage && findings?.length === 0 && images !== undefined && diagnostics !== undefined && scan.unknown_severity_count === 0 && (
            <p className="success-text">本次 Q1 完整覆盖范围内未发现可归一化漏洞 Finding；这不构成融合 RiskDecision。</p>
          )}
          {scan.scan_status === 'PARTIAL' && <p className="warn-text">Q1 覆盖不完整；未能解析、获取或验证的镜像不代表安全。</p>}
          {scan.scan_status === 'FAILED' && <p className="error-text">Q1 扫描失败，不能解释为零漏洞。</p>}
        </>
      )}
    </section>
  )
}

function signatureLabel(status: Q1ImageProfile['signature_status']): string {
  switch (status) {
    case 'VERIFIED': return '可信验证通过'
    case 'VERIFY_FAILED': return '可信验证失败'
    case 'NOT_CONFIGURED': return 'NOT_VERIFIED（信任策略未配置）'
    default: return '工具错误 / 未验证'
  }
}
